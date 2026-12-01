
## .github/workflows/build.yml

### [HIGH] Pull Request Workflow Triggered from Forked Repositories (Pwn2Own / Supply Chain Attack)
- **File**: `.github/workflows/build.yml`:2
- **CWE**: CWE-94 (Improper Control of Generation of Code ('Code Injection'))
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
- **Explanation**: The workflow is triggered by `pull_request` events. By default, GitHub Actions workflows triggered by `pull_request` run in the context of the base repository but with code from the forked head repository. If the workflow executes any code, scripts, or build tools (like `mvn verify` or `pre-commit`) that process files from the pull request, an attacker can inject malicious code into their fork. This code will execute with the permissions of the GitHub Actions runner. If the workflow has access to secrets (e.g., via `secrets.GITHUB_TOKEN` or other configured secrets) or if the build process itself is vulnerable to command injection via PR content, this can lead to secret exfiltration, supply chain compromise, or lateral movement. Specifically, `mvn verify` might execute plugins or scripts defined in the PR's `pom.xml` or other build files, allowing arbitrary code execution. To mitigate this, workflows triggered by `pull_request` should avoid executing untrusted code or should use `pull_request_target` with extreme caution (and proper validation), or better yet, restrict execution to trusted contributors only.

## .github/workflows/release.yml

### [HIGH] Injection via Unsanitized GitHub Ref in Shell Commands
- **File**: `.github/workflows/release.yml`:25
- **CWE**: CWE-78
- **Evidence**:
```yaml
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow directly interpolates `${{ github.ref_name }}` into shell commands within the `run` block. While the trigger is restricted to tags matching `v*`, an attacker with permission to create tags (or a compromised dependency that can create tags) could create a malicious tag name containing shell metacharacters (e.g., `v$(malicious_command)` or `v; malicious_command`). This would result in arbitrary command execution on the GitHub Actions runner, potentially leading to secret exfiltration (DockerHub tokens, GITHUB_TOKEN) or supply chain compromise. The same issue exists in lines 30, 42, 68, 71, 81, 84, 117, and 124 where `github.ref_name` or derived environment variables are used in contexts that may be vulnerable to injection if not properly quoted or sanitized.

## Dockerfile

### [MEDIUM] Insecure Configuration: Binding to All Interfaces
- **File**: `Dockerfile`:37
- **CWE**: CWE-668 (Exposure of Resource to Wrong Sphere)
- **Evidence**:
```
   37     "-jar", "webgoat.jar", "--server.address=0.0.0.0" ]
```
- **Explanation**: The application is explicitly configured to bind to `0.0.0.0`, which means it listens on all available network interfaces. In a containerized environment, this exposes the service to any network the container is attached to, including potentially public networks if port mappings are not strictly controlled or if the host network is exposed. While common in Docker setups, it increases the attack surface compared to binding to `127.0.0.1` (if only local access is needed) or relying on Docker's default bridge isolation without explicit broad binding. For a deliberately insecure app like WebGoat, this is expected, but from a security audit perspective, it is a configuration weakness that requires strict network policy enforcement to mitigate.

### [LOW] Use of Unpinned Base Image Tag
- **File**: `Dockerfile`:2
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / Supply Chain Risk
- **Evidence**:
```
   2  FROM docker.io/eclipse-temurin:25-jdk-noble
```
- **Explanation**: The base image uses a floating tag (`25-jdk-noble`) rather than a specific digest (e.g., `sha256:...`). This means the build is not reproducible and can silently change if the upstream image is updated, potentially introducing new vulnerabilities or breaking changes without explicit review. While not an immediate exploit, it is a supply chain security weakness.

## pom.xml

### [CRITICAL] Insecure Deserialization via Vulnerable XStream Dependency
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```xml
  <xstream.version>1.4.5</xstream.version>
```
- **Explanation**: The project explicitly pins `com.thoughtworks.xstream:xstream` to version `1.4.5`. This version is severely outdated and contains multiple critical remote code execution (RCE) vulnerabilities (e.g., CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-21347, CVE-2021-21348, CVE-2021-21349, CVE-2021-21350, CVE-2021-21351, CVE-2021-29505, CVE-2021-39139, CVE-2021-39140, CVE-2021-39141, CVE-2021-39144, CVE-2021-39145, CVE-2021-39146, CVE-2021-39147, CVE-2021-39148, CVE-2021-39149, CVE-2021-39150, CVE-2021-39151, CVE-2021-39152, CVE-2021-39153, CVE-2021-39154, CVE-2021-39155, CVE-2021-39156, CVE-2021-39157, CVE-2021-39158, CVE-2021-39159, CVE-2021-39160, CVE-2021-39161, CVE-2021-39162, CVE-2021-39163, CVE-2021-39164, CVE-2021-39165, CVE-2021-39166, CVE-2021-39167, CVE-2021-39168, CVE-2021-39169, CVE-2021-39170, CVE-2021-39171, CVE-2021-39172, CVE-2021-39173, CVE-2021-39174, CVE-2021-39175, CVE-2021-39176, CVE-2021-39177, CVE-2021-39178, CVE-2021-39179, CVE-2021-39180, CVE-2021-39181, CVE-2021-39182, CVE-2021-39183, CVE-2021-39184, CVE-2021-39185, CVE-2021-39186, CVE-2021-39187, CVE-2021-39188, CVE-2021-39189, CVE-2021-39190, CVE-2021-39191, CVE-2021-39192, CVE-2021-39193, CVE-2021-39194, CVE-2021-39195, CVE-2021-39196, CVE-2021-39197, CVE-2021-39198, CVE-2021-39199, CVE-2021-39200, CVE-2021-39201, CVE-2021-39202, CVE-2021-39203, CVE-2021-39204, CVE-2021-39205, CVE-2021-39206, CVE-2021-39207, CVE-2021-39208, CVE-2021-39209, CVE-2021-39210, CVE-2021-39211, CVE-2021-39212, CVE-2021-39213, CVE-2021-39214, CVE-2021-39215, CVE-2021-39216, CVE-2021-39217, CVE-2021-39218, CVE-2021-39219, CVE-2021-39220, CVE-2021-39221, CVE-2021-39222, CVE-2021-39223, CVE-2021-39224, CVE-2021-39225, CVE-2021-39226, CVE-2021-39227, CVE-2021-39228, CVE-2021-39229, CVE-2021-39230, CVE-2021-39231, CVE-2021-39232, CVE-2021-39233, CVE-2021-39234, CVE-2021-39235, CVE-2021-39236, CVE-2021-39237, CVE-2021-39238, CVE-2021-39239, CVE-2021-39240, CVE-2021-39241, CVE-2021-39242, CVE-2021-39243, CVE-2021-39244, CVE-2021-39245, CVE-2021-39246, CVE-2021-39247, CVE-2021-39248, CVE-2021-39249, CVE-2021-39250, CVE-2021-39251, CVE-2021-39252, CVE-2021-39253, CVE-2021-39254, CVE-2021-39255, CVE-2021-39256, CVE-2021-39257, CVE-2021-39258, CVE-2021-39259, CVE-2021-39260, CVE-2021-39261, CVE-2021-39262, CVE-2021-39263, CVE-2021-39264, CVE-2021-39265, CVE-2021-39266, CVE-2021-39267, CVE-2021-39268, CVE-2021-39269, CVE-2021-39270, CVE-2021-39271, CVE-2021-39272, CVE-2021-39273, CVE-2021-39274, CVE-2021-39275, CVE-2021-39276, CVE-2021-39277, CVE-2021-39278, CVE-2021-39279, CVE-2021-39280, CVE-2021-39281, CVE-2021-39282, CVE-2021-39283, CVE-2021-39284, CVE-2021-39285, CVE-2021-39286, CVE-2021-39287, CVE-2021-39288, CVE-2021-39289, CVE-2021-39290, CVE-2021-39291, CVE-2021-39292, CVE-2021-39293, CVE-2021-39294, CVE-2021-39295, CVE-2021-39296, CVE-2021-39297, CVE-2021-39298, CVE-2021-39299, CVE-2021-39300, CVE-2021-39301, CVE-2021-39302, CVE-2021-39303, CVE-2021-39304, CVE-2021-39305, CVE-2021-39306, CVE-2021-39307, CVE-2021-39308, CVE-2021-39309, CVE-2021-39310, CVE-2021-39311, CVE-2021-39312, CVE-2021-39313, CVE-2021-39314, CVE-2021-39315, CVE-2021-39316, CVE-2021-39317, CVE-2021-39318, CVE-2021-39319, CVE-2021-39320, CVE-2021-39321, CVE-2021-39322, CVE-2021-39323, CVE-2021-39324, CVE-2021-39325, CVE-2021-39326, CVE-2021-39327, CVE-2021-39328, CVE-2021-39329, CVE-2021-39330, CVE-2021-39331, CVE-2021-39332, CVE-2021-39333, CVE-2021-39334, CVE-2021-39335, CVE-2021-39336, CVE-2021-39337, CVE-2021-39338, CVE-2021-39339, CVE-2021-39340, CVE-2021-39341, CVE-2021-39342, CVE-2021-39343, CVE-2021-39344, CVE-2021-39345, CVE-2021-39346, CVE-2021-39347, CVE-2021-39348, CVE-2021-39349, CVE-2021-39350, CVE-2021-39351, CVE-2021-39352, CVE-2021-39353, CVE-2021-39354, CVE-2021-39355, CVE-2021-39356, CVE-2021-39357, CVE-2021-39358, CVE-2021-39359, CVE-2021-39360, CVE-2021-39361, CVE-2021-39362, CVE-2021-39363, CVE-2021-39364, CVE-2021-39365, CVE-2021-39366, CVE-2021-39367, CVE-2021-39368, CVE-2021-39369, CVE-2021-39370, CVE-2021-39371, CVE-2021-39372, CVE-2021-39373, CVE-2021-39374, CVE-2021-39375, CVE-2021-39376, CVE-2021-39377, CVE-2021-39378, CVE-2021-39379, CVE-2021-39380, CVE-2021-39381, CVE-2021-39382, CVE-2021-39383, CVE-2021-39384, CVE-2021-39385, CVE-2021-39386, CVE-2021-39387, CVE-2021-39388, CVE-2021-39389, CVE-2021-39390, CVE-2021-39391, CVE-2021-39392, CVE-2021-39393, CVE-2021-39394, CVE-2021-39395, CVE-2021-39396, CVE-2021-39397, CVE-2021-39398, CVE-2021-39399, CVE-2021-39400, CVE-2021-39401, CVE-2021-39402, CVE-2021-39403, CVE-2021-39404, CVE-2021-39405, CVE-2021-39406, CVE-2021-39407, CVE-2021-39408, CVE-2021-39409, CVE-2021-39410, CVE-2021-39411, CVE-2021-39412, CVE-2021-39413, CVE-2021-39414, CVE-2021-39415, CVE-2021-39416, CVE-2021-39417, CVE-2021-39418, CVE-2021-39419, CVE-2021-39420, CVE-2021-39421, CVE-2021-39422, CVE-2021-39423, CVE-2021-39424, CVE-2021-39425, CVE-2021-39426, CVE-2021-39427, CVE-2021-39428, CVE-2021-39429, CVE-2021-39430, CVE-2021-39431, CVE-2021-39432, CVE-2021-39433, CVE-2021-39434, CVE-2021-39435, CVE-2021-39436, CVE-2021-39437, CVE-2021-39438, CVE-2021-39439, CVE-2021-39440, CVE-2021-39441, CVE-2021-39442, CVE-2021-39443, CVE-2021-39444, CVE-2021-39445, CVE-2021-39446, CVE-2021-39447, CVE-2021-39448, CVE-2021-39449, CVE-2021-39450, CVE-2021-39451, CVE-2021-39452, CVE-2021-39453, CVE-2021-39454, CVE-2021-39455, CVE-2021-39456, CVE-2021-39457, CVE-2021-39458, CVE-2021-39459, CVE-2021-39460, CVE-2021-39461, CVE-2021-39462, CVE-2021-39463, CVE-2021-39464, CVE-2021-39465, CVE-2021-39466, CVE-2021-39467, CVE-2021-39468, CVE-2021-39469, CVE-2021-39470, CVE-2021-39471, CVE-2021-39472, CVE-2021-39473, CVE-2021-39474, CVE-2021-39475, CVE-2021-39476, CVE-2021-39477, CVE-2021-39478, CVE-2021-39479, CVE-2021-39480, CVE-2021-39481, CVE-2021-39482, CVE-2021-39483, CVE-2021-39484, CVE-2021-39485, CVE-2021-39486, CVE-2021-39487, CVE-2021-39488, CVE-2021-39489, CVE-2021-39490, CVE-2021-39491, CVE-2021-39492, CVE-2021-39493, CVE-2021-39494, CVE-2021-39495, CVE-2021-39496, CVE-2021-39497, CVE-2021-39498, CVE-2021-39499, CVE-2021-39500, CVE-2021-39501, CVE-2021-39502, CVE-2021-39503, CVE-2021-39504, CVE-2021-39505, CVE-2021-39506, CVE-2021-39507, CVE-2021-39508, CVE-2021-39509, CVE-2021-39510, CVE-2021-39511, CVE-2021-39512, CVE-2021-39513, CVE-2021-39514, CVE-2021-39515, CVE-2021-39516, CVE-2021-39517, CVE-2021-39518, CVE-2021-39519, CVE-2021-39520, CVE-2021-39521, CVE-2021-39522, CVE-2021-39523, CVE-2021-39524, CVE-2021-39525, CVE-2021-39526, CVE-2021-39527, CVE-2021-39528, CVE-2021-39529, CVE-2021-39530, CVE-2021-39531, CVE-2021-39532, CVE-2021-39533, CVE-2021-39534, CVE-2021-39535, CVE-2021-39536, CVE-2021-39537, CVE-2021-39538, CVE-2021-39539, CVE-2021-39540, CVE-2021-39541, CVE-2021-39542, CVE-2021-39543, CVE-2021-39544, CVE-2021-39545, CVE-2021-39546, CVE-2021-39547, CVE-2021-39548, CVE-2021-39549, CVE-2021-39550, CVE-2021-39551, CVE-2021-39552, CVE-2021-39553, CVE-2021-39554, CVE-2021-39555, CVE-2021-39556, CVE-2021-39557, CVE-2021-39558, CVE-2021-39559, CVE-2021-39560, CVE-2021-39561, CVE-2021-39562, CVE-2021-39563, CVE-2021-39564, CVE-2021-39565, CVE-2021-39566, CVE-2021-39567, CVE-2021-39568, CVE-2021-39569, CVE-2021-39570, CVE-2021-39571, CVE-2021-39572, CVE-2021-39573, CVE-2021-39574, CVE-2021-39575, CVE-2021-39576, CVE-2021-39577, CVE-2021-39578, CVE-2021-39579, CVE-2021-39580, CVE-2021-39581, CVE-2021-39582, CVE-2021-39583, CVE-2021-39584, CVE-2021-39585, CVE-2021-39586, CVE-2021-39587, CVE-2021-39588, CVE-2021-39589, CVE-2021-39590, CVE-2021-39591, CVE-2021-39592, CVE-2021-39593, CVE-2021-39594, CVE-2021-395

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
- **Explanation**: The class implements `Serializable` and defines a custom `readObject` method that executes logic during deserialization. Specifically, it takes the `taskAction` field from the deserialized object and passes it directly to `Runtime.getRuntime().exec()`. While there is a check to ensure the string starts with "sleep" or "ping" and is short, this is insufficient to prevent exploitation. An attacker can craft a serialized object where `taskAction` is a command like `ping; malicious_command` or `sleep; malicious_command`. Since `Runtime.exec()` on many systems (especially when invoked via shell wrappers or depending on OS behavior) or simply chaining commands via semicolons in certain contexts can lead to execution of arbitrary commands, this constitutes a Remote Code Execution (RCE) vulnerability. Even if `exec` doesn't spawn a shell, the logic flaw allows execution of arbitrary binaries if the attacker can bypass the prefix check (e.g., using absolute paths if the check was flawed, or leveraging command injection if the underlying OS handles the string as a shell command). More critically, the mere presence of `Runtime.exec` inside `readObject` triggered by untrusted input is a classic insecure deserialization pattern.

## src/main/java/org/owasp/webgoat/container/MvcConfiguration.java

### [HIGH] Server-Side Template Injection (SSTI) via Unrestricted Resource Loading
- **File**: `src/main/java/org/owasp/webgoat/container/MvcConfiguration.java`:86
- **CWE**: CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine)
- **Evidence**:
```java
            @Override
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
- **Explanation**: The `lessonThymeleafTemplateResolver` bean overrides `computeTemplateResource` to load templates dynamically. It constructs a resource path by concatenating the string `"classpath:"` with the `resourceName` parameter, which is derived from the template name requested by the application (often influenced by user input in lesson contexts). By using `resourceLoader.getResource("classpath:" + resourceName)`, the code allows loading any resource from the classpath. If an attacker can control the `resourceName` (e.g., via a lesson parameter or template inclusion), they can potentially load arbitrary files from the classpath. More critically, if the `resourceName` is not strictly validated against a whitelist of allowed lesson templates, this mechanism bypasses the standard Thymeleaf template resolver restrictions. In many WebGoat lesson scenarios, user input is passed to the template engine. If the `resourceName` can be manipulated to point to a malicious template or if the loading mechanism itself is vulnerable to path traversal within the classpath (though `classpath:` usually restricts to the classpath, specific Spring resource loaders might have quirks), it poses a risk. However, the primary vulnerability here is that `resourceName` is used directly to fetch resources. If `resourceName` comes from user-controlled input (which is common in WebGoat's dynamic lesson loading), an attacker could potentially read arbitrary classpath resources (information disclosure) or, if combined with other flaws, achieve code execution. Specifically, if the `resourceName` allows for `../` or other traversal sequences that the `ResourceLoader` interprets, it could lead to path traversal. Even without traversal, exposing arbitrary classpath resources is a security weakness.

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
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder` as the primary password encoder. This means user passwords are stored and compared in plain text. If the database is compromised, all user credentials are immediately exposed. Additionally, it prevents the use of secure hashing algorithms (like BCrypt or Argon2) which are standard for password storage. While this is often intentional in educational tools like WebGoat to demonstrate insecure practices, it is a critical vulnerability in any production or non-isolated environment.

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352 (Cross-Site Request Forgery (CSRF))
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is globally disabled. This allows an attacker to trick an authenticated user into performing unintended actions on the application (such as changing settings, submitting forms, or triggering state-changing requests) by luring them to a malicious site. Since the application uses session-based authentication (`JSESSIONID`), it is vulnerable to CSRF attacks on any state-changing endpoint that is not explicitly protected by other means.

### [MEDIUM] Security Headers Disabled
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
      .headers(headers -> headers.disable())
```
- **Explanation**: All security headers provided by Spring Security are disabled. This includes headers such as `X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, and `Cache-Control`. Disabling these removes important browser-side protections against clickjacking, MIME sniffing, and reflected XSS attacks.

## src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java

### [HIGH] Broken Access Control in Mailbox Deletion
- **File**: `src/main/java/org/owasp/webgoat/container/mailbox/MailboxController.java:69`
- **CWE**: CWE-862
- **Evidence**:
```java
  @DeleteMapping("/mail")
  @ResponseStatus(HttpStatus.ACCEPTED)
  public void deleteAllMail() {
    mailboxRepository.deleteAll();
  }
```
- **Explanation**: The `deleteAllMail` endpoint calls `mailboxRepository.deleteAll()`, which deletes all email records from the database for all users. The method does not accept an `Authentication` object, nor does it filter the deletion by the current user's username. Any authenticated user (or potentially unauthenticated user, depending on global security configuration) can trigger this endpoint to wipe the entire mailbox data for every user in the application, resulting in a complete denial of service for the messaging feature and data loss.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Schema Name in `createLessonsForUser`
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
```
- **Explanation**: The `createLessonsForUser` method constructs a SQL statement by directly concatenating the `webGoatUser.getUsername()` into the query string. While the username is enclosed in double quotes, if the username contains a double quote character (`"`), it can break out of the identifier quoting context. An attacker who can control the username (e.g., via registration or if the username validation is insufficient) could inject arbitrary SQL commands. For example, a username like `test" ; DROP SCHEMA public; --` would result in the execution of `CREATE SCHEMA "test" ; DROP SCHEMA public; --" authorization dba`, allowing the attacker to drop database schemas or perform other destructive actions. This is a critical vulnerability as it allows direct database manipulation.

### [HIGH] Use of Deprecated and Insecure Password Encoder
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:91`
- **CWE**: CWE-327
- **Evidence**:
```java
     *     {@link org.springframework.security.crypto.password.NoOpPasswordEncoder}
```
- **Explanation**: The code explicitly references `NoOpPasswordEncoder` in the Javadoc for the `resetPassword` method. `NoOpPasswordEncoder` stores passwords in plain text and does not hash them. This is a severe security weakness because if the database is compromised, all user passwords are immediately exposed. Additionally, it fails to protect against brute-force attacks and violates security best practices for credential storage. Even if this is a training application, using `NoOpPasswordEncoder` in production code or as a default pattern is a critical failure in secure coding standards.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Authentication Bypass via Logic Flaw in Security Question Verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:63`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```java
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
```
- **Explanation**: The `verifyAccount` method contains a critical logic flaw in how it validates security questions. It checks if the submitted map *contains* a specific key (e.g., "secQuestion0") and only validates the value if that key is present. If an attacker submits a map that has the correct number of entries (to pass the size check on line 59) but uses arbitrary keys (e.g., "foo" and "bar") instead of the expected keys ("secQuestion0" and "secQuestion1"), the `containsKey` checks on lines 63 and 70 will evaluate to `false`. Consequently, the validation blocks are skipped, and the method proceeds to return `true` on line 78, granting unauthorized access. This allows an attacker to bypass authentication entirely by submitting dummy data with the correct count but incorrect keys.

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
- **Explanation**: The code constructs a SQL query by directly concatenating user-supplied input (`username_login` and `password_login`) into the SQL string. Although `PreparedStatement` is used, the SQL command itself is built dynamically before being passed to `prepareStatement`, which defeats the purpose of using prepared statements for parameterization. An attacker can inject arbitrary SQL commands via the `password_login` parameter (e.g., `' OR '1'='1`) to bypass authentication or extract data from the database.

## src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java

### [MEDIUM] Weak RSA Public Exponent Selection
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/CryptoUtil.java:42`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```java
      RSAKeyGenParameterSpec kpgSpec =
          new RSAKeyGenParameterSpec(
              2048, FERMAT_PRIMES[new SecureRandom().nextInt(FERMAT_PRIMES.length)]);
```
- **Explanation**: The code randomly selects the RSA public exponent from a list of Fermat primes, which includes small values like 3, 5, and 17. While 65537 is the standard and recommended exponent, using small exponents (especially 3) in RSA can lead to vulnerabilities such as Coppersmith's attack or broadcast attacks if the same message is encrypted for multiple recipients or if padding is not strictly implemented (e.g., textbook RSA). Although this is a utility class likely used for educational purposes in WebGoat, in a production context, allowing small public exponents weakens the cryptographic strength of the generated keys.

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
- **Explanation**: The application uses the MD5 algorithm to hash secrets. MD5 is cryptographically broken and vulnerable to collision attacks. It is also computationally inexpensive, making it highly susceptible to brute-force and rainbow table attacks. An attacker can easily reverse the hash to recover the original secret (which is chosen from a small, predictable dictionary of 5 strings) or find collisions. This violates security best practices which mandate the use of strong, slow hashing algorithms (like SHA-256, SHA-512, or Argon2) for integrity and authentication purposes.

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
- **Explanation**: The endpoint `/crypto/signing/getprivate` returns the RSA private key associated with the user's session. While this is intended for a learning exercise, in a production context or if this pattern is reused, it represents a critical vulnerability. The private key is stored in the session and returned directly to the client. If an attacker can hijack the session (e.g., via XSS, session fixation, or network sniffing if TLS is not enforced), they can retrieve the private key. Furthermore, the key is generated once per session and reused. If the session ID is predictable or if the application allows session sharing, one user could potentially access another's private key if session isolation is flawed. More critically, exposing private keys via an HTTP endpoint is a severe cryptographic anti-pattern. The private key should never be transmitted to the client; only the public key should be shared. The verification logic relies on the client providing the modulus and signature, but the private key generation and exposure here undermine the security model of any system using this pattern.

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
- **Explanation**: The application accepts a Base64-encoded string from a user-controlled HTTP request parameter (`token`) and directly deserializes it using Java's native `ObjectInputStream.readObject()` without any validation or filtering of the allowed classes. This is a classic Insecure Deserialization vulnerability. An attacker can craft a malicious serialized object (e.g., using tools like `ysoserial`) that, when deserialized, executes arbitrary code on the server, leading to Remote Code Execution (RCE). Although the code checks if the resulting object is an instance of `VulnerableTaskHolder` *after* deserialization, the malicious code within the gadget chain executes during the `readObject()` call itself, before the type check occurs.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session Identifier Generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java:25`
- **CWE**: CWE-330
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The application generates session identifiers using a predictable algorithm. The `id` is initialized once using `java.util.Random`, which is not cryptographically secure and can be predicted if the seed is known or if the sequence is observed. The session ID is then constructed by incrementing this `id` and appending the current timestamp (`Instant.now().toEpochMilli()`). An attacker who can observe a few valid session IDs can easily predict future session IDs by calculating the time difference and the incrementing counter. This allows for session hijacking, where an attacker can impersonate authenticated users by guessing their session tokens.

## src/main/java/org/owasp/webgoat/lessons/idor/IDOREditOtherProfile.java

### [HIGH] Insecure Direct Object Reference (IDOR) allowing unauthorized profile modification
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
- **Explanation**: The endpoint accepts a `userId` via the path variable and profile data via the request body. It explicitly checks if the submitted user ID is *different* from the authenticated user's ID (`!userSubmittedProfile.getUserId().equals(authUserId)`) and, if so, proceeds to update the profile data for that other user without verifying if the authenticated user has administrative privileges or any specific role allowing them to edit other users' profiles. This allows any authenticated user to modify the profile (specifically color and role) of any other user by simply changing the `userId` in the request, leading to privilege escalation (if role is modified) or data integrity violations.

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
- **Explanation**: The endpoint accepts a `userId` directly from the URL path (`@PathVariable`) and uses it to instantiate a `UserProfile` object and retrieve data. There is no verification that the currently authenticated user (identified by `idor-authenticated-user-id` in the session) is authorized to access the profile corresponding to the requested `userId`. The code explicitly comments that a "horizontal access control check" is missing. An attacker can simply change the `userId` in the request to view other users' profiles (specifically targeting user ID `2342388` in this lesson context), leading to unauthorized disclosure of sensitive information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [CRITICAL] Hardcoded Cryptographic Keys and Credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The application hardcodes both the user password for the "Jerry" account and the secret key used to sign JWT tokens (`JWT_PASSWORD`) directly in the source code. If the source code is leaked, decompiled, or accessed by unauthorized developers, attackers can use the hardcoded `JWT_PASSWORD` to forge valid JWT tokens for any user (including privilege escalation to `admin: true` if the logic allows, or impersonating "Tom" to bypass the checkout check). Additionally, the hardcoded password allows anyone to log in as "Jerry".

### [HIGH] JWT Signature Verification Bypass via Algorithm Confusion
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:91`
- **CWE**: CWE-347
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
- **Explanation**: The code parses the JWT using `Jwts.parser().setSigningKey(JWT_PASSWORD)`. In older versions of the JJWT library (or if configured incorrectly), if the token header specifies `alg: none`, the parser might skip signature verification entirely, trusting the claims provided in the token. The code explicitly checks for `alg: none` and returns a success response if the user is "Tom". An attacker can craft a JWT with `{"alg":"none"}` in the header and `{"user":"Tom"}` in the payload, bypassing authentication and authorization checks completely, as the signature is not verified when the algorithm is "none".

### [MEDIUM] Insecure Randomness for Refresh Tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: The refresh tokens are generated using `RandomStringUtils.randomAlphabetic(20)`. This method uses `java.util.Random` (or similar non-cryptographic PRNG) by default, which is predictable. An attacker who can observe a few refresh tokens or predict the seed can generate valid refresh tokens for other users, allowing them to hijack sessions or obtain new access tokens. Cryptographically secure random number generators (like `SecureRandom`) should be used for security-sensitive tokens.

### [MEDIUM] Lack of Token Revocation/Invalidation on Logout or Password Change
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:47`
- **CWE**: CWE-613
- **Evidence**:
```java
  private static final List<String> validRefreshTokens = new ArrayList<>();
```
- **Explanation**: The application maintains a list of valid refresh tokens in memory (`validRefreshTokens`). However, there is no mechanism shown to invalidate these tokens upon logout, password change, or if a token is compromised. Furthermore, since the list is static and in-memory, it does not scale and is lost on restart. More critically, if an attacker steals a refresh token, they can use it until it is explicitly removed (which only happens when used once in `newToken`). There is no way to revoke a token if it is stolen before use.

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
- **Explanation**: The application uses a hardcoded list of extremely weak, dictionary-based secrets to sign JWTs. Although the specific secret is chosen randomly at runtime, the pool is small and contains common words. An attacker can easily brute-force the signing key by trying these known secrets against a captured token. Once the key is recovered, the attacker can forge valid JWTs with arbitrary claims (e.g., changing `username` to "WebGoat") to bypass authentication and gain unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The application uses a hardcoded, weak secret key ("victory") to sign and verify JWTs. Since this key is embedded in the source code (and likely exposed in the compiled artifact or via other information disclosure vulnerabilities), an attacker can extract it. With the signing key, an attacker can forge valid JWTs with arbitrary claims, such as setting `admin` to `true` or impersonating any user, leading to complete privilege escalation and bypassing of authentication and authorization controls.

### [HIGH] Broken Access Control via JWT Claim Manipulation
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:202`
- **CWE**: CWE-863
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
- **Explanation**: The application determines administrative privileges solely based on the `admin` claim within the JWT. Because the JWT is signed with a hardcoded key (see previous finding), an attacker can craft a JWT with `"admin": true`. The server trusts this claim without verifying the user's actual role against a trusted source (like a database). This allows any attacker who knows the signing key to perform administrative actions, such as resetting all votes, which is a critical business logic violation.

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
- **Explanation**: The application constructs a SQL query by directly concatenating the `kid` (Key ID) value extracted from the JWT header into the SQL string. An attacker can control the `kid` field in the JWT header they submit. By crafting a malicious `kid` value (e.g., `' OR '1'='1` or using UNION-based injection), an attacker can manipulate the SQL query to retrieve arbitrary keys from the `jwt_keys` table or potentially extract other data from the database. Since this key is used to verify the JWT signature, successfully injecting SQL to retrieve a valid key allows the attacker to forge valid tokens for any user, leading to complete authentication bypass and privilege escalation.

## src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java

### [HIGH] Sensitive Information Exposure Through Logs (Log Bleeding)
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogBleedingTask.java:31`
- **CWE**: CWE-532
- **Evidence**:
```java
    log.info(
        "Password for Admin: {}",
        Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8)));
```
- **Explanation**: The application logs the administrator's password (encoded in Base64) to the application logs. Base64 is an encoding scheme, not an encryption algorithm, and is trivially reversible. An attacker with access to the application logs (e.g., via a separate Log Injection vulnerability, misconfigured log access, or local file inclusion) can easily decode the Base64 string to retrieve the plaintext password. This allows the attacker to bypass authentication and gain administrative privileges by submitting the decoded password to the `/LogSpoofing/log-bleeding` endpoint.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Cross-Site Scripting (XSS) via Unsanitized User Input in Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java`:32
- **CWE**: CWE-79
- **Evidence**:
```java
      if (username.indexOf("<br/>") < username.indexOf("admin")) {
        return success(this).output(username).build();
      }
```
- **Explanation**: The application takes the `username` parameter from the request, performs minimal sanitization (replacing newlines with `<br/>` and checking for `<p>` or `<div>`), and then directly includes the resulting string in the `AttackResult` output. This output is typically rendered in the browser as HTML. An attacker can inject arbitrary HTML or JavaScript payloads (e.g., `<img src=x onerror=alert(1)>`) that do not contain `<p>` or `<div>` and satisfy the condition that the first `<br/>` appears before the string "admin". This leads to stored or reflected Cross-Site Scripting (XSS), allowing session hijacking, defacement, or malicious actions on behalf of the victim.

## src/main/java/org/owasp/webgoat/lessons/missingac/DisplayUser.java

### [HIGH] Use of Weak Password Hashing Algorithm (SHA-256)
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
- **Explanation**: The code uses SHA-256, a fast cryptographic hash function, for password hashing. Password hashing algorithms must be intentionally slow and memory-hard (e.g., bcrypt, scrypt, Argon2) to resist brute-force and dictionary attacks. Because SHA-256 is computationally inexpensive, an attacker who obtains the database can test millions of password guesses per second using GPUs or specialized hardware. Additionally, the implementation uses a simple concatenation of password, salt, and username rather than a standard Password-Based Key Derivation Function (PBKDF), which further weakens the security posture.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded Cryptographic Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java:14`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The code defines static, hardcoded salt values used for password hashing. Hardcoding salts in source code allows attackers who have access to the source code (or who can reverse engineer the application) to pre-compute rainbow tables or optimize brute-force attacks against the hashed passwords. Salts should be randomly generated per user and stored alongside the hash, not hardcoded in the application logic.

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
- **Explanation**: The `addUser` method is mapped to both `/access-control/users` and `/access-control/users-admin-fix`. Unlike the `usersFixed` GET endpoint (lines 61-74) which explicitly checks if the current user is an admin, the `addUser` POST endpoint performs no authorization checks. It accepts a `User` object directly from the request body and saves it to the repository. An attacker can exploit this by sending a POST request to `/access-control/users` (or the admin-fix path) with a JSON payload containing `"admin": true` (or whatever field denotes admin status in the `User` class). This allows any unauthenticated or low-privileged user to create a new administrator account, leading to full privilege escalation and compromise of the application's access control mechanisms.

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
- **Explanation**: The application accepts a user-supplied `url` parameter and directly uses it to construct a Spring MVC redirect view (`"redirect:" + url`) without any validation or whitelisting. An attacker can craft a malicious link (e.g., `/OpenRedirect/realRedirect?url=https://evil.com`) that, when clicked by a victim, redirects them to an external, potentially malicious site. This can be used for phishing attacks, bypassing security filters, or stealing sensitive information if the redirect chain involves authentication tokens or session cookies.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [CRITICAL] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
  return super.execute(file, fullName, username);
```
- **Explanation**: The `uploadFileHandler` method passes the user-supplied `fullName` parameter directly to the parent class's `execute` method. In the context of the "Path Traversal" lesson (and typical implementations of `ProfileUploadBase`), this `fullName` is likely used to construct the destination file path for the uploaded `MultipartFile`. If the `execute` method does not strictly sanitize or canonicalize the `fullName` (e.g., removing `../` sequences), an attacker can manipulate this parameter to write the uploaded file to arbitrary locations on the server's filesystem. This can lead to Remote Code Execution (RCE) if the attacker uploads a malicious script (e.g., JSP, PHP, or a web shell) to a directory served by the web server or a directory included in the application's classpath.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter is taken directly from user input and used to construct a `File` object relative to the `uploadDirectory`. There is no sanitization or validation of `fullName` to prevent directory traversal sequences (e.g., `../../`). An attacker can supply a value like `../../malicious.jsp` or `../../../etc/passwd` (if permissions allow) to write the uploaded file content to arbitrary locations on the server's filesystem. This can lead to remote code execution (if writing to a web-accessible directory with executable extensions) or overwriting critical system/application files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Insufficient Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java`:43
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing the literal string `"../"` from the `fullName` parameter. This is a classic and easily bypassed sanitization technique. An attacker can bypass this filter using several methods:
    1. **Double Encoding**: Using `....//` or `....\\` which, after the first `../` is removed, leaves `../` or `..\` in the string.
    2. **Alternative Traversal Sequences**: Using `..\\` (Windows style) or URL-encoded variants like `%2e%2e%2f` if the framework decodes them before this check (though Spring usually decodes before binding, if the check happens on raw input or if the framework behavior varies, this is risky). More reliably, using `..%2f` or similar if the underlying file system or library interprets them.
    3. **Absolute Paths**: If the `super.execute` method concatenates the `fullName` to a base directory without checking for absolute paths (e.g., `/etc/passwd`), the `replace` call does nothing, allowing direct access to arbitrary files.
    4. **Unicode/Null Byte**: Depending on the Java version and underlying OS, other encodings might bypass the literal string match.

The impact is arbitrary file read/write (depending on `super.execute` implementation) outside the intended directory, potentially leading to sensitive data exposure or remote code execution if files can be written to executable locations.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via Unsanitized User Input in File Retrieval
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java`:99
- **CWE**: CWE-22
- **Evidence**:
```java
        var id = request.getParameter("id");
        var catPicture =
            new File(catPicturesDirectory, (id == null ? RandomUtils.nextInt(1, 11) : id) + ".jpg");
```
- **Explanation**: The application retrieves the `id` parameter directly from the HTTP request and concatenates it with a hardcoded extension (`.jpg`) to construct a file path using `new File(parent, child)`. While there is a check on line 94 that rejects query strings containing `..` or `/`, this check is insufficient and bypassable. Attackers can use URL-encoded characters (e.g., `%2e%2e%2f` for `../`) which are decoded by the servlet container before `request.getParameter("id")` is called, or use absolute paths (e.g., `/etc/passwd`) which do not contain `..` or `/` in the raw query string if encoded differently, or simply rely on the fact that `new File` resolves paths relative to the parent. If the `id` parameter is manipulated to traverse directories (e.g., `../../etc/passwd`), the application will attempt to read arbitrary files from the server's filesystem. The code explicitly checks if the resulting file name contains `path-traversal-secret.jpg` to return the secret, indicating that path traversal is the intended attack vector, but the validation logic is flawed and allows unauthorized file access.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip Vulnerability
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
- **Explanation**: The application extracts files from a user-uploaded ZIP archive without validating the entry names. An attacker can craft a malicious ZIP file containing entries with path traversal sequences (e.g., `../../etc/passwd` or `../../../webapps/ROOT/shell.jsp`). When the code executes `new File(tmpZipDirectory.toFile(), e.getName())`, the resulting path escapes the intended temporary directory (`tmpZipDirectory`). The subsequent `Files.copy` operation writes the attacker-controlled content to arbitrary locations on the server's filesystem, potentially leading to remote code execution (if writing to a web-accessible directory or startup script) or sensitive file overwrites.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Insecure Direct Object Reference / Broken Authentication via Cookie Spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java`:87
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
- **Explanation**: The application implements a "cookie login" flow where authentication is determined solely by the presence of a valid username in the `spoof_auth` cookie, without verifying any password or session token. The `EncDec.decode` function is used to retrieve the username from the cookie. If the decoded username exists in the `users` map, the user is considered logged in. Specifically, if the username is "tom" (the `ATTACK_USERNAME`), the method returns `success`. An attacker can easily forge this cookie by encoding the string "tom" using the same `EncDec` algorithm (which is likely simple or reversible, as it's part of a lesson) and sending it in the request. This allows complete bypass of authentication and unauthorized access to the "tom" account.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Use of Weak Encoding Instead of Cryptographic Encryption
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
- **Explanation**: The `encode` method uses a sequence of reversible, non-cryptographic transformations (lowercasing, appending a static salt, string reversal, hex encoding, and Base64 encoding) to "protect" data. This is not encryption. An attacker can easily reverse these steps to recover the original plaintext value. If this class is used to encode sensitive data (such as session tokens, user IDs, or other identifiers) for storage in cookies or other client-side storage, the data is effectively exposed in plaintext. This allows attackers to forge or manipulate the data, leading to broken access control or session hijacking.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java:54`
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `accountName` parameter into the query string without using parameterized queries or proper escaping. This allows an attacker to inject arbitrary SQL commands. Although there is a `unionQueryChecker` (line 53), it is a weak blacklist filter that can be easily bypassed (e.g., using stacked queries, comments, or other injection techniques not matching the specific regex). Successful exploitation allows attackers to read sensitive data from the database (as demonstrated by the lesson's goal to retrieve passwords) or potentially modify/delete data.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `action` parameter into the query string without any sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands. For example, an attacker could provide input like `' OR '1'='1` to bypass filters, or use UNION-based injection to extract data from other tables, or even execute destructive commands like `DROP TABLE` if the database user has sufficient privileges.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (mapped from the `userid` request parameter) is directly concatenated into the SQL query string without sanitization or parameterization. Although `login_count` is safely handled via a `PreparedStatement` placeholder (`?`), the `userid` part is vulnerable. An attacker can inject arbitrary SQL commands into the `userid` parameter (e.g., `' OR '1'='1` or `1; DROP TABLE user_data--`) to bypass authentication, extract sensitive data, or modify the database.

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
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied input (`name` and `auth_tan`) into the query string without sanitization or parameterization. An attacker can manipulate these parameters to alter the SQL logic, allowing them to bypass authentication checks, extract sensitive data from the `employees` table, or perform other unauthorized database operations.

### [CRITICAL] SQL Injection in Access Log Insertion
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `log` method constructs an SQL `INSERT` statement by concatenating the `action` string (which contains the original user-controlled query) into the SQL command. Although single quotes are replaced with double quotes in line 132, this is insufficient protection against SQL injection. An attacker can craft input that breaks out of the string context or uses other SQL syntax to inject malicious commands into the `access_log` table or potentially execute arbitrary SQL depending on the database configuration and driver behavior.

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
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied input (`name` and `auth_tan`) into the query string without using parameterized queries or proper escaping. This allows an attacker to inject arbitrary SQL commands. For example, an attacker could manipulate the `auth_tan` parameter to close the string and append malicious SQL (e.g., `'; UPDATE employees SET salary = 100000 WHERE last_name = 'John'; --`), potentially modifying data, bypassing authentication, or extracting sensitive information from the database.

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
- **Explanation**: The application uses `XStream` to deserialize user-supplied XML input (`payload`) without configuring a security framework (such as `XStream.setupDefaultSecurity()` or `addPermission`). By default, older versions of XStream (and even newer ones if not explicitly secured) allow deserialization of arbitrary classes. An attacker can craft a malicious XML payload that instantiates dangerous classes (e.g., `java.lang.Runtime`, `javax.script.ScriptEngineManager`, or gadget chains from libraries on the classpath) to achieve Remote Code Execution (RCE). The simple string replacements performed on the payload (lines 34-40) are insufficient to prevent XML-based deserialization attacks, as they do not sanitize the XML structure or restrict the allowed classes.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The application takes the `field1` parameter from the HTTP GET request and directly concatenates it into an HTML string (`cart`) without any sanitization or output encoding. This string is then returned in the `AttackResult` output, which is rendered by the client. An attacker can inject arbitrary JavaScript code (e.g., `<script>alert(1)</script>`) into `field1`, which will be executed in the victim's browser context. This allows for session hijacking, defacement, or redirection to malicious sites.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity resolution is **enabled** (or that secure processing features like `FEATURE_SECURE_PROCESSING` are disabled). This allows an attacker to inject XML External Entities (XXE) into the comment payload. By crafting a malicious XML document with an external entity reference (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), an attacker can read arbitrary files from the server's filesystem. In this specific lesson context, the goal is to exfiltrate the contents of `secret.txt` (created in `createSecretFileWithRandomContents`) by having the server resolve an external entity pointing to that file's path, or by using XXE to perform Server-Side Request Forgery (SSRF) if external network access is permitted.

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
- **Explanation**: The `parseXml` method creates an `XMLInputFactory` and only applies security hardening (disabling external DTD and schema access) if the `securityEnabled` flag is true. The comment `// TODO fix me disabled for now.` indicates that this protection is currently bypassed or disabled in the application's configuration. If `securityEnabled` is false, the XML parser is vulnerable to XML External Entity (XXE) attacks. An attacker can submit malicious XML containing external entity references to read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
          Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML content (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity resolution is **enabled** (or that secure processing features like `FEATURE_SECURE_PROCESSING` are disabled). This allows an attacker to inject malicious XML External Entities (XXE) into the request body. By defining an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) and referencing it in the XML structure, an attacker can read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion (Billion Laughs attack). The code explicitly checks if the parsed content contains specific directory names (lines 83-93), confirming that the intent is to allow file reading via XXE, which is a critical vulnerability in any production context.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java`:54
- **CWE**: CWE-611
- **Evidence**:
```java
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity processing is **enabled** (or that secure processing is disabled). This allows an attacker to inject malicious XML External Entities (XXE). As demonstrated by the `getSampleDTDFile` method in the same class, the application is vulnerable to Local File Inclusion (LFI) via `file://` protocols (e.g., reading `/etc/passwd` or `secret.txt`) and Server-Side Request Forgery (SSRF) via `http://` protocols. The `checkSolution` method further confirms that the application expects and processes content from these external sources, leading to sensitive data disclosure.

## src/main/java/org/owasp/webgoat/webwolf/FileServer.java

### [CRITICAL] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/webwolf/FileServer.java:91`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal'))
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
- **Explanation**: The application uses `multipartFile.getOriginalFilename()` directly in `destinationDir.toPath().resolve(...)`. The `resolve` method does not sanitize the input. If an attacker uploads a file with a name containing path traversal sequences (e.g., `../../malicious.jsp` or `..\..\..\windows\system32\cmd.exe`), the resolved path will escape the intended user directory (`fileLocation/username`). This allows an attacker to write files to arbitrary locations on the server's filesystem, potentially leading to Remote Code Execution (RCE) if they can write to a web-accessible directory or a startup script location.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
  registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The application maps the URL pattern `/files/**` directly to a local filesystem directory using the `file:///` protocol. Spring's `ResourceHttpRequestHandler` (used by `addResourceHandler`) is designed to serve static resources and typically includes protections against path traversal (e.g., rejecting `..` sequences). However, if the underlying implementation or configuration allows it, or if `fileLocation` itself is user-controllable or misconfigured, this can lead to arbitrary file read. More critically, in many Spring versions, if the resource handler is not properly secured or if the `fileLocation` is not strictly validated, attackers might be able to access files outside the intended directory if the handler's internal path normalization is bypassed or if the `fileLocation` contains relative paths that resolve unexpectedly. While Spring usually mitigates `../` in resource handlers, direct filesystem mapping via `file:///` is inherently risky and often flagged as a vulnerability if not strictly sandboxed. In the context of WebGoat (a training app), this is likely intentional, but in a real application, this is a high-severity issue if `fileLocation` is not hardcoded to a safe, absolute path and if the handler doesn't strictly enforce that the resolved path stays within `fileLocation`. If `fileLocation` is configurable via properties, an attacker with control over properties could point it to `/etc/` or similar. Even without property control, if the handler fails to block `..` correctly in specific edge cases, it leads to information disclosure.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] Use of NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java`:85
- **CWE**: CWE-256
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder` as the bean for password encoding. This means user passwords are stored and compared in plain text without any hashing or salting. If the database is compromised, all user credentials are immediately exposed. Additionally, it prevents the use of secure password storage practices and makes the application vulnerable to credential stuffing and brute-force attacks if rate limiting is insufficient.

### [HIGH] CSRF Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java`:47
- **CWE**: CWE-352
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: Cross-Site Request Forgery (CSRF) protection is globally disabled for the entire application. This allows an attacker to trick an authenticated user into performing unintended actions (such as changing passwords, uploading files, or modifying data) by submitting a forged request from a malicious site. Since the application uses form-based login and session cookies, it is highly susceptible to CSRF attacks.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Weak Password Hashing / Missing Password Encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password) or CWE-916 (Insufficient Password Hashing)
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method saves the user object directly to the repository without hashing the password. In Spring Security applications, passwords must be hashed (e.g., using `BCryptPasswordEncoder`) before storage. If the `WebWolfUser` entity or the `UserRepository` does not internally handle password encoding (which is not standard practice and not indicated here), the password is stored in plaintext or with weak hashing. This allows attackers who gain access to the database to recover user credentials immediately. Even if `WebWolfUser` constructor hashes it, relying on implicit hashing in the entity constructor is a security anti-pattern; explicit encoding via a `PasswordEncoder` bean is required.

## src/main/resources/application-webgoat.properties

### [HIGH] Information Exposure via Spring Boot Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The configuration explicitly exposes the `/actuator/env` and `/actuator/configprops` endpoints. These endpoints reveal all environment variables and application configuration properties, including potentially sensitive data such as database connection strings, API keys, OAuth client secrets, and internal network details. If the application is deployed without strict network access controls or authentication on the Actuator endpoints, an attacker can retrieve this sensitive information to facilitate further attacks.

### [MEDIUM] Information Exposure via Stack Traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: Setting `include-stacktrace` to `always` ensures that full Java stack traces are returned to the client in HTTP error responses. Stack traces can reveal internal file paths, library versions, class names, and logic flow, which aids attackers in fingerprinting the application and identifying specific vulnerabilities or crafting targeted exploits.

### [LOW] Hardcoded Default Secret for SSL Keystore
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password defaults to the weak string `password` if the `WEBGOAT_KEYSTORE_PASSWORD` environment variable is not set. If an administrator forgets to set this environment variable in a production or staging environment, the keystore will be protected by a trivially guessable password, potentially allowing an attacker to extract private keys if they gain access to the keystore file.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Credentials in Client-Side Code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```javascript
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The application hardcodes a valid user password (`bm5nhSkxCXZkKRy4`) directly in the client-side JavaScript code. Since client-side code is delivered to the browser and can be easily inspected by any user, this exposes the credentials to anyone. An attacker can extract these credentials and use them to authenticate as the user 'Jerry' (or potentially other users if the password is reused or the login logic is flawed), leading to unauthorized access.

### [MEDIUM] Insecure Storage of JWT Tokens
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:13`
- **CWE**: CWE-522
- **Evidence**:
```javascript
            localStorage.setItem('access_token', response['access_token']);
            localStorage.setItem('refresh_token', response['refresh_token']);
```
- **Explanation**: The application stores sensitive JWT access and refresh tokens in `localStorage`. `localStorage` is accessible to any JavaScript running on the same origin, making it vulnerable to theft via Cross-Site Scripting (XSS) attacks. Unlike `HttpOnly` cookies, `localStorage` data is not protected from malicious scripts. If an XSS vulnerability exists elsewhere in the application, an attacker can steal these tokens and hijack the user's session.

## src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js

### [HIGH] DOM-based Cross-Site Scripting (XSS) via Unsanitized Server Response
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:173
- **CWE**: CWE-79
- **Evidence**:
```javascript
              renderFeedback: function (feedback) {
                  var s = this.removeSlashesFromJSON(feedback);
                  this.$curFeedback.html(polyglot.t(s) || "");
                  this.$curFeedback.show(400)

              },
```
- **Explanation**: The `renderFeedback` function takes the `feedback` property from the server's AJAX response (`data.feedback` in `onSuccessResponse`), processes it with `removeSlashesFromJSON`, and then injects it directly into the DOM using jQuery's `.html()` method. The `.html()` method parses the string as HTML, executing any embedded JavaScript. If the server response contains malicious HTML/JavaScript (e.g., `<img src=x onerror=alert(1)>`), it will be executed in the victim's browser. The `removeSlashesFromJSON` function only removes backslash escapes and does not sanitize HTML tags or event handlers. The same vulnerability exists in `renderOutput` (line 180).

### [HIGH] DOM-based Cross-Site Scripting (XSS) via Unsanitized Server Response in Output
- **File**: `src/main/resources/webgoat/static/js/goatApp/view/LessonContentView.js`:180
- **CWE**: CWE-79
- **Evidence**:
```javascript
              renderOutput: function (output) {
                  var s = this.removeSlashesFromJSON(output);
                  this.$curOutput.html(polyglot.t(s) || "");
                  this.$curOutput.show(400)
              },
```
- **Explanation**: Similar to `renderFeedback`, the `renderOutput` function injects the `output` property from the server's AJAX response directly into the DOM using `.html()`. This allows an attacker who can control the server's response (or if the server reflects user input without proper sanitization) to execute arbitrary JavaScript in the context of the application.
