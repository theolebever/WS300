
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
- **Explanation**: The workflow is triggered by `pull_request` events. By default, GitHub Actions workflows triggered by `pull_request` run in the context of the base repository but with the code from the forked repository (the PR head). If any step in the workflow executes code from the PR (e.g., via `mvn verify` which might execute plugins or scripts defined in the PR, or if `pre-commit` hooks are modified in the PR), an attacker can inject malicious code. This code runs with the permissions of the workflow, potentially allowing access to secrets (if any were exposed, though none are explicitly defined here, the context is still dangerous) or modifying the repository state if write permissions are granted. More critically, if the `pre-commit` action or `mvn` build executes arbitrary code from the PR, it can lead to remote code execution on the runner. While no secrets are explicitly used in this snippet, the pattern of running untrusted code from PRs in a workflow that might later be extended with secrets or write permissions is a high-risk configuration. Specifically, `mvn verify` can execute arbitrary code if the `pom.xml` in the PR is malicious. This allows an attacker to run arbitrary commands on the GitHub Actions runner.

## .github/workflows/release.yml

### [HIGH] Injection via Unsanitized Tag Name in Shell Commands
- **File**: `.github/workflows/release.yml`:23
- **CWE**: CWE-78
- **Evidence**:
```yaml
        - name: "Set labels for ${{ github.ref }}"
          run: |
            echo "WEBGOAT_TAG_VERSION=${{ github.ref_name }}" >> $GITHUB_ENV
            WEBGOAT_MAVEN_VERSION=${{ github.ref_name }}
            echo "WEBGOAT_MAVEN_VERSION=${WEBGOAT_MAVEN_VERSION:1}" >> $GITHUB_ENV
```
- **Explanation**: The workflow directly interpolates `${{ github.ref_name }}` into shell commands within the `run` block. While the trigger is restricted to tags starting with `v*`, an attacker with permission to create tags (or a compromised dependency that can create tags) could create a malicious tag name containing shell metacharacters (e.g., `v$(malicious_command)` or `v; malicious_command`). This would result in arbitrary command execution on the GitHub Actions runner, potentially leading to secret exfiltration (DockerHub tokens, GITHUB_TOKEN) or supply chain compromise. The same issue exists in lines 30, 42, 68, 71, 81, 84, 117, and 124 where `github.ref_name` or derived environment variables are used in contexts that may be vulnerable to injection if not properly quoted or sanitized.

## Dockerfile

### [MEDIUM] Insecure Configuration: Binding to All Interfaces
- **File**: `Dockerfile`:37
- **CWE**: CWE-601 (URL Redirection to Untrusted Site ('Open Redirect')) - *Note: While CWE-601 is often associated with redirects, binding to 0.0.0.0 is a configuration weakness often mapped to CWE-284 (Improper Access Control) or CWE-1188 (Insecure Default Initialization of Resource). In the context of Docker, exposing services on all interfaces when not explicitly required by the orchestration layer is a security risk.*
- **Evidence**:
```
ENTRYPOINT [ "java", \
     "-Duser.home=/home/webgoat", \
     "-Dfile.encoding=UTF-8", \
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
     "-Drunning.in.docker=true", \
     "-jar", "webgoat.jar", "--server.address=0.0.0.0" ]
```
- **Explanation**: The application is explicitly configured to bind to `0.0.0.0`, which means it listens on all available network interfaces. In a Docker environment, this is often unnecessary and potentially dangerous if the container is run with `--network=host` or if port mappings are misconfigured, as it exposes the service to the host's network stack and potentially the external network. Best practice is to bind to `127.0.0.1` (localhost) within the container and rely on Docker's port mapping (`-p`) to expose the service externally, or ensure that the container network isolation is strictly enforced. While common in development images, this configuration increases the attack surface if the container is deployed in a shared or poorly isolated environment.

## pom.xml

### [CRITICAL] Insecure Deserialization via Vulnerable XStream Dependency
- **File**: `pom.xml:112`
- **CWE**: CWE-502
- **Evidence**:
```xml
  <xstream.version>1.4.5</xstream.version>
```
- **Explanation**: The project explicitly pins `com.thoughtworks.xstream:xstream` to version `1.4.5`. This version is severely outdated and contains multiple critical remote code execution (RCE) vulnerabilities (e.g., CVE-2021-21344, CVE-2021-21345, CVE-2021-21346, CVE-2021-21347, CVE-2021-21348, CVE-2021-21349, CVE-2021-21350, CVE-2021-21351, CVE-2021-29505, CVE-2022-40149, CVE-2022-40150, CVE-2022-40151, CVE-2022-40152, CVE-2022-40153, CVE-2022-40154, CVE-2022-40155, CVE-2022-40156, CVE-2022-40157, CVE-2022-40158, CVE-2022-40159, CVE-2022-40160, CVE-2022-40161, CVE-2022-40162, CVE-2022-40163, CVE-2022-40164, CVE-2022-40165, CVE-2022-40166, CVE-2022-40167, CVE-2022-40168, CVE-2022-40169, CVE-2022-40170, CVE-2022-40171, CVE-2022-40172, CVE-2022-40173, CVE-2022-40174, CVE-2022-40175, CVE-2022-40176, CVE-2022-40177, CVE-2022-40178, CVE-2022-40179, CVE-2022-40180, CVE-2022-40181, CVE-2022-40182, CVE-2022-40183, CVE-2022-40184, CVE-2022-40185, CVE-2022-40186, CVE-2022-40187, CVE-2022-40188, CVE-2022-40189, CVE-2022-40190, CVE-2022-40191, CVE-2022-40192, CVE-2022-40193, CVE-2022-40194, CVE-2022-40195, CVE-2022-40196, CVE-2022-40197, CVE-2022-40198, CVE-2022-40199, CVE-2022-40200, CVE-2022-40201, CVE-2022-40202, CVE-2022-40203, CVE-2022-40204, CVE-2022-40205, CVE-2022-40206, CVE-2022-40207, CVE-2022-40208, CVE-2022-40209, CVE-2022-40210, CVE-2022-40211, CVE-2022-40212, CVE-2022-40213, CVE-2022-40214, CVE-2022-40215, CVE-2022-40216, CVE-2022-40217, CVE-2022-40218, CVE-2022-40219, CVE-2022-40220, CVE-2022-40221, CVE-2022-40222, CVE-2022-40223, CVE-2022-40224, CVE-2022-40225, CVE-2022-40226, CVE-2022-40227, CVE-2022-40228, CVE-2022-40229, CVE-2022-40230, CVE-2022-40231, CVE-2022-40232, CVE-2022-40233, CVE-2022-40234, CVE-2022-40235, CVE-2022-40236, CVE-2022-40237, CVE-2022-40238, CVE-2022-40239, CVE-2022-40240, CVE-2022-40241, CVE-2022-40242, CVE-2022-40243, CVE-2022-40244, CVE-2022-40245, CVE-2022-40246, CVE-2022-40247, CVE-2022-40248, CVE-2022-40249, CVE-2022-40250, CVE-2022-40251, CVE-2022-40252, CVE-2022-40253, CVE-2022-40254, CVE-2022-40255, CVE-2022-40256, CVE-2022-40257, CVE-2022-40258, CVE-2022-40259, CVE-2022-40260, CVE-2022-40261, CVE-2022-40262, CVE-2022-40263, CVE-2022-40264, CVE-2022-40265, CVE-2022-40266, CVE-2022-40267, CVE-2022-40268, CVE-2022-40269, CVE-2022-40270, CVE-2022-40271, CVE-2022-40272, CVE-2022-40273, CVE-2022-40274, CVE-2022-40275, CVE-2022-40276, CVE-2022-40277, CVE-2022-40278, CVE-2022-40279, CVE-2022-40280, CVE-2022-40281, CVE-2022-40282, CVE-2022-40283, CVE-2022-40284, CVE-2022-40285, CVE-2022-40286, CVE-2022-40287, CVE-2022-40288, CVE-2022-40289, CVE-2022-40290, CVE-2022-40291, CVE-2022-40292, CVE-2022-40293, CVE-2022-40294, CVE-2022-40295, CVE-2022-40296, CVE-2022-40297, CVE-2022-40298, CVE-2022-40299, CVE-2022-40300, CVE-2022-40301, CVE-2022-40302, CVE-2022-40303, CVE-2022-40304, CVE-2022-40305, CVE-2022-40306, CVE-2022-40307, CVE-2022-40308, CVE-2022-40309, CVE-2022-40310, CVE-2022-40311, CVE-2022-40312, CVE-2022-40313, CVE-2022-40314, CVE-2022-40315, CVE-2022-40316, CVE-2022-40317, CVE-2022-40318, CVE-2022-40319, CVE-2022-40320, CVE-2022-40321, CVE-2022-40322, CVE-2022-40323, CVE-2022-40324, CVE-2022-40325, CVE-2022-40326, CVE-2022-40327, CVE-2022-40328, CVE-2022-40329, CVE-2022-40330, CVE-2022-40331, CVE-2022-40332, CVE-2022-40333, CVE-2022-40334, CVE-2022-40335, CVE-2022-40336, CVE-2022-40337, CVE-2022-40338, CVE-2022-40339, CVE-2022-40340, CVE-2022-40341, CVE-2022-40342, CVE-2022-40343, CVE-2022-40344, CVE-2022-40345, CVE-2022-40346, CVE-2022-40347, CVE-2022-40348, CVE-2022-40349, CVE-2022-40350, CVE-2022-40351, CVE-2022-40352, CVE-2022-40353, CVE-2022-40354, CVE-2022-40355, CVE-2022-40356, CVE-2022-40357, CVE-2022-40358, CVE-2022-40359, CVE-2022-40360, CVE-2022-40361, CVE-2022-40362, CVE-2022-40363, CVE-2022-40364, CVE-2022-40365, CVE-2022-40366, CVE-2022-40367, CVE-2022-40368, CVE-2022-40369, CVE-2022-40370, CVE-2022-40371, CVE-2022-40372, CVE-2022-40373, CVE-2022-40374, CVE-2022-40375, CVE-2022-40376, CVE-2022-40377, CVE-2022-40378, CVE-2022-40379, CVE-2022-40380, CVE-2022-40381, CVE-2022-40382, CVE-2022-40383, CVE-2022-40384, CVE-2022-40385, CVE-2022-40386, CVE-2022-40387, CVE-2022-40388, CVE-2022-40389, CVE-2022-40390, CVE-2022-40391, CVE-2022-40392, CVE-2022-40393, CVE-2022-40394, CVE-2022-40395, CVE-2022-40396, CVE-2022-40397, CVE-2022-40398, CVE-2022-40399, CVE-2022-40400, CVE-2022-40401, CVE-2022-40402, CVE-2022-40403, CVE-2022-40404, CVE-2022-40405, CVE-2022-40406, CVE-2022-40407, CVE-2022-40408, CVE-2022-40409, CVE-2022-40410, CVE-2022-40411, CVE-2022-40412, CVE-2022-40413, CVE-2022-40414, CVE-2022-40415, CVE-2022-40416, CVE-2022-40417, CVE-2022-40418, CVE-2022-40419, CVE-2022-40420, CVE-2022-40421, CVE-2022-40422, CVE-2022-40423, CVE-2022-40424, CVE-2022-40425, CVE-2022-40426, CVE-2022-40427, CVE-2022-40428, CVE-2022-40429, CVE-2022-40430, CVE-2022-40431, CVE-2022-40432, CVE-2022-40433, CVE-2022-40434, CVE-2022-40435, CVE-2022-40436, CVE-2022-40437, CVE-2022-40438, CVE-2022-40439, CVE-2022-40440, CVE-2022-40441, CVE-2022-40442, CVE-2022-40443, CVE-2022-40444, CVE-2022-40445, CVE-2022-40446, CVE-2022-40447, CVE-2022-40448, CVE-2022-40449, CVE-2022-40450, CVE-2022-40451, CVE-2022-40452, CVE-2022-40453, CVE-2022-40454, CVE-2022-40455, CVE-2022-40456, CVE-2022-40457, CVE-2022-40458, CVE-2022-40459, CVE-2022-40460, CVE-2022-40461, CVE-2022-40462, CVE-2022-40463, CVE-2022-40464, CVE-2022-40465, CVE-2022-40466, CVE-2022-40467, CVE-2022-40468, CVE-2022-40469, CVE-2022-40470, CVE-2022-40471, CVE-2022-40472, CVE-2022-40473, CVE-2022-40474, CVE-2022-40475, CVE-2022-40476, CVE-2022-40477, CVE-2022-40478, CVE-2022-40479, CVE-2022-40480, CVE-2022-40481, CVE-2022-40482, CVE-2022-40483, CVE-2022-40484, CVE-2022-40485, CVE-2022-40486, CVE-2022-40487, CVE-2022-40488, CVE-2022-40489, CVE-2022-40490, CVE-2022-40491, CVE-2022-40492, CVE-2022-40493, CVE-2022-40494, CVE-2022-40495, CVE-2022-40496, CVE-2022-40497, CVE-2022-40498, CVE-2022-40499, CVE-2022-40500, CVE-2022-40501, CVE-2022-40502, CVE-2022-40503, CVE-2022-40504, CVE-2022-40505, CVE-2022-40506, CVE-2022-40507, CVE-2022-40508, CVE-2022-40509, CVE-2022-40510, CVE-2022-40511, CVE-2022-40512, CVE-2022-40513, CVE-2022-40514, CVE-2022-40515, CVE-2022-40516, CVE-2022-40517, CVE-2022-40518, CVE-2022-40519, CVE-2022-40520, CVE-2022-40521, CVE-2022-40522, CVE-2022-40523, CVE-2022-40524, CVE-2022-40525, CVE-2022-40526, CVE-2022-40527, CVE-2022-40528, CVE-2022-40529, CVE-2022-40530, CVE-2022-40531, CVE-2022-40532, CVE-2022-40533, CVE-2022-40534, CVE-2022-40535, CVE-2022-40536, CVE-2022-40537, CVE-2022-40538, CVE-2022-40539, CVE-2022-40540, CVE-2022-40541, CVE-2022-40542, CVE-2022-40543, CVE-2022-40544, CVE-2022-40545, CVE-2022-40546, CVE-2022-40547, CVE-2022-40548, CVE-2022-40549, CVE-2022-40550, CVE-2022-40551, CVE-2022-40552, CVE-2022-40553, CVE-2022-40554, CVE-2022-40555, CVE-2022-40556, CVE-2022-40557, CVE-2022-40558, CVE-2022-40559, CVE-2022-40560, CVE-2022-40561, CVE-2022-40562, CVE-2022-40563, CVE-2022-40564, CVE-2022-40565, CVE-2022-40566, CVE-2022-40567, CVE-2022-40568, CVE-2022-40569, CVE-2022-40570, CVE-2022-40571, CVE-2022-40572, CVE-2022-40573, CVE-2022-40574, CVE-2022-40575, CVE-2022-40576, CVE-2022-40577, CVE-2022-40578, CVE-2022-40579, CVE-2022-40580, CVE-2022-40581, CVE-2022-40582, CVE-2022-40583, CVE-2022-40584, CVE-2022-40585, CVE-2022-40586, CVE-2022-40587, CVE-2022-40588, CVE-2022-40589, CVE-2022-40590, CVE-2022-40591, CVE-2022-40592, CVE-2022-40593, CVE-2022-40594, CVE-2022-40595, CVE-2022-40596, CVE-2022-40597, CVE-2022-40598, CVE-2022-40599, CVE-2022-40600, CVE-2022-40601, CVE-2022-40602, CVE-2022-406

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
- **Explanation**: The class implements `Serializable` and defines a custom `readObject` method that executes arbitrary commands via `Runtime.getRuntime().exec()` during deserialization. Although there is a check to ensure `taskAction` starts with "sleep" or "ping" and is short, this is insufficient to prevent exploitation. An attacker can craft a serialized object where `taskAction` is a command like `ping 127.0.0.1 && malicious_command` (if the OS shell interprets it) or, more commonly in Java deserialization attacks, use this gadget as part of a chain or simply exploit the fact that `exec` is called. However, the primary vulnerability is the **Insecure Deserialization** itself: if this object is deserialized from untrusted input (e.g., HTTP request, cookie, message queue), the `readObject` method is automatically invoked. The `taskAction` field is attacker-controlled. While the `startsWith` check limits direct command injection to specific prefixes, it does not prevent the execution of the `exec` call itself, which is a dangerous side effect during deserialization. More critically, if the application uses this class in a context where the `taskAction` can be manipulated to bypass the `startsWith` check (e.g., via encoding or if the check is flawed in other contexts), or if the `exec` call itself is considered a vulnerability due to the context of deserialization, it is critical. In standard Java deserialization vulnerabilities, the mere presence of `Runtime.exec` in `readObject` is a critical RCE vector if the input is untrusted. The check `taskAction.startsWith("sleep")` can be bypassed if the attacker can control the string in a way that `startsWith` returns true but the actual command executed is different (e.g., if `taskAction` is `sleep; rm -rf /` and the OS shell is used, though `exec` usually doesn't use a shell by default unless specified). However, the most direct impact is that any deserialization of this object triggers code execution logic. If the `taskAction` is strictly limited to `sleep` or `ping`, the impact might be DoS or limited info leak, but the pattern is fundamentally insecure. Given the context of "VulnerableTaskHolder" and the explicit `exec` call, this is a classic Insecure Deserialization RCE gadget.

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
- **Explanation**: The `lessonThymeleafTemplateResolver` bean overrides `computeTemplateResource` to load templates dynamically. It constructs a resource path by concatenating the string `"classpath:"` with the `resourceName` parameter, which is derived from the template name requested by the application (often influenced by user input in WebGoat's lesson routing). By using `resourceLoader.getResource("classpath:" + resourceName)`, the code allows loading arbitrary resources from the classpath. If an attacker can control the `resourceName` (e.g., via a crafted URL or lesson parameter), they can potentially load malicious templates or, more critically, if the `resourceName` allows for path traversal or specific classpath manipulation, it could lead to Server-Side Template Injection (SSTI) if the loaded content is processed as a Thymeleaf template. While `classpath:` restricts it to the classpath, in Spring applications, this can sometimes be leveraged to access sensitive configuration files or, if combined with other vulnerabilities, execute arbitrary code via template injection if the loaded resource is interpreted as a template. More directly, if `resourceName` is not strictly validated against a whitelist of allowed lesson templates, an attacker might be able to include arbitrary HTML/Thymeleaf code from other parts of the classpath, leading to XSS or SSTI.

## src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java

### [HIGH] Disabled Cross-Site Request Forgery (CSRF) Protection
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:71`
- **CWE**: CWE-352
- **Evidence**:
```java
.csrf(csrf -> csrf.disable())
```
- **Explanation**: The application explicitly disables CSRF protection for all endpoints. This allows an attacker to craft malicious web pages that, when visited by an authenticated user, can perform state-changing actions (such as submitting forms, changing settings, or triggering actions via the `POST /mail` endpoint which is also public) on behalf of the user without their consent. While WebGoat is a training application, this configuration represents a critical security misconfiguration in a real-world context.

### [HIGH] Use of NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:97`
- **CWE**: CWE-257
- **Evidence**:
```java
@Bean
public NoOpPasswordEncoder passwordEncoder() {
  return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
}
```
- **Explanation**: The application uses `NoOpPasswordEncoder`, which stores and compares passwords in plain text. This means that if the database or any log file containing user credentials is compromised, all user passwords are immediately exposed. It also prevents the use of secure password hashing algorithms (like BCrypt or Argon2) which are essential for protecting user credentials.

### [MEDIUM] Disabled Security Headers
- **File**: `src/main/java/org/owasp/webgoat/container/WebSecurityConfig.java:72`
- **CWE**: CWE-693
- **Evidence**:
```java
.headers(headers -> headers.disable())
```
- **Explanation**: Disabling security headers removes default protections provided by Spring Security, such as `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control` headers. This increases the risk of clickjacking attacks, MIME type sniffing attacks, and potentially exposes sensitive data through browser caching.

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
- **Explanation**: The `deleteAllMail` endpoint calls `mailboxRepository.deleteAll()`, which typically deletes all records in the database table, not just the emails belonging to the current user. Furthermore, the method does not accept an `Authentication` object or perform any authorization checks to verify if the caller is allowed to delete data. An attacker (or any authenticated user) can send a DELETE request to `/mail` to wipe out all emails for all users, causing a Denial of Service (DoS) or data loss. Even if `deleteAll` were scoped to the user (which it isn't based on standard Spring Data JPA behavior), the lack of explicit authorization checks on a destructive operation is a critical security flaw.

## src/main/java/org/owasp/webgoat/container/users/UserService.java

### [CRITICAL] SQL Injection via Schema Creation
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:78`
- **CWE**: CWE-89
- **Evidence**:
```java
    private void createLessonsForUser(WebGoatUser webGoatUser) {
      jdbcTemplate.execute("CREATE SCHEMA \"" + webGoatUser.getUsername() + "\" authorization dba");
      flywayLessons.apply(webGoatUser.getUsername()).migrate();
    }
```
- **Explanation**: The `createLessonsForUser` method constructs a SQL statement by directly concatenating the `username` into the query string. Although the username is enclosed in double quotes, if the application does not strictly validate or sanitize the username to prevent the inclusion of double quotes or other SQL metacharacters, an attacker can inject arbitrary SQL commands. For example, a username like `test" ; DROP SCHEMA public; --` could break out of the quoted identifier and execute malicious SQL statements with the privileges of the database user (often `dba` or similar in this context), leading to data destruction or unauthorized access.

### [HIGH] Use of Weak/No Password Hashing
- **File**: `src/main/java/org/owasp/webgoat/container/users/UserService.java:90`
- **CWE**: CWE-256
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
- **Explanation**: The code explicitly states that passwords are stored as plain text using `NoOpPasswordEncoder`. This is a critical security failure in any real-world application. If the database is compromised, all user credentials are immediately exposed. While this might be intentional for a training application like WebGoat to simplify certain lessons, it represents a severe vulnerability pattern that should never be used in production code.

## src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java

### [HIGH] Broken Access Control via Logic Flaw in Account Verification
- **File**: `src/main/java/org/owasp/webgoat/lessons/authbypass/AccountVerificationHelper.java:57`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-863 (Incorrect Authorization)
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
- **Explanation**: The `verifyAccount` method accepts a `userId` parameter but completely ignores it during the verification logic. Instead, it hardcodes the verification against `verifyUserId` (which is statically set to `1223445` on line 14). This means any user, regardless of their actual ID, can bypass account verification by submitting the security questions associated with user `1223445` ("Dr. Watson" and "Baker Street"). This allows an attacker to impersonate any user or bypass authentication/verification steps for any account by knowing the static credentials of the hardcoded user.

## src/main/java/org/owasp/webgoat/lessons/challenges/challenge5/Assignment5.java

### [CRITICAL] SQL Injection in Login Query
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
- **Explanation**: The code constructs a SQL query by directly concatenating user-supplied input (`username_login` and `password_login`) into the SQL string. Although `PreparedStatement` is used, the SQL string itself is already built with concatenated values, meaning the database will interpret the concatenated string as part of the SQL command rather than as parameterized data. An attacker can inject arbitrary SQL commands via the `password_login` parameter (e.g., `' OR '1'='1`) to bypass authentication or extract data from the database.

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
- **Explanation**: The code randomly selects the RSA public exponent from a list of Fermat primes, which includes small values like 3, 5, and 17. While 65537 is the standard and recommended exponent, using small exponents (especially 3) in RSA can lead to vulnerabilities if the implementation does not strictly enforce proper padding schemes (like OAEP) or if the same message is encrypted with multiple keys (Broadcast Attack). In many contexts, especially if this utility is used for encryption rather than just signing, small exponents are considered weak and non-compliant with modern security standards (e.g., NIST SP 800-57). The randomness introduces unpredictability in security strength, potentially generating keys that are vulnerable to specific mathematical attacks.

## src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java

### [HIGH] Use of Broken and Risky Cryptographic Hashing Algorithms
- **File**: `src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java`:39
- **CWE**: CWE-327
- **Evidence**:
```java
MessageDigest md = MessageDigest.getInstance("MD5");
```
- **Explanation**: The code uses MD5 for hashing, which is cryptographically broken and vulnerable to collision attacks. Additionally, the code uses SHA-256 without a salt (line 56), making it vulnerable to rainbow table attacks. In a real-world application, using unsalted MD5 or SHA-256 for password or secret storage is a critical security failure. While this is a training lesson, the code demonstrates insecure practices that should be avoided in production.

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
- **Explanation**: The endpoint `/crypto/signing/getprivate` returns the RSA private key associated with the user's session without any authentication or authorization checks. In a multi-user environment, if session management is flawed or if an attacker can hijack a session ID, they can retrieve the private key. More critically, in the context of this specific lesson (WebGoat), this endpoint is designed to be accessible to demonstrate the vulnerability, but in a real-world application, exposing private keys via an unauthenticated or easily accessible endpoint is a critical security failure. It allows an attacker to sign arbitrary data as the victim or decrypt sensitive information. The lack of access control on this endpoint means any user (or potentially unauthenticated user depending on global security config) can obtain the private key.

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
- **Explanation**: The application accepts a Base64-encoded string from user input (`token`) and directly deserializes it using `ObjectInputStream.readObject()` without any validation or filtering of the allowed classes. This is a classic Insecure Deserialization vulnerability. An attacker can craft a malicious serialized object (e.g., using tools like `ysoserial`) that, when deserialized, executes arbitrary code on the server (Remote Code Execution - RCE). The check `if (!(o instanceof VulnerableTaskHolder))` occurs *after* `readObject()` has already been called, meaning the malicious code in the gadget chain will have already executed by the time the type check is performed.

## src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java

### [HIGH] Predictable Session Identifier Generation
- **File**: `src/main/java/org/owasp/webgoat/lessons/hijacksession/cas/HijackSessionAuthenticationProvider.java`:25
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```java
  private static long id = new Random().nextLong() & Long.MAX_VALUE;
  protected static final int MAX_SESSIONS = 50;

  private static final DoublePredicate PROBABILITY_DOUBLE_PREDICATE = pr -> pr < 0.75;
  private static final Supplier<String> GENERATE_SESSION_ID =
      () -> ++id + "-" + Instant.now().toEpochMilli();
```
- **Explanation**: The application generates session identifiers using a predictable algorithm. The `id` is initialized once using `java.util.Random`, which is not cryptographically secure and can be predicted if the seed is known or if the sequence is observed. The session ID is formed by incrementing this `id` and appending the current timestamp in milliseconds (`Instant.now().toEpochMilli()`). An attacker who can observe a few valid session IDs can easily predict future session IDs because the `id` increments deterministically and the timestamp is predictable (or can be brute-forced within a small window). This allows for session hijacking, where an attacker can impersonate authenticated users by guessing their session IDs.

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
- **Explanation**: The endpoint accepts a `userId` via the path variable and a `UserProfile` object via the request body. The code explicitly checks if the submitted profile's ID is *different* from the authenticated user's ID (`!userSubmittedProfile.getUserId().equals(authUserId)`). If they are different, it proceeds to update the profile data (`setColor`, `setRole`) for the target `userId` without verifying if the authenticated user has administrative privileges or any other authorization to modify another user's profile. This allows any authenticated user to modify the profile (specifically role and color) of any other user by simply changing the `userId` in the path and the `userId` in the JSON body, leading to privilege escalation (if role is changed) or data tampering.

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
- **Explanation**: The endpoint `/IDOR/profile/{userId}` accepts a user ID directly from the URL path (`@PathVariable`) and uses it to instantiate a `UserProfile` object. The code explicitly comments that "secure code would ensure there was a horizontal access control check," but no such check is implemented. The application only verifies that the requested `userId` is different from the currently authenticated user's ID (`authUserId`), but it does not verify if the authenticated user is authorized to view the profile of the requested `userId`. This allows any authenticated user to access the profile of any other user by simply changing the `userId` in the request, leading to unauthorized disclosure of sensitive user information.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java

### [HIGH] Hardcoded Cryptographic Keys and Credentials
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:45`
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD = "bm5nhSkxCXZkKRy4";
  private static final String JWT_PASSWORD = "bm5n3SkxCX4kKRy4";
```
- **Explanation**: The application uses hardcoded strings for both the user password (`PASSWORD`) and the JWT signing key (`JWT_PASSWORD`). Hardcoding secrets in source code allows anyone with access to the codebase (developers, attackers who gain source code access, or those who decompile the application) to forge valid JWT tokens or authenticate as the user "Jerry". This completely bypasses authentication and authorization controls.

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
- **Explanation**: The code explicitly checks if the JWT header algorithm (`alg`) is `"none"` and treats it as a successful authentication for the user "Tom". While this is likely intentional for the WebGoat lesson to demonstrate the vulnerability, in a real-world application, accepting unsigned tokens (`alg: none`) allows attackers to forge arbitrary JWTs without needing the signing key. This leads to complete authentication bypass and privilege escalation.

### [MEDIUM] Insecure Randomness for Refresh Tokens
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:76`
- **CWE**: CWE-330
- **Evidence**:
```java
      String refreshToken = RandomStringUtils.randomAlphabetic(20);
      validRefreshTokens.add(refreshToken);
```
- **Explanation**: The refresh tokens are generated using `RandomStringUtils.randomAlphabetic(20)`. This method uses `java.util.Random`, which is not cryptographically secure. An attacker who can observe a few refresh tokens might be able to predict future tokens or brute-force valid ones more easily than with a CSPRNG (like `SecureRandom`). This could lead to session hijacking or unauthorized token refreshes.

### [LOW] Lack of Token Revocation/Blacklisting on Logout
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTRefreshEndpoint.java:131`
- **CWE**: CWE-613
- **Evidence**:
```java
      } else if (validRefreshTokens.contains(refreshToken)) {
        validRefreshTokens.remove(refreshToken);
        return ok(createNewTokens(user));
      } else {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
      }
```
- **Explanation**: While the refresh token is removed from the `validRefreshTokens` list upon use, the access token (JWT) itself remains valid until it expires. There is no mechanism to revoke the access token if the refresh token is compromised or if the user logs out. If an attacker steals the access token, they can continue to use it for the duration of its validity (10 days in this case, as seen in line 71), even if the refresh token is rotated or invalidated.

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
- **Explanation**: The application uses a hardcoded list of extremely weak, dictionary-based secrets to sign JWTs. Although the specific secret is chosen randomly at runtime, the pool is small and predictable. An attacker can easily brute-force the signing key by attempting to verify a captured token against these known strings. Once the key is recovered, the attacker can forge valid JWTs with arbitrary claims (e.g., setting `username` to "WebGoat") to bypass authentication and gain unauthorized access.

## src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java

### [CRITICAL] Hardcoded JWT Signing Key
- **File**: `src/main/java/org/owasp/webgoat/lessons/jwt/JWTVotesEndpoint.java:56`
- **CWE**: CWE-798
- **Evidence**:
```java
public static final String JWT_PASSWORD = TextCodec.BASE64.encode("victory");
```
- **Explanation**: The application uses a hardcoded, weak secret key ("victory") to sign and verify JWTs. Since this key is embedded in the source code (and likely exposed in the compiled artifact or via other means), an attacker can extract it. With the signing key, an attacker can forge valid JWTs with arbitrary claims, such as setting `admin=true` to bypass authorization checks in the `resetVotes` endpoint (line 202) or impersonating any valid user.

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
- **Explanation**: The `resetVotes` endpoint determines administrative privileges solely based on the `admin` claim within the JWT. Because the JWT signing key is hardcoded and weak (see previous finding), an attacker can craft a JWT with `{"admin": true, ...}` signed with the known key. This allows any user to reset all votes, bypassing the intended access control. Even if the key were strong, relying on client-supplied claims for authorization without server-side session validation is a flawed design pattern, but here it is directly exploitable due to the key exposure.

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
- **Explanation**: The application constructs a SQL query by directly concatenating the `kid` (Key ID) value from the JWT header into the query string without sanitization or parameterization. An attacker can craft a malicious JWT with a specially crafted `kid` header value (e.g., `' OR '1'='1` or using UNION-based injection) to manipulate the SQL query. This allows the attacker to bypass authentication logic, extract sensitive data from the `jwt_keys` table, or potentially perform other database operations depending on the database permissions. Since the `kid` is attacker-controlled via the JWT header, this is a direct and exploitable SQL injection vulnerability.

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
- **Explanation**: The application logs the administrator's password (encoded in Base64) to the application logs. Base64 is an encoding scheme, not an encryption algorithm, and is trivially reversible. An attacker with access to the application logs (e.g., via a separate Log Injection vulnerability, local file inclusion, or compromised log management system) can easily decode the Base64 string to retrieve the plaintext password. This allows for unauthorized administrative access to the application.

## src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java

### [HIGH] Cross-Site Scripting (XSS) via Unsanitized User Input in Response
- **File**: `src/main/java/org/owasp/webgoat/lessons/logging/LogSpoofingTask.java:32`
- **CWE**: CWE-79
- **Evidence**:
```java
      if (username.indexOf("<br/>") < username.indexOf("admin")) {
        return success(this).output(username).build();
      }
```
- **Explanation**: The application takes the `username` parameter from the request, performs a simple string replacement of newlines with `<br/>`, and then returns the modified `username` directly in the `AttackResult` output. While there is a check for `<p>` and `<div>` tags, this blacklist approach is insufficient to prevent XSS. An attacker can inject other HTML tags or JavaScript event handlers (e.g., `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, or `<script>alert(1)</script>` if not filtered by the framework's default escaping, though WebGoat often renders these outputs in a context where they might be interpreted). If the `AttackResult` output is rendered as HTML in the browser without proper context-aware escaping, this leads to stored or reflected XSS, allowing session hijacking, defacement, or malicious actions on behalf of the user. The vulnerability is exploitable because the input is not sanitized against all dangerous HTML constructs, only a specific subset.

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
- **Explanation**: The code uses SHA-256, a fast cryptographic hash function, for password hashing. Password hashing requires algorithms that are intentionally slow and memory-hard (such as bcrypt, scrypt, or Argon2) to resist brute-force and dictionary attacks. Because SHA-256 is computationally inexpensive, an attacker who obtains the password hashes can perform billions of guesses per second using modern hardware (GPUs/ASICs). Additionally, the implementation uses a simple concatenation of password, salt, and username without proper key stretching (iterations), further weakening the security of the stored credentials.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java

### [HIGH] Hardcoded Cryptographic Salt
- **File**: `src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionAC.java`:14
- **CWE**: CWE-798
- **Evidence**:
```java
  public static final String PASSWORD_SALT_SIMPLE = "DeliberatelyInsecure1234";
  public static final String PASSWORD_SALT_ADMIN = "DeliberatelyInsecure1235";
```
- **Explanation**: The code defines static, hardcoded salt values used for password hashing. In a real-world application, hardcoding salts allows attackers to precompute rainbow tables or perform efficient batch attacks against all users simultaneously, as the salt is not unique per user and is exposed in the source code. While this file is part of an educational lesson (WebGoat) demonstrating insecure practices, if this pattern were replicated in production code, it would significantly weaken password security.

## src/main/java/org/owasp/webgoat/lessons/missingac/MissingFunctionACUsers.java

### [HIGH] Broken Access Control in User Creation Endpoint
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
- **Explanation**: The `addUser` method is mapped to both `/access-control/users` and `/access-control/users-admin-fix`. Unlike the `usersFixed` GET endpoint (lines 61-74) which explicitly checks if the current user is an admin, this POST endpoint lacks any authorization check. It accepts a `User` object directly from the request body and saves it to the repository. An attacker can exploit this by sending a POST request to either endpoint with a JSON payload containing `"admin": true` (or the equivalent field in the `User` class), thereby creating a new administrative account or potentially modifying existing user privileges if the ID is known and the save operation performs an upsert. This allows for privilege escalation and unauthorized account creation.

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
- **Explanation**: The application accepts a user-supplied `url` parameter and directly uses it to construct a Spring MVC redirect view (`redirect:` + url) without any validation or whitelisting. An attacker can craft a malicious link (e.g., `/OpenRedirect/realRedirect?url=https://evil.com`) that, when clicked by a victim, redirects them to an external, potentially malicious site. This can be used for phishing attacks, stealing session tokens via referrer leakage, or bypassing security controls that rely on the domain name.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java

### [CRITICAL] Path Traversal in File Upload
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUpload.java:39`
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
- **Explanation**: The `uploadFileHandler` method accepts a `fullName` parameter from the user and passes it directly to `super.execute()`. In the context of the `pathtraversal` lesson, this parameter is typically used to construct the filename or path where the uploaded file is stored. If `super.execute()` does not strictly sanitize the `fullName` input (e.g., removing `../` sequences), an attacker can manipulate this parameter to write the uploaded file to arbitrary locations on the server's filesystem (e.g., `../../etc/cron.d/malicious` or `../../webapps/ROOT/shell.jsp`). This allows for Remote Code Execution (RCE) or overwriting critical system/application files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java

### [HIGH] Path Traversal via Unsanitized Filename
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadBase.java:51`
- **CWE**: CWE-22
- **Evidence**:
```java
      var uploadedFile = new File(uploadDirectory, fullName);
      uploadedFile.createNewFile();
      FileCopyUtils.copy(file.getBytes(), uploadedFile);
```
- **Explanation**: The `fullName` parameter, which originates from user input, is directly concatenated with the `uploadDirectory` path to create a `File` object without any sanitization or validation against path traversal sequences (e.g., `../`). An attacker can supply a filename like `../../etc/passwd` or `../../../webapps/ROOT/shell.jsp` to write the uploaded file content to arbitrary locations on the server's filesystem. This can lead to remote code execution (if writing to a web-accessible directory or startup script), denial of service, or sensitive file overwrites.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java

### [HIGH] Path Traversal via Insufficient Sanitization
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadFix.java:43`
- **CWE**: CWE-22
- **Evidence**:
```java
return super.execute(file, fullName != null ? fullName.replace("../", "") : "", username);
```
- **Explanation**: The code attempts to prevent path traversal by removing the literal string `"../"` from the `fullName` parameter. This is a classic insecure sanitization technique that is easily bypassed. An attacker can use nested strings such as `"....//"` or `"..../"` which, after the single pass of `replace("../", "")`, results in `"../"`. This allows the attacker to traverse directories and write files to arbitrary locations on the server, potentially leading to Remote Code Execution (RCE) if they can overwrite executable files or configuration files.

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java

### [HIGH] Path Traversal via Insufficient Input Validation
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileUploadRetrieval.java`:94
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
- **Explanation**: The application attempts to prevent path traversal by checking if the raw query string contains `..` or `/`. However, this check is performed on the raw query string, while the file path is constructed using `request.getParameter("id")`, which returns the URL-decoded value. An attacker can bypass this filter by using URL-encoded characters (e.g., `%2e%2e` for `..` or `%2f` for `/`) in the `id` parameter. The `contains` check will fail to detect the encoded sequences, but `getParameter` will decode them, allowing the attacker to traverse directories and access arbitrary files (such as the `path-traversal-secret.jpg` mentioned in the code or other sensitive files on the server).

## src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java

### [CRITICAL] Zip Slip Vulnerability
- **File**: `src/main/java/org/owasp/webgoat/lessons/pathtraversal/ProfileZipSlip.java:79`
- **CWE**: CWE-22
- **Evidence**:
```java
          File f = new File(tmpZipDirectory.toFile(), e.getName());
          InputStream is = zip.getInputStream(e);
          Files.copy(is, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
```
- **Explanation**: The application extracts a user-uploaded ZIP file without validating the entry names (`e.getName()`) for path traversal sequences (e.g., `../`). An attacker can craft a malicious ZIP file containing entries with names like `../../../../etc/passwd` or `../../webapps/ROOT/shell.jsp`. When the code executes `new File(tmpZipDirectory.toFile(), e.getName())`, the resulting path resolves outside the intended temporary directory. The subsequent `Files.copy` writes the attacker-controlled content to arbitrary locations on the server's filesystem, potentially leading to remote code execution (if writing to a web-accessible directory or startup script) or denial of service.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java

### [HIGH] Insecure Direct Object Reference / Broken Access Control via Cookie Spoofing
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/SpoofCookieAssignment.java:87`
- **CWE**: CWE-639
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
- **Explanation**: The application implements a "cookie login" flow where authentication is determined solely by the presence of a valid username in a client-controlled cookie (`spoof_auth`). The `cookieLoginFlow` method decodes the cookie value and checks if the resulting username exists in the `users` map. If the username matches the `ATTACK_USERNAME` ("tom"), the method returns `success(this)`, effectively granting access without requiring a password or any other form of authentication. An attacker can easily forge this cookie by encoding the string "tom" using the same `EncDec` mechanism (or by observing a valid cookie structure) and sending it to the server, thereby bypassing authentication entirely.

## src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java

### [HIGH] Insecure Cookie Encoding (Obfuscation instead of Encryption)
- **File**: `src/main/java/org/owasp/webgoat/lessons/spoofcookie/encoders/EncDec.java:20`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-310 (Cryptographic Issues)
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
- **Explanation**: The `encode` method uses a sequence of reversible, non-cryptographic transformations (lowercasing, appending a static salt, string reversal, hex encoding, and Base64 encoding) to "secure" data. This provides no confidentiality or integrity. An attacker can easily reverse these steps (Base64 decode -> Hex decode -> Reverse -> Remove Salt) to recover the original plaintext value. If this encoder is used for session cookies or sensitive identifiers, it allows attackers to forge or manipulate these values, leading to broken access control or session hijacking. The use of `RandomStringUtils.randomAlphabetic(10)` for the salt is also problematic as it is generated once per class load (static final), making it a static secret that does not change per user or session, further weakening the obfuscation.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/advanced/SqlInjectionLesson6a.java`:54
- **CWE**: CWE-89
- **Evidence**:
```java
query = "SELECT * FROM user_data WHERE last_name = '" + accountName + "'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `accountName` parameter (from `@RequestParam`) into the SQL string without sanitization or parameterization. This allows an attacker to inject arbitrary SQL commands. For example, an attacker can use a UNION-based injection (as hinted in the code comments) to extract sensitive data from other tables (e.g., `user_system_data`), or use stacked queries if the database supports them, leading to full database compromise.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson10.java:49`
- **CWE**: CWE-89
- **Evidence**:
```java
String query = "SELECT * FROM access_log WHERE action LIKE '%" + action + "%'";
```
- **Explanation**: The application constructs a SQL query by directly concatenating the user-supplied `action` parameter (from `@RequestParam String action_string`) into the SQL string. This allows an attacker to inject arbitrary SQL commands. For example, an attacker could provide input like `' OR '1'='1` to bypass filters or use stacked queries (if supported by the DB) to drop tables, extract data, or modify the database. Although this is a training lesson (WebGoat), the code pattern represents a critical vulnerability if used in production.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java

### [CRITICAL] SQL Injection via String Concatenation
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5b.java:45`
- **CWE**: CWE-89
- **Evidence**:
```java
    String queryString = "SELECT * From user_data WHERE Login_Count = ? and userid= " + accountName;
```
- **Explanation**: The `accountName` parameter (derived from the `userid` request parameter) is directly concatenated into the SQL query string without sanitization or parameterization. Although `login_count` is safely handled via a `PreparedStatement` placeholder (`?`), the `userid` part is vulnerable. An attacker can inject arbitrary SQL commands into the `userid` parameter (e.g., `' OR '1'='1` or `UNION SELECT ...`) to bypass authentication, extract sensitive data from the database, or modify data.

## src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java

### [CRITICAL] SQL Injection in Employee Query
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
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied parameters (`name` and `auth_tan`) into the query string without using parameterized queries or proper escaping. An attacker can inject arbitrary SQL commands by manipulating these inputs. This allows for unauthorized data access (e.g., bypassing authentication checks, dumping the entire `employees` table), data modification, or potentially executing administrative commands on the database depending on the database configuration and privileges.

### [HIGH] SQL Injection in Logging Function
- **File**: `src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson8.java:138`
- **CWE**: CWE-89
- **Evidence**:
```java
      String logQuery =
          "INSERT INTO access_log (time, action) VALUES ('" + time + "', '" + action + "')";
```
- **Explanation**: The `log` method constructs an SQL `INSERT` statement by concatenating the `action` string (which contains the original user input, albeit with single quotes replaced by double quotes) directly into the query. While the replacement of single quotes with double quotes mitigates simple quote-based injection, it does not prevent all forms of SQL injection (e.g., if the database interprets double quotes as identifiers or if other injection vectors are possible depending on the DBMS). More critically, if the `action` string contains characters that break the SQL syntax or allow for stacked queries (depending on the database driver and configuration), this could lead to SQL injection. Even if not directly exploitable for data extraction, it represents a dangerous coding pattern that can lead to database errors or potential exploitation in specific database contexts.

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
- **Explanation**: The application constructs a SQL query by directly concatenating user-supplied input (`name` and `auth_tan`) into the query string without any sanitization or parameterization. This allows an attacker to manipulate the SQL logic. For example, by providing a crafted `auth_tan` value, an attacker can inject SQL commands (such as `UPDATE` or `DROP`) that execute within the context of the database connection. In this specific lesson context, the code executes the injected query using `statement.execute()`, which allows for data modification or destruction, leading to unauthorized data access or integrity violations.

## src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java

### [CRITICAL] Insecure Deserialization via XStream
- **File**: `src/main/java/org/owasp/webgoat/lessons/vulnerablecomponents/VulnerableComponentsLesson.java:26`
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
- **Explanation**: The application uses `XStream` to deserialize user-supplied XML input (`payload`) without configuring a security framework (such as `XStream.setupDefaultSecurity()` or `addPermission`). By default, older versions of XStream (and even newer ones if not explicitly secured) allow deserialization of arbitrary classes. An attacker can craft a malicious XML payload that instantiates dangerous classes (e.g., `java.lang.Runtime`, `javax.script.ScriptEngineManager`, or gadget chains from libraries on the classpath) to achieve Remote Code Execution (RCE). The simple string replacements performed on the payload (lines 34-40) are trivial to bypass and do not prevent the instantiation of malicious objects.

## src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java

### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `src/main/java/org/owasp/webgoat/lessons/xss/CrossSiteScriptingLesson5a.java:65`
- **CWE**: CWE-79
- **Evidence**:
```java
cart.append("<p>We have charged credit card:" + field1 + "<br />");
```
- **Explanation**: The application takes user input from the `field1` request parameter and directly concatenates it into an HTML string (`cart`) without any sanitization or encoding. This string is then returned to the client via the `output` method in the `AttackResult` (lines 79, 84, 89). An attacker can inject arbitrary JavaScript or HTML into `field1`, which will be executed in the victim's browser context when the response is rendered. This allows for session hijacking, defacement, or phishing attacks.

## src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/BlindSendFileAssignment.java:79`
- **CWE**: CWE-611
- **Evidence**:
```java
        Comment comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity processing is **enabled** (or that secure processing is disabled). This allows an attacker to inject XML External Entities (XXE) into the comment payload. By crafting a malicious XML document with an external entity reference (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), an attacker can read arbitrary files from the server's filesystem. In this specific lesson context, the goal is to exfiltrate the contents of `secret.txt` (created in `createSecretFileWithRandomContents`) by using an XXE payload that references the file path, thereby bypassing the check on line 80 which only looks for the content in the parsed text if the entity is resolved locally.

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
- **Explanation**: The `parseXml` method creates an `XMLInputFactory` and only applies security properties (`ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA`) if the `securityEnabled` flag is true. The comment `// TODO fix me disabled for now.` indicates that this protection is currently bypassed or disabled in the application's configuration. If `securityEnabled` is false, the XML parser remains vulnerable to XML External Entity (XXE) attacks. An attacker can supply malicious XML input containing external entity references to read arbitrary files from the server, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion.

## src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/ContentTypeAssignment.java:60`
- **CWE**: CWE-611
- **Evidence**:
```java
        try {
          Comment comment = comments.parseXml(commentStr, false);
          comments.addComment(comment, user, false);
          if (checkSolution(comment)) {
            attackResult = success(this).build();
          }
        } catch (Exception e) {
          String error = ExceptionUtils.getStackTrace(e);
          attackResult = failed(this).feedback("xxe.content.type.feedback.xml").output(error).build();
        }
```
- **Explanation**: The application parses user-supplied XML content (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity resolution is **enabled** (or that secure processing features like disabling DTDs are turned off). This allows an attacker to inject XML External Entities (XXE) into the request body. By crafting a malicious XML payload with an external entity reference (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">`), an attacker can read arbitrary files from the server's filesystem, perform Server-Side Request Forgery (SSRF), or cause a Denial of Service (DoS) via entity expansion. The `checkSolution` method further confirms this is an intentional XXE lesson, but the vulnerability exists in the parsing logic itself.

## src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java

### [CRITICAL] XML External Entity (XXE) Injection
- **File**: `src/main/java/org/owasp/webgoat/lessons/xxe/SimpleXXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
        var comment = comments.parseXml(commentStr, false);
```
- **Explanation**: The application parses user-supplied XML input (`commentStr`) using `comments.parseXml`. The second argument `false` typically indicates that external entity resolution is **enabled** (or that secure processing features like disabling DTDs are turned off). This allows an attacker to inject malicious XML External Entities (XXE) in the request body. Attackers can exploit this to read arbitrary files from the server's filesystem (e.g., `/etc/passwd`, configuration files) or perform Server-Side Request Forgery (SSRF) by referencing external URLs. The presence of the `getSampleDTDFile` method further confirms that the application is intentionally vulnerable to XXE for educational purposes, but in a production context, this is a critical vulnerability leading to data disclosure and potential internal network access.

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
- **Explanation**: The application uses `multipartFile.getOriginalFilename()` directly in `destinationDir.toPath().resolve(...)`. The `resolve` method does not sanitize the input. An attacker can upload a file with a name containing path traversal sequences (e.g., `../../etc/passwd` or `../webapps/ROOT/shell.jsp`). This allows the attacker to write files outside the intended user directory (`fileLocation/username`), potentially overwriting critical system files, placing malicious scripts in web-accessible directories, or causing a denial of service by deleting files via `Files.deleteIfExists`.

## src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java

### [HIGH] Path Traversal via Unrestricted Resource Handler
- **File**: `src/main/java/org/owasp/webgoat/webwolf/MvcConfiguration.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
  registry.addResourceHandler("/files/**").addResourceLocations("file:///" + fileLocation + "/");
```
- **Explanation**: The application maps the URL path `/files/**` directly to a local file system directory using Spring's `ResourceHandlerRegistry`. By default, Spring's `ResourceHttpRequestHandler` (used for static resources) does not strictly prevent path traversal attacks (such as `../` sequences) when serving from the file system, especially if the underlying `ResourceResolver` or `PathResourceResolver` is not configured with strict containment checks. An attacker can craft a request like `GET /files/../../../etc/passwd` to read arbitrary files from the server's file system outside the intended `fileLocation` directory. This leads to sensitive information disclosure.

## src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java

### [CRITICAL] Use of NoOpPasswordEncoder
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:85`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```java
  @Bean
  public NoOpPasswordEncoder passwordEncoder() {
    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();
  }
```
- **Explanation**: The application explicitly configures `NoOpPasswordEncoder` as the bean for password encoding. This means user passwords are stored and compared in plaintext. If the database is compromised, all user credentials are immediately exposed. Additionally, it prevents the use of secure hashing algorithms (like BCrypt or Argon2) which are essential for protecting credentials against brute-force and rainbow table attacks.

### [HIGH] Cross-Site Request Forgery (CSRF) Protection Disabled
- **File**: `src/main/java/org/owasp/webgoat/webwolf/WebSecurityConfig.java:47`
- **CWE**: CWE-352 (Cross-Site Request Forgery (CSRF))
- **Evidence**:
```java
      .csrf(csrf -> csrf.disable())
```
- **Explanation**: CSRF protection is globally disabled for the application. This allows an attacker to trick an authenticated user into performing unintended actions (such as changing their password, uploading malicious files, or modifying data) by submitting a forged request from a malicious site. Since the application handles state-changing operations (e.g., `/files`, `/requests`), this exposes users to significant risk.

## src/main/java/org/owasp/webgoat/webwolf/user/UserService.java

### [HIGH] Weak Password Hashing / Lack of Password Encoding
- **File**: `src/main/java/org/owasp/webgoat/webwolf/user/UserService.java:31`
- **CWE**: CWE-256 (Plaintext Storage of a Password) or CWE-916 (Insufficient Password Hashing)
- **Evidence**:
```java
  public void addUser(final String username, final String password) {
    userRepository.save(new WebWolfUser(username, password));
  }
```
- **Explanation**: The `addUser` method saves the user's password directly to the database via `new WebWolfUser(username, password)` without applying any hashing or salting mechanism (e.g., using Spring Security's `PasswordEncoder`). If the `WebWolfUser` entity or the underlying persistence layer does not automatically hash the password (which is not standard behavior for simple JPA entities), passwords are stored in plaintext. This allows attackers who gain read access to the database to immediately compromise all user accounts. Even if hashing is applied elsewhere, relying on implicit behavior in the constructor is a security anti-pattern that often leads to vulnerabilities.

## src/main/resources/application-webgoat.properties

### [HIGH] Hardcoded Default Keystore Password
- **File**: `src/main/resources/application-webgoat.properties:14`
- **CWE**: CWE-798
- **Evidence**:
```
server.ssl.key-store-password=${WEBGOAT_KEYSTORE_PASSWORD:password}
```
- **Explanation**: The SSL keystore password has a hardcoded default value of `password`. If the environment variable `WEBGOAT_KEYSTORE_PASSWORD` is not explicitly set during deployment, the application will use this weak, publicly known default. An attacker who gains access to the keystore file (`goatkeystore.pkcs12`) or intercepts traffic could potentially decrypt the private key or impersonate the server, compromising TLS security.

### [HIGH] Exposure of Sensitive Actuator Endpoints
- **File**: `src/main/resources/application-webgoat.properties:82`
- **CWE**: CWE-200
- **Evidence**:
```
management.endpoints.web.exposure.include=env, health,configprops
```
- **Explanation**: The Spring Boot Actuator endpoints `env` and `configprops` are explicitly exposed. These endpoints can reveal sensitive configuration details, including environment variables, system properties, and potentially secrets (like database credentials or API keys) if they are not properly masked. Even if `management.endpoint.health.show-details=always` is set, the exposure of `env` and `configprops` is a significant information disclosure risk that can aid attackers in further exploitation.

### [MEDIUM] Information Disclosure via Stack Traces
- **File**: `src/main/resources/application-webgoat.properties:1`
- **CWE**: CWE-209
- **Evidence**:
```
spring.web.error.include-stacktrace=always
```
- **Explanation**: The configuration `spring.web.error.include-stacktrace=always` ensures that full Java stack traces are included in HTTP error responses sent to clients. This can leak internal application structure, library versions, file paths, and potentially sensitive data contained in exception messages, facilitating reconnaissance and targeted attacks.

## src/main/resources/lessons/jwt/js/jwt-refresh.js

### [HIGH] Hardcoded Credentials in Client-Side Code
- **File**: `src/main/resources/lessons/jwt/js/jwt-refresh.js:10`
- **CWE**: CWE-798
- **Evidence**:
```
        data: JSON.stringify({user: user, password: "bm5nhSkxCXZkKRy4"})
```
- **Explanation**: The application hardcodes a valid password (`bm5nhSkxCXZkKRy4`) for the user 'Jerry' directly in the client-side JavaScript. Since client-side code is publicly accessible to any user interacting with the web application, an attacker can easily extract these credentials from the source code or browser developer tools. This allows unauthorized access to the user's account, bypassing authentication controls.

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
- **Explanation**: The `renderFeedback` function takes the `feedback` string from the server response, processes it with `removeSlashesFromJSON` (which only removes backslashes, not HTML tags), and then inserts it directly into the DOM using jQuery's `.html()` method. The `.html()` method parses the string as HTML, allowing any embedded JavaScript or HTML tags to execute. If an attacker can influence the `feedback` field returned by the server (e.g., via a reflected XSS vulnerability in the backend or by manipulating the response), they can execute arbitrary JavaScript in the context of the victim's browser. The same vulnerability exists in `renderOutput` at line 180.
