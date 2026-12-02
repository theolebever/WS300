
## src/main/java/org/joychou/RMI/Server.java

### HIGH RMI Endpoint Exposure with Default Configuration
- **File**: `src/main/java/org/joychou/RMI/Server.java`:15-23
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), CWE-937 (Misuse of Java RMI)
- **Evidence**:
```java
17          Server obj = new Server();
18          Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
19          LocateRegistry.createRegistry(1099);
20          Registry registry = LocateRegistry.getRegistry();
21          registry.bind("Hello", stub);
```
- **Explanation**: 
The RMI (Remote Method Invocation) server is configured to listen on port 1099, which is a well-known port for RMI services, making it easily identifiable by potential attackers. Moreover, the `UnicastRemoteObject.exportObject(obj, 0)` call exports the object on a dynamically chosen port (indicated by `0`), which can lead to:
  - **Service Discovery**: Attackers can easily find the RMI service on the standard port.
  - **Potential for Deserialization Attacks**: Depending on the Java version and additional configurations (not shown here), RMI can be vulnerable to deserialization attacks, especially if the server accepts connections from untrusted sources. Since the code does not specify any security managers, authentication, or input validation for the RMI interface, it might be exposed to attacks if the underlying Java environment is vulnerable.
  - **Lack of Encryption and Authentication**: The provided code snippet does not implement any form of encryption (e.g., SSL/TLS for RMI) or authentication, which could further exacerbate the risk if the service is accessible over the internet or an insecure network.

**Mitigation Recommendations**:
- Use secure RMI communication (e.g., via SSL/TLS).
- Implement strict access controls and authentication for RMI services.
- Avoid using default or well-known ports for external-facing services when possible.
- Ensure the Java environment is up-to-date to mitigate known deserialization vulnerabilities.
- Consider using a firewall to restrict access to the RMI port.

## src/main/java/org/joychou/controller/CommandInject.java

### CRITICAL] Command Injection via Unsanitized Input
- **File**: `src/main/java/org/joychou/controller/CommandInject.java`:25-32, 40-49
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)

```
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath}; // Line 27
...
String[] cmdList = new String[]{"sh", "-c", "curl " + host}; // Line 44
```

- **Explanation**: 
  *   In the `codeInject` method, the `filepath` parameter is directly concatenated into a command string without proper sanitization or validation, allowing an attacker to inject arbitrary OS commands. For example, a request to `http://localhost:8080/codeinject?filepath=/tmp;cat%20/etc/passwd` could lead to the disclosure of sensitive system files.
  *   Similarly, in the `codeInjectHost` method, the `Host` header is used to construct a `curl` command without validation, enabling an attacker to inject malicious commands by manipulating the `Host` header (e.g., `Host: hacked by joychou;cat /etc/passwd`).
  *   **Impact**: Arbitrary command execution on the server, potentially leading to complete system compromise, data breaches, or lateral movement within the network.

### MEDIUM] Insecure Command Injection with Insufficient Filtering
- **File**: `src/main/java/org/joychou/controller/CommandInject.java`:51-62
- **CWE**: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)

```
String filterFilePath = SecurityUtil.cmdFilter(filepath); // Line 53
...
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath}; // Line 57
```

- **Explanation**: 
  *   Although the `codeInjectSec` method attempts to filter the `filepath` using `SecurityUtil.cmdFilter`, the effectiveness of this filter is not evident from the provided code. If the filtering mechanism is inadequate (e.g., only blocking a limited set of characters or patterns), an attacker might still find ways to inject malicious commands.
  *   **Impact**: Potential for arbitrary command execution if the filter is bypassed, though the impact might be reduced depending on the filter's quality. The lack of visibility into `SecurityUtil.cmdFilter`'s implementation makes it a medium-risk issue without further context.

## src/main/java/org/joychou/controller/Cors.java

### HIGH Cross-Site Request Forgery (CSRF) Bypass via Dynamic Origin Reflection
- **File**: `src/main/java/org/joychou/controller/Cors.java`:25-31, 104-116
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```java
// Method 1: Direct reflection of origin header
public String vuls1(HttpServletRequest request, HttpServletResponse response) {
    String origin = request.getHeader("origin");
    response.setHeader("Access-Control-Allow-Origin", origin); 
    response.setHeader("Access-Control-Allow-Credentials", "true");  
    return info;
}

// Method 2: Conditional reflection in seccode method
public String seccode(HttpServletRequest request, HttpServletResponse response) {
    String origin = request.getHeader("Origin");
    // ...
    if (origin != null && SecurityUtil.checkURL(origin) == null) {
        return "Origin is not safe.";
    }
    response.setHeader("Access-Control-Allow-Origin", origin);
    response.setHeader("Access-Control-Allow-Credentials", "true");
    return LoginUtils.getUserInfo2JsonStr(request);
}
```
- **Explanation**: 
    *   In the `vuls1` method, the `Access-Control-Allow-Origin` header is set to the value of the `Origin` header from the request. This allows an attacker to make cross-origin requests from any domain, potentially leading to CSRF attacks, especially since `Access-Control-Allow-Credentials` is set to `true`, allowing the browser to send credentials (e.g., cookies) with the request.
    *   The `seccode` method attempts to validate the `Origin` header but does so in a way that, if the `SecurityUtil.checkURL(origin)` check fails (returns `null`), it still reflects the origin, under certain conditions. This inconsistent handling can lead to similar CSRF vulnerabilities if an attacker can manipulate the `Origin` header in a way that bypasses the `SecurityUtil.checkURL(origin)` validation.
    *   **Impact**: An attacker can exploit these vulnerabilities to perform actions on behalf of a logged-in user, leveraging the user's session cookies for malicious purposes, such as data theft, unauthorized actions, or further exploitation of the application's functionality.

## src/main/java/org/joychou/controller/Deserialize.java

### CRITICAL Insecure Deserialization
- **File**: `src/main/java/org/joychou/controller/Deserialize.java`:48-51
- **CWE**: CWE-502
- **Evidence**:
```java
ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
in.close();
```
- **Explanation**: This code deserializes user-input data (from a cookie) without any validation or sanitization, allowing an attacker to craft a malicious serialized object. This can lead to Remote Code Execution (RCE) if the application has vulnerable libraries in its classpath (e.g., Commons-Collections gadget, as hinted in the code comments). An attacker can exploit this by sending a specially crafted `rememberMe` cookie, potentially executing arbitrary system commands.

### HIGH Insecure Deserialization (Partial Mitigation)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java`:75-78
- **CWE**: CWE-502
- **Evidence**:
```java
AntObjectInputStream in = new AntObjectInputStream(bytes);  
in.readObject();
in.close();
```
- **Explanation**: Although this method attempts to mitigate deserialization vulnerabilities by using `AntObjectInputStream` (which likely has some form of class blacklisting or whitelisting), the effectiveness depends on the configuration and version of `AntObjectInputStream`. If not properly configured or if facing a zero-day, this might still be exploitable. The catch of `InvalidClassException` and logging suggests an awareness of potential issues, but the return of error details could potentially aid an attacker in refining their exploit.

### HIGH Insecure Jackson Deserialization
- **File**: `src/main/java/org/joychou/controller/Deserialize.java`:90-94
- **CWE**: CWE-502
- **Evidence**:
```java
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
Object obj = mapper.readValue(payload, Object.class);
mapper.writeValueAsString(obj);
```
- **Explanation**: Enabling default typing in Jackson allows for the deserialization of arbitrary Java types from JSON input, which can lead to RCE if the application's classpath contains vulnerable libraries. An attacker can exploit this by sending a crafted `payload` string that instantiates and invokes methods on vulnerable classes, potentially leading to arbitrary code execution.

## src/main/java/org/joychou/controller/Fastjson.java

### CRITICAL] Insecure Deserialization via Fastjson
- **File**: `src/main/java/org/joychou/controller/Fastjson.java`:19-28
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
JSONObject ob = JSON.parseObject(params);
return ob.get("name").toString();
```
- **Explanation**: 
The `JSON.parseObject(params)` call deserializes user-supplied input (`@RequestBody String params`) without validation or sanitization. This is a critical vulnerability because an attacker can craft a malicious JSON payload, similar to the one demonstrated in the `main` method (though not directly exploitable from `main`, it showcases the vulnerability), to achieve arbitrary code execution or extract sensitive data. The use of `Feature.SupportNonPublicField` in the `main` method further exacerbates the issue by allowing access to non-public fields, increasing the attack surface. An attacker could send a crafted POST request to `/fastjson/deserialize` with a payload designed to exploit known vulnerabilities in the Fastjson library or the Java ecosystem, potentially leading to remote code execution (RCE). **Immediate patching or updating of the Fastjson library to a secure version, alongside implementing robust input validation and sanitization, is strongly advised.**

## src/main/java/org/joychou/controller/FileUpload.java

### HIGH Path Traversal Vulnerability
- **File**: `src/main/java/org/joychou/controller/FileUpload.java`:62, 144
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
...
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: 
The application constructs the file path using the `UPLOADED_FOLDER` constant concatenated with the `file.getOriginalFilename()` (or `multifile.getOriginalFilename()`). This approach is vulnerable to path traversal attacks if an attacker manipulates the filename to include directory traversal sequences (e.g., `../` or `..\`). Although the upload location is `/tmp/`, which might seem less sensitive, an attacker could still potentially overwrite sensitive files elsewhere on the system if the application or server has elevated privileges or if the traversal can escape the intended directory due to misconfiguration or other vulnerabilities. Moreover, even within `/tmp/`, overwriting arbitrary files can lead to denial-of-service or potentially exploit other vulnerabilities in the system or applications that rely on files in this directory.

**Mitigation**:
- Validate and sanitize the filename to prevent directory traversal attacks. Consider using a whitelist for allowed file names and extensions.
- Use a secure method to generate unique filenames (already partially done with UUID for pictures, but not consistently applied across all uploads).
- Ensure the application runs with the least privileges necessary to reduce the attack surface in case of a successful traversal or overwrite.

## src/main/java/org/joychou/controller/Jwt.java

### MEDIUM 
- **File**: `src/main/java/org/joychou/controller/Jwt.java`:39, 60
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm), potentially related to CWE-780 (Use of RSA Algorithm without OAEP)

**Evidence**:
```java
39          String token = JwtUtils.generateTokenByJavaJwt(loginUser);
...
60          String nickname = JwtUtils.getNicknameByJavaJwt(user_cookie);
```

- **Explanation**: 
The provided code snippet does not directly expose the cryptographic algorithm used for JWT (JSON Web Token) generation and verification. However, the vulnerability classification is based on common pitfalls in JWT implementations. If `JwtUtils.generateTokenByJavaJwt` and `JwtUtils.getNicknameByJavaJwt` utilize a broken or risky cryptographic algorithm (e.g., using none, HS256 with a weak secret, or an insecure RSA configuration without proper padding like OAEP), this could lead to token tampering, forgery, or information disclosure.

**Specific Risks if Common JWT Pitfalls Apply:**
- **Token Tampering/Forgery:** If a weak algorithm or key is used, attackers might manipulate or forge tokens, leading to authenticated sessions being hijacked or escalated.
- **Information Disclosure:** Inadequate encryption could expose sensitive data embedded within the JWT.

**Recommendation for Mitigation:**
- Ensure `JwtUtils` uses a secure cryptographic algorithm (e.g., HS256 with a sufficiently strong, randomly generated secret key, or RS256/RS384 with proper key management and OAEP for RSA).
- Verify the implementation against known secure JWT best practices (e.g., validating token issuer, audience, and expiration, and using secure key exchange and storage practices).
- **Note:** Without the `JwtUtils` code, this assessment focuses on potential risks common in JWT handling. Direct vulnerabilities in the provided `Jwt.java` file are not evident beyond the cryptographic handling, which is not fully visible.

## src/main/java/org/joychou/controller/Log4j.java

### CRITICAL] Log4Shell: Unrestricted JNDI Lookup in Log4j
- **File**: `src/main/java/org/joychou/controller/Log4j.java`:18-22
- **CWE**: CWE-601: URL Redirection to Untrusted Site ('Open Redirect') & CWE-918: Server-Side Request Forgery (SSRF) via **implied** CWE-502: Deserialization of Untrusted Data (Log4j JNDI Injection)
- **Evidence**:
```java
18 @RequestMapping(value = "/log4j")
19 public String log4j(String token) {
20     logger.error(token);
21     return token;
22 }
```
- **Explanation**: 
The code is vulnerable to the Log4Shell exploit (CVE-2021-44228), a critical vulnerability in the Apache Log4j library. When user-input (`token`) is directly logged without sanitization, an attacker can inject a malicious JNDI (Java Naming and Directory Interface) lookup, leading to:
- **Remote Code Execution (RCE)**: By forcing the server to load and execute malicious classes from an attacker-controlled LDAP server.
- **Server-Side Request Forgery (SSRF)**: Implicitly, through the JNDI injection, potentially leading to internal network scanning or unintended outbound traffic.

**Impact**: An attacker can execute arbitrary code on the server, leading to full system compromise, data breaches, or lateral movement within the network.

**Mitigation**:
1. **Update Log4j**: Immediately update the Apache Log4j library to the latest version (>=2.17.1 for Java 8 or >=2.12.4 for Java 7).
2. **Input Sanitization**: Always sanitize user input to prevent injection attacks, even after updating Log4j.
3. **Network Segmentation**: Limit outbound traffic from the server to reduce SSRF impact.

## src/main/java/org/joychou/controller/PathTraversal.java

### HIGH Path Traversal Vulnerability
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java`:24-27
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal'))
- **Evidence**:
```java
@GetMapping("/path_traversal/vul")
public String getImage(String filepath) throws IOException {
    return getImgBase64(filepath);
}
...
private String getImgBase64(String imgFile) throws IOException {
    ...
    File f = new File(imgFile);
    byte[] data = Files.readAllBytes(Paths.get(imgFile));
    ...
}
```
- **Explanation**: 
An attacker can exploit this vulnerability by manipulating the `filepath` parameter in the `/path_traversal/vul` endpoint to access arbitrary files on the server, potentially leading to sensitive data exposure. For example, submitting a request like `http://localhost:8080/path_traversal/vul?filepath=../../../../../etc/passwd` could reveal the contents of the `/etc/passwd` file. The impact includes unauthorized access to sensitive system or application files, which could further facilitate more severe attacks, such as obtaining credentials or exploiting known vulnerabilities in libraries/configuration files. 

**Note**: The `/path_traversal/sec` endpoint appears to implement a security measure using `SecurityUtil.pathFilter()`, but the vulnerability report focuses on the explicitly vulnerable code path as requested.

## src/main/java/org/joychou/controller/QLExpress.java

### CRITICAL Remote Code Execution (RCE) via Unrestricted Expression Evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java`:20-29
- **CWE**: CWE-94 (Code Injection)
- **Evidence**:
```java
String express = WebUtils.getRequestBody(req);
...
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: 
An attacker can exploit the `vuln1` endpoint by sending a malicious QL Express expression in the request body, which can lead to Remote Code Execution (RCE). The provided example in the comment (loading a class from a remote URL) demonstrates the severity. Since there are no restrictions on what can be executed (as seen in the contrast with the `/sec` endpoint which attempts to restrict methods), an attacker can inject arbitrary Java code, potentially allowing for full system compromise, data exfiltration, or lateral movement. The impact is critical due to the potential for unbounded code execution.

### HIGH Inadequate Security Configuration for Expression Evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java`:31-43
- **CWE**: CWE-276 (Incorrect Default Permissions)
- **Evidence**:
```java
QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
QLExpressRunStrategy.addSecureMethod(String.class, "length");
...
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: 
Although the `/sec` endpoint attempts to secure the QL Express evaluation by forbidding the invocation of security-risk methods and only allowing `java.lang.String#length()`, this configuration is overly restrictive for some use cases but may still not cover all potential security risks. More critically, relying solely on this method whitelisting for security might not prevent all types of attacks, especially if there are other exploitable methods or if the configuration can be bypassed. The security posture is improved over the `/vuln1` endpoint but remains potentially inadequate against determined attackers, especially if the express evaluation's scope isn't tightly controlled or if dependencies introduce unforeseen vulnerabilities.

## src/main/java/org/joychou/controller/Rce.java

### CRITICAL] Remote Code Execution (RCE) via Unvalidated User Input
- **File**: `src/main/java/org/joychou/controller/Rce.java`
- **CWE**: CWE-94 (Code Injection), CWE-78 (OS Command Injection), CWE-95 (Eval Injection), CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
// Excerpts from the vulnerable code

// 1. OS Command Injection via Runtime.exec()
31 public String CommandExec(String cmd) {
32     Runtime run = Runtime.getRuntime();
33     ...
36     Process p = run.exec(cmd);

// 2. OS Command Injection via ProcessBuilder
62 public String processBuilder(String cmd) {
68     String[] arrCmd = {"/bin/sh", "-c", cmd};
69     ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);

// 3. Code Injection via JavaScript Engine
94 public void jsEngine(String jsurl) {
97     ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
100    engine.eval(cmd, bindings);

// 4. Deserialization of Untrusted Data (YAML)
110 public void yarm(String content) {
112    Yaml y = new Yaml();
113    y.load(content);

// 5. Code Injection via Groovy Shell
126 public void groovyshell(String content) {
128    GroovyShell groovyShell = new GroovyShell();
129    groovyShell.evaluate(content);
```
- **Explanation**: This controller contains multiple, severe Remote Code Execution (RCE) vulnerabilities, each allowing an attacker to execute arbitrary code on the server:
  1. **OS Command Injection**: The `CommandExec` and `processBuilder` methods directly execute user-provided input as system commands, enabling attackers to run any command with the server's privileges.
  2. **JavaScript Engine Code Injection**: The `jsEngine` method evaluates a JavaScript URL provided by the user, which can lead to executing malicious JavaScript code, potentially allowing access to the server's environment.
  3. **Deserialization of Untrusted Data (YAML)**: The `yarm` method loads YAML content from user input without proper safeguards, making it vulnerable to YAML deserialization attacks, which can lead to RCE.
  4. **Groovy Shell Code Injection**: The `groovyshell` method evaluates user-provided Groovy code, directly exposing the server to RCE attacks.

**Impact**: An attacker can exploit these vulnerabilities to execute arbitrary system commands, access sensitive data, install malware, or take complete control of the server, leading to severe security breaches.

## src/main/java/org/joychou/controller/SQLI.java

### HIGH SQL Injection (Classic)
- **File**: `src/main/java/org/joychou/controller/SQLI.java`:65
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: An attacker can exploit this vulnerability by injecting malicious SQL code through the `username` parameter. For example, setting `username` to `joychou' OR '1'='1` would result in the SQL query `select * from users where username = 'joychou' OR '1'='1'`, potentially leading to unauthorized data access or extraction. The impact is high due to the potential for data breaches or escalation of privileges.

### HIGH SQL Injection (MyBatis - Vulnerable Methods)
- **File**: 
  - `src/main/java/org/joychou/controller/SQLI.java`:181 (mybatisVuln01)
  - `src/main/java/org/joychou/controller/SQLI.java`:191 (mybatisVuln02)
  - `src/main/java/org/joychou/controller/SQLI.java`:201 (mybatisVuln03)
- **CWE**: CWE-89
- **Evidence**:
```java
// mybatisVuln01
return userMapper.findByUserNameVuln01(username);

// mybatisVuln02
return userMapper.findByUserNameVuln02(username);

// mybatisVuln03 (Order by Injection)
return userMapper.findByUserNameVuln03(sort);
```
- **Explanation**: Similar to the classic SQL injection, these MyBatis methods are vulnerable because they directly incorporate user-input (`username` and `sort`) into SQL queries without proper sanitization or parameterization. This allows attackers to inject malicious SQL, potentially leading to data breaches or unauthorized access. The impact is high due to the sensitivity of the data at risk.

### MEDIUM Incorrect Use of PreparedStatement
- **File**: `src/main/java/org/joychou/controller/SQLI.java`:150
- **CWE**: CWE-89 (related, but more accurately CWE-564: SQL Injection: Hibernate)
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);
```
- **Explanation**: Although `PreparedStatement` is used, the SQL query is constructed by concatenating user input, which negates the protection against SQL injection that `PreparedStatement` typically offers when used with parameterized queries. To fix, use `?` placeholders and set parameters via `st.setString(1, username)`. The severity is medium because the mistake undermines a security best practice, but the primary issue (SQL injection vulnerability) is already highlighted in the high-severity findings.

## src/main/java/org/joychou/controller/SSRF.java

### HIGH Server-Side Request Forgery (SSRF)
- **File**: `src/main/java/org/joychou/controller/SSRF.java`
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **Evidence**:
```java
// Vulnerable methods with no validation or insufficient validation leading to SSRF
@GetMapping("/urlConnection/vuln")
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}

@GetMapping("/httpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}

// ... (similar patterns in other methods like /openStream, /HttpSyncClients/vuln, /restTemplate/vuln1, /restTemplate/vuln2, /hutool/vuln, /dnsrebind/vuln)
```
- **Explanation**: 
  An attacker can exploit the SSRF vulnerability by manipulating the `url` parameter in various endpoints (e.g., `/urlConnection/vuln`, `/httpURLConnection/vuln`, `/openStream`, `/HttpSyncClients/vuln`, `/restTemplate/vuln1`, `/restTemplate/vuln2`, `/hutool/vuln`, and `/dnsrebind/vuln`) to force the server to make unauthorized requests. This could lead to:
  - **Internal Network Scanning**: Accessing internal services not exposed to the public.
  - **Data Exfiltration**: If the server can access sensitive data, an attacker might retrieve it.
  - **Remote Service Exploitation**: If the targeted internal service has vulnerabilities, an attacker could exploit them.
  - **Denial of Service (DoS)**: Overwhelming internal services with requests.

  **Mitigation**:
  - Implement strict validation and whitelisting for URLs in all affected methods.
  - Use a proxy or network configuration to limit server outbound traffic to only necessary destinations.
  - Regularly review and update dependencies to prevent exploitation of known vulnerabilities in libraries like Hutool.

### MEDIUM Insecure Configuration (Potential for SSRF Amplification)
- **File**: `src/main/java/org/joychou/controller/SSRF.java`
- **CWE**: CWE-16 (Configuration)
- **Evidence**:
```java
// Setting negative ttl for DNS cache, potentially amplifying SSRF impacts
@GetMapping("/dnsrebind/vuln")
public String DnsRebind(String url) {
    java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
    //...
}
```
- **Explanation**:
  Setting `networkaddress.cache.negative.ttl` to `0` can amplify the effects of an SSRF attack by forcing the JVM to re-resolve DNS for every request, potentially leading to increased traffic and facilitating DNS rebinding attacks. This configuration, combined with the existing SSRF vulnerabilities, enhances the attack's potency.

  **Mitigation**:
  - Reconsider the necessity of setting `networkaddress.cache.negative.ttl` to `0`. If necessary for application functionality, ensure robust SSRF protections are in place.
  - Implement comprehensive logging and monitoring to detect potential abuse.

## src/main/java/org/joychou/controller/SSTI.java

### CRITICAL Server-Side Template Injection (SSTI)
- **File**: `src/main/java/org/joychou/controller/SSTI.java`:26-38
- **CWE**: CWE-917: Server-Side Template Injection
- **Evidence**:
```java
26 @GetMapping("/velocity")
27 public void velocity(String template) {
...
37 Velocity.evaluate(context, swOut, "test", template);
```
- **Explanation**: 
An attacker can inject malicious template code through the `template` parameter in the `/ssti/velocity` endpoint. Since the `Velocity.evaluate` method directly executes the provided template input without proper sanitization or validation, an attacker can leverage this to execute arbitrary Java code on the server. The provided example in the comment (`%23set($e=%22e%22);$e.getClass().forName(%22java.lang.Runtime%22).getMethod(%22getRuntime%22,null).invoke(null,null).exec(%22open%20-a%20Calculator%22)`) demonstrates opening a calculator on MacOS, but more critically, an attacker could exploit this to:
- Execute system commands (e.g., reading sensitive files, modifying system settings)
- Access and manipulate internal application data
- Potentially escalate privileges or move laterally within the network
- **Impact**: Arbitrary Code Execution (ACE) on the server, leading to potential system compromise, data breaches, or lateral movement within the network.

## src/main/java/org/joychou/controller/SpEL.java

### CRITICAL SpEL Injection Vulnerability
- **File**: `src/main/java/org/joychou/controller/SpEL.java`
- **CWE**: CWE-917: Expression Language Injection
- **Evidence**:
```java
// Vulnerable methods with evidence of SpEL injection
public String spel_vuln1(String value) {
    ExpressionParser parser = new SpelExpressionParser();
    return parser.parseExpression(value).getValue().toString();
}

public String spel_vuln2(String value) {
    StandardEvaluationContext context = new StandardEvaluationContext();
    SpelExpressionParser parser = new SpelExpressionParser();
    Expression expression = parser.parseExpression(value, new TemplateParserContext());
    Object x = expression.getValue(context);    // trigger vulnerability point
    return x.toString();   // response
}
```
- **Explanation**: 
An attacker can exploit the `spel_vuln1` and `spel_vuln2` endpoints by sending crafted SpEL (Spring Expression Language) expressions as the `value` parameter. This allows for arbitrary code execution, as demonstrated by the examples in the code comments (e.g., executing system commands like opening the Calculator app). The impact is severe, as an attacker can execute any system command or access/modify sensitive data, leading to complete system compromise. The use of `StandardEvaluationContext` in `spel_vuln2` and the direct parsing in `spel_vuln1` without proper input validation or restriction exacerbates the vulnerability. In contrast, `spel_sec` method mitigates this by using `SimpleEvaluationContext.forReadOnlyDataBinding()`, which restricts the evaluation to read-only operations, preventing code injection.

## src/main/java/org/joychou/controller/URLRedirect.java

### HIGH Open Redirect Vulnerability
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java`:31-34, 43-46, 55-56
- **CWE**: CWE-601: URL Redirection to Untrusted Site ('Open Redirect')
- **Evidence**:
```java
// Excerpt 1: Unvalidated redirect
31 @GetMapping("/redirect")
32 public String redirect(@RequestParam("url") String url) {
33     return "redirect:" + url;
34 }

// Excerpt 2: Unvalidated setHeader for redirect
43 response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); 
44 response.setHeader("Location", url);

// Excerpt 3: Unvalidated sendRedirect
55 response.sendRedirect(url); 
```
- **Explanation**: 
An attacker can exploit the open redirect vulnerability by manipulating the `url` parameter in the `redirect`, `setHeader`, and `sendRedirect` methods. This allows redirection to arbitrary, potentially malicious websites. For example, an attacker could craft a URL like `http://localhost:8080/urlRedirect/redirect?url=https://malicious-site.com/phishing`, potentially leading to phishing attacks, malware distribution, or further exploitation of client-side vulnerabilities. The impact is high because it can lead to the compromise of user sessions, theft of sensitive information, or the spread of malware, all under the guise of a trusted domain. 

**Note**: The `sendRedirect/sec` method (lines 81-92) is not vulnerable as it checks the URL against a whitelist using `SecurityUtil.checkURL(url)`, preventing open redirects.

## src/main/java/org/joychou/controller/XSS.java

### HIGH Cross-Site Scripting (XSS) - Reflective
- **File**: `src/main/java/org/joychou/controller/XSS.java`:27-31
- **CWE**: CWE-79
- **Evidence**:
```java
@RequestMapping("/reflect")
@ResponseBody
public static String reflect(String xss) {
    return xss;
}
```
- **Explanation**: This endpoint (`/xss/reflect`) directly reflects the `xss` parameter back to the user without any encoding or validation, making it vulnerable to Reflective XSS attacks. An attacker can craft a URL (e.g., `http://localhost:8080/xss/reflect?xss=<script>alert(1)</script>`) and trick victims into visiting it, executing the script in the context of the victim's browser, potentially leading to session hijacking, sensitive data exposure, or further malicious activities.

### HIGH Cross-Site Scripting (XSS) - Stored
- **File**: 
  - **Storage**: `src/main/java/org/joychou/controller/XSS.java`:40-46
  - **Retrieval**: `src/main/java/org/joychou/controller/XSS.java`:55-59
- **CWE**: CWE-79
- **Evidence**:
```java
// Storage
@RequestMapping("/stored/store")
@ResponseBody
public String store(String xss, HttpServletResponse response) {
    Cookie cookie = new Cookie("xss", xss);
    response.addCookie(cookie);
    return "Set param into cookie";
}

// Retrieval
@RequestMapping("/stored/show")
@ResponseBody
public String show(@CookieValue("xss") String xss) {
    return xss;
}
```
- **Explanation**: This is a Stored XSS vulnerability. The `/stored/store` endpoint stores user-input (`xss`) in a cookie without validation or encoding. The `/stored/show` endpoint then retrieves and reflects this stored input back to the user, executing any malicious script in the context of the victim's browser. An attacker can exploit this by first storing a malicious script (via `/stored/store`) and then tricking victims into visiting `/stored/show`, leading to the execution of the stored script, with potential impacts including session hijacking, data theft, or further malicious activities.

## src/main/java/org/joychou/controller/XStreamRce.java

### CRITICAL] Insecure Deserialization via XStream with Unrestricted Types
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java`:27-29
- **CWE**: CWE-502: Deserialization of Untrusted Data, CWE-918: Server-Side Request Forgery (SSRF) / Remote Code Execution (RCE) via XStream (implied by the configuration)

```
27 XStream xstream = new XStream(new DomDriver());
28 xstream.addPermission(AnyTypePermission.ANY); 
29 xstream.fromXML(xml);
```

- **Explanation**: 
An attacker can exploit this vulnerability by sending a crafted XML payload in the request body to the `/xstream` endpoint. The use of `AnyTypePermission.ANY` with `XStream` effectively disables its security features, allowing the deserialization of arbitrary types. This can lead to Remote Code Execution (RCE) if the attacker can instantiate and manipulate classes that, when deserialized, execute malicious code (e.g., connecting to external systems for SSRF, executing system commands, or loading malicious classes). The impact is critical due to the potential for full system compromise. **Mitigation**: Update XStream to a version >= 1.4.11 and **remove or restrict** the use of `AnyTypePermission.ANY`, instead, explicitly define allowed classes/types to minimize the attack surface.

## src/main/java/org/joychou/controller/XXE.java

### HIGH] XML External Entity (XXE) Vulnerability
- **File**: `src/main/java/org/joychou/controller/XXE.java`
- **CWE**: CWE-611
- **Evidence**:
```java
// Vulnerable methods (excerpt for brevity)
public String xmlReaderVuln(HttpServletRequest request) {
    ...
    XMLReader xmlReader = XMLReaderFactory.createXMLReader();
    xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
    ...
}

public String SAXBuilderVuln(HttpServletRequest request) {
    ...
    SAXBuilder builder = new SAXBuilder();
    builder.build(new InputSource(new StringReader(body)));  // cause xxe
    ...
}

// Similar patterns in:
// - SAXReaderVuln
// - SAXParserVuln
// - DigesterVuln
// - DocumentBuilderVuln (using request.getInputStream)
// - DocumentHelper (if using a vulnerable dom4j version)
// - XMLReaderVuln
```
- **Explanation**: 
  The provided Java code contains multiple endpoints that parse XML input from HTTP requests without properly securing against XML External Entity (XXE) attacks. An attacker can exploit this by sending a crafted XML payload that:
  - **External Entity Injection**: Allows the inclusion of external entities, potentially leading to:
    - **Data Exposure**: Reading sensitive files from the server.
    - **Denial of Service (DoS)**: Causing the server to perform excessive processing or network requests.
    - **Server-Side Request Forgery (SSRF)**: Manipulating the server into making unauthorized requests.

  **Fix**:
  - **Disable External Entities**: For parsers, explicitly set features to disallow DOCTYPE declarations and external entities (as shown in the "sec" methods).
  - **Upgrade Dependencies**: Ensure all XML parsing libraries (e.g., dom4j) are updated to the latest versions that have XXE vulnerabilities patched (e.g., dom4j 2.1.1 or later for `DocumentHelper`).
  - **Input Validation and Sanitization**: Implement robust validation and sanitization for all input data to reduce the attack surface.

### Additional Note:
- The `xmlbeam/vuln` endpoint, while using XPath for payload processing, does not directly indicate an XXE vulnerability based on the provided code snippet. However, ensuring the security of this endpoint against similar injection attacks is crucial, depending on the implementation details not fully shown here.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### HIGH XML External Entity (XXE) Injection
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java`:46
- **CWE**: CWE-611
- **Evidence**:
```java
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: 
An attacker can exploit this vulnerability by uploading a specially crafted `.xlsx` file containing malicious XML External Entity (XXE) declarations. When the `XSSFWorkbook` constructor processes the file's input stream, it may parse and evaluate the embedded XXE, potentially leading to:
	* **Data Exposure**: Extraction of sensitive data from the server (e.g., files, environment variables).
	* **Denial of Service (DoS)**: Consumption of server resources, leading to unavailability.
	* **Server-Side Request Forgery (SSRF)**: Indirect network requests initiated by the server, potentially targeting internal services.

**Note**: As mentioned in the code comments, updating the Apache POI library to version 3.15 or above is recommended to fix this vulnerability, as versions 3.10 and below are susceptible to XXE, and versions 3.14 and below may also face DoS issues related to this.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### HIGH XML External Entity (XXE) Injection
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java`:35, 41
- **CWE**: CWE-611
- **Evidence**:
```java
34      @PostMapping("/readxlsx")
35      public void xllx_streamer_xxe(MultipartFile file) throws IOException {
36          StreamingReader.builder().open(file.getInputStream());
...
40      public static void main(String[] args) throws Exception {
41          StreamingReader.builder().open((new FileInputStream("poc.xlsx")));
```
- **Explanation**: 
An attacker can exploit this vulnerability by uploading a specially crafted XLSX file containing malicious XML External Entity (XXE) declarations. Since the `StreamingReader` (from the `xlsx-streamer` library, presumably version < 2.1.0 based on the comment) processes the uploaded file without properly sanitizing or disabling external entity references, an attacker can:

* **Extract sensitive data**: By defining an external entity that references a file on the server (e.g., `/etc/passwd` or application secrets) and then having the application process this entity, potentially revealing the file's contents.
* **Perform SSRF (Server-Side Request Forgery)**: By crafting an XXE that makes the server send requests to internal network resources or external services, potentially leading to network reconnaissance or abusing the server's trust context.
* **Conduct Denial of Service (DoS)**: By creating an XXE that causes the application to consume excessive resources, leading to a denial of service.

**Impact**: High, due to potential data exposure, lateral movement within the network, or service unavailability. 

**Mitigation**: As hinted in the code comments, updating the `xlsx-streamer` library to version 2.1.0 or above should resolve the issue, as later versions likely include fixes for known XXE vulnerabilities. Additionally, ensuring that all XML parsing operations in the application properly configure parsers to disable external entity processing is crucial.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### MEDIUM
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java`:79
- **CWE**: CWE-184 (Insecure Regex Pattern)
- **Evidence**:
```java
.regexMatchers("/black_path.*").denyAll()    // 如果正则匹配到/black_path，则forbidden
```
- **Explanation**: 
The regular expression `"/black_path.*"` is used to deny all requests matching the pattern. However, the `.*` at the end of the regex is a greedy match for any characters (including none), which can lead to unintended matches due to its position at the end of the pattern. An attacker could potentially exploit this by crafting URLs that, while not intended to be blocked, inadvertently match this broad pattern, leading to denial of service for legitimate endpoints. To mitigate, use more specific regex patterns or consider using `antMatchers` for more precise URL matching, especially for security-critical configurations.

---

### LOW
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java`:110-115
- **CWE**: CWE-259 (Use of Hard-coded Password)
- **Evidence**:
```java
@Autowired
public void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
    auth
        .inMemoryAuthentication()
        .withUser("joychou").password("joychou123").roles("USER").and()
        .withUser("admin").password("admin123").roles("USER", "ADMIN");
}
```
- **Explanation**: 
Hard-coded passwords are used for in-memory authentication. While this might be acceptable for demonstration or testing purposes, in a production environment, it poses a security risk. An attacker gaining access to the codebase can obtain these credentials. It's recommended to use environment variables, secure secret storage (like vaults), or dynamic user management systems for handling authentication credentials.

---

### MEDIUM
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java`:101-102
- **CWE**: CWE-346 (Origin Validation Error)
- **Evidence**:
```java
configuration.setAllowedOrigins(allowOrigins);
configuration.setAllowCredentials(true);
```
- **Explanation**: 
The CORS configuration allows specific origins with credentials. However, the list of allowed origins includes both a domain with HTTPS (`"https://test.joychou.me"`) and potentially others without specifying the protocol, which might lead to mixed-content issues or overly permissive CORS policies if not managed carefully. Ensure that all allowed origins use a secure protocol (HTTPS) and consider implementing a more dynamic, validated approach to setting allowed origins to prevent abuse or data exposure.

## src/main/resources/logback-online.xml

_No vulnerabilities found._
