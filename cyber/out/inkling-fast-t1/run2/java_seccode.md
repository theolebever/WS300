
## src/main/java/org/joychou/RMI/Server.java

### [MEDIUM] Unauthenticated RMI service export and default registry exposure
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-306
- **Evidence**:
```
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The server exports a remote object and binds it to a registry on the well-known RMI port with no authentication, authorization, TLS/SSL, or security manager configuration. Any client that can reach the registry can look up and invoke the service; Java RMI also carries substantial insecure-deserialization/remote-protocol attack surface when exposed to untrusted networks. The impact is unauthenticated remote invocation of the exported remote object and broader RMI attack surface, depending on the `Hello` contract and deployment environment. Do not expose this registry/object to untrusted networks; bind to localhost/private interfaces, restrict at the network layer, add proper authentication/access control, and prefer TLS-protected remote invocation or a safer RPC mechanism.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS command injection via `filepath` parameter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
- **CWE**: CWE-78
- **Evidence**:
```java
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
```
- **Explanation**: The user-controlled `filepath` query parameter is concatenated directly into a shell command executed via `sh -c`. An attacker can supply `filepath=/tmp;cat /etc/passwd` (or any shell metacharacter sequence) to execute arbitrary commands with the privileges of the application process, e.g. reading files, running further commands, or pivoting within the host.

### [CRITICAL] OS command injection via HTTP `Host` header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
- **Evidence**:
```java
String host = request.getHeader("host");
logger.info(host);
String[] cmdList = new String[]{"sh", "-c", "curl " + host};
```
- **Explanation**: The unauthenticated attacker-controlled `Host` header is appended to a shell string executed with `sh -c`. A request with `Host: hacked;cat /etc/passwd` (or `Host: evil;id`) triggers arbitrary command execution. Combined with this route being reachable without authentication, this yields remote code execution on the server.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] Reflected CORS origin with credentials (`/vuln/origin`)
- **File**: `src/main/java/org/joychou/controller/Cors.java:27`
- **CWE**: CWE-942
- **Evidence**:
```
String origin = request.getHeader("origin");
response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
return info;
```
- **Explanation**: The endpoint reflects whatever `Origin` header the attacker sends and simultaneously enables credentialed requests. An attacker-controlled site can make authenticated cross-origin requests to this endpoint and read the response (e.g., `{"name": "JoyChou", "phone": "18200001111"}`) as the logged-in user. Cookies/session credentials are sent cross-origin, so any authenticated data returned under this endpoint is exposed to the attacker.

### [MEDIUM] Credentialed CORS reflection without origin validation in `/sec/checkOrigin`
- **File**: `src/main/java/org/joychou/controller/Cors.java:105`
- **CWE**: CWE-942
- **Evidence**:
```
String origin = request.getHeader("Origin");

// 如果origin不为空并且origin不在白名单内，认定为不安全。
if (origin != null && SecurityUtil.checkURL(origin) == null) {
    return "Origin is not safe.";
}
response.setHeader("Access-Control-Allow-Origin", origin);
response.setHeader("Access-Control-Allow-Credentials", "true");
```
- **Explanation**: The code relies entirely on the unseen `SecurityUtil.checkURL()` for allow-listing; the header is echoed verbatim alongside `Access-Control-Allow-Credentials: true`. If `checkURL()` matches on substring/domain rather than exact origin (e.g., an attacker domain containing the allow-listed suffix, or allowing null/empty origins), cross-origin credentialed requests would succeed. Additionally, when `Origin` is absent the code still sets the `Access-Control-Allow-Origin` header from a null origin value, which is fragile and can produce an empty/invalid ACAO header that browsers may still treat as cross-origin-compatible in some flows. Echoing `Origin` after only a presumed allow-list check is not a safe pattern; the origin should be validated exactly before being reflected with credentials.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Unsafe Java deserialization of attacker-controlled cookie (rememberMe/vuln)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:46`
- **CWE**: CWE-502
- **Evidence**:
```
String rememberMe = cookie.getValue();
byte[] decoded = Base64.getDecoder().decode(rememberMe);

ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
```
- **Explanation**: The `/rememberMe/vuln` endpoint Base64-decodes the `rememberMe` cookie and passes it directly to `ObjectInputStream.readObject()`. The attacker controls the cookie value, so any serialized object (e.g., a ysoserial CommonsCollections gadget) is instantiated, giving remote code execution on the server. The class javadoc itself documents the ysoserial + base64 attack.

### [CRITICAL] Polymorphic deserialization via Jackson `enableDefaultTyping()`
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
- **CWE**: CWE-502
- **Evidence**:
```
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
try {
    Object obj = mapper.readValue(payload, Object.class);
```
- **Explanation**: `payload` is taken from an arbitrary HTTP parameter. `enableDefaultTyping()` lets Jackson instantiate attacker-specified classes (including attacker-controlled `@JsonTypeInfo`-bearing types / gadgets such as the JndiRealmFactory example in the comment), enabling deserialization of arbitrary types and RCE / SSRF (JNDI lookup) from an unauthenticated request.

### [HIGH] Blacklist-based deserialization filter is bypassable (rememberMe/security)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76`
- **CWE**: CWE-502
- **Evidence**:
```
AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
in.readObject();
```
- **Explanation**: The "security" endpoint still performs `readObject()` on cookie-controlled data and relies solely on an `AntObjectInputStream` blacklist to reject dangerous classes. Blacklists are inherently incomplete: attacker-chosen gadget classes not on the list, alternative gadget chains in the classpath, and serialization-bypass techniques (e.g., subclasses, different factory paths) can still deserialize untrusted data. Only `InvalidClassException` is caught; other exceptions are unhandled. A blacklist is an insufficient compensating control — a whitelist/safe serializer or removal of unsafe deserialization is required.

_No other vulnerabilities found._

## src/main/java/org/joychou/controller/Fastjson.java

### [SEVERITY] HIGH
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
JSONObject ob = JSON.parseObject(params);
```
- **Explanation**: The endpoint deserializes untrusted attacker-controlled request body with `JSON.parseObject(params)` without disabling auto-type/support of non-public fields or using a restricted mapper. The bundled `main` method demonstrates the exploit: a crafted payload of type `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` (fastjson's well-known auto-type RCE) included `Feature.SupportNonPublicField` and would execute arbitrary code (e.g., open calc). An unauthenticated POST to `/fastjson/deserialize` containing such a payload can achieve remote code execution on the application server (depending on fastjson version and classpath). The fix is to use `JSON.parseObject(params, Feature.DisableAutoType)` / a whitelist parser or `@JSONType`-restricted types.

### [SEVERITY] LOW
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209 (Information Exposure Through Error Message)
- **Evidence**:
```java
return e.toString();
```
- **Explanation**: The controller returns raw exception details (`e.toString()`) to the client, leaking internal exception messages, class names, and stack-related information that can aid in probing the application and confirming the deserialization path.

### [SEVERITY] HIGH
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:32-33`
- **CWE**: CWE-693 / Insecure deserialization test payload embedded in source (hardcoded exploit)
- **Evidence**:
```java
String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", ...\"_name\": \"lightless\" ...}";
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The source contains a fully weaponized fastjson auto-type RCE payload (reverse-shell/executable class `"open -a Calculator"` and `ConvertFormat` exec path) used with `Feature.SupportNonPublicField`, alongside the vulnerable parse path. Any reuse of this code or the application built from it ships a known exploitable deserialization vector, increasing the impact of the parsing flaw and providing a ready-made attack. The payload should be removed and the vulnerable parsing path eliminated.

## src/main/java/org/joychou/controller/FileUpload.java

### [HIGH] Path traversal in unrestricted file upload
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The client-controlled `getOriginalFilename()` is concatenated directly onto `/tmp/` without normalization or validation. A filename such as `../../etc/cron.d/evil` (or absolute components) resolves outside `/tmp/`, letting an unauthenticated attacker write arbitrary files with attacker-controlled content (e.g., overwrite `/tmp`-adjacent files, cron/ssh/app config files writable by the service account). The same flaw exists in the picture-upload flow at line 144 (`Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename())`) and in `convert()` at line 178/175 where the suffix is derived from the unsanitized original filename. Uploaded files are also written to attacker-chosen, predictable names in a world-writable `/tmp/` directory, enabling overwrite of existing files.

### [MEDIUM] Weak upload validation / inconsistent security checks in picture endpoint
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:113`
- **CWE**: CWE-434
- **Evidence**:
```java
// 判断MIME类型是否在黑名单内 校验2
String[] mimeTypeBlackList = {
        "text/html",
        ...
};
for (String blackMimeType : mimeTypeBlackList) {
    if (SecurityUtil.replaceSpecialStr(mimeType).toLowerCase().contains(blackMimeType)) {
```
- **Explanation**: MIME type is checked against a blacklist instead of enforcing an image allowlist, and the checks rely on client-supplied `getContentType()` (trivially spoofable). Defense-in-depth via the suffix allowlist and `ImageIO.read()` helps, but the suffix is taken from the raw filename (e.g. `.jpg` vs `.html` handling) and the file is still saved to `/tmp/` under the original name after checks pass. Combined with the traversal above, the controls do not prevent arbitrary file writes. This is a weakness rather than a standalone exploitable flaw on its own.

### [LOW] Shared mutable static state across concurrent requests
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362
- **Evidence**:
```java
private static String randomFilePath = "";
```
- **Explanation**: `randomFilePath` is a JVM-wide static field assigned per-request in `convert()` and consumed in `uploadPicture()` (`deleteFile(randomFilePath)`). Concurrent uploads race: one request can delete another request's temp file or fail/leak files, causing inconsistent handling and accidental deletion of another user's just-created temp file. Not directly remotely exploitable, but a genuine concurrency weakness.

## src/main/java/org/joychou/controller/Jwt.java

### [HIGH] JWT session cookie set without HttpOnly attribute
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40`
- **CWE**: CWE-1004
- **Evidence**:
```
        Cookie cookie = new Cookie(COOKIE_NAME, token);

        cookie.setMaxAge(86400);    // 1 DAY
        cookie.setPath("/");
        cookie.setSecure(true);
        response.addCookie(cookie);
```
- **Explanation**: The JWT is stored in `USER_COOKIE` but the cookie is never marked HttpOnly, so client-side JavaScript can read it. Any XSS in the application (or any script running in the page) can exfiltrate the bearer token and reuse it for authenticated requests. The cookie is also placed at path `/` for 24 hours, widening its usable scope.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4Shell-style JNDI injection via attacker-controlled request parameter
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-917 (Improper Neutralization of Special Elements used in a Command/JNDI Context) / CWE-94 style JNDI injection
- **Evidence**:
```
@RequestMapping(value = "/log4j")
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: `token` is taken directly from the request and passed as the log message to `logger.error(...)` without sanitization. On affected vulnerable Log4j versions, message lookup strings such as `${jndi:ldap://host:port/...}` are resolved during logging, allowing attacker-controlled lookup into attacker-controlled infrastructure and leading to remote code execution / server-side request / deserialization-class impacts depending on payload and Log4j version. The same unsafe pattern is also present at line 26 (`logger.error(poc)`). Fix by upgrading Log4j/logging stack, avoiding passing untrusted input as a format string/message, and disabling message lookups rather than returning or logging raw user input.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unauthenticated arbitrary file read via unfiltered path traversal endpoint
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:25`
- **CWE**: CWE-22
- **Evidence**:
```
@GetMapping("/path_traversal/vul")
public String getImage(String filepath) throws IOException {
    return getImgBase64(filepath);
}
```
```
File f = new File(imgFile);
if (f.exists() && !f.isDirectory()) {
    byte[] data = Files.readAllBytes(Paths.get(imgFile));
    return new String(Base64.encodeBase64(data));
}
```
- **Explanation**: The `/path_traversal/vul` endpoint takes a `filepath` request parameter and reads it directly with no validation, canonicalization, or allowlist. An attacker can pass absolute paths or `../` traversal sequences (e.g. `?filepath=../../../../../etc/passwd`, as documented in the comment) and the file contents are returned base64-encoded in the response. Since the endpoint is exposed via a `@RestController` without any access restriction, any client can read arbitrary files readable by the application process (credentials, `application.properties`, source code, keystores, etc.). This is a direct arbitrary file read (CWE-22) with high impact.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Unauthenticated arbitrary expression evaluation leading to remote code execution
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
- **CWE**: CWE-94
- **Evidence**:
```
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
- **Explanation**: `/vuln1` takes the raw request body and evaluates it as an express script with no sandboxing, allow-list, or method restrictions (the doc comment above the handler even describes a `URLClassLoader` `loadClass(...).newInstance()` payload). An unauthenticated attacker who can reach this endpoint can supply an arbitrary expression that the runner executes and returns the result, yielding server-side command execution / arbitrary code execution with the application's privileges. The endpoint also reflects the result back to the caller, enabling exfiltration of data reachable by the expression. The `/sec` handler shows the intended safe pattern (forbid risky methods plus an explicit allow-list), which `/vuln1` deliberately bypasses.

### [HIGH] `/sec` handler sets security controls via mutable static global state, and still permits unauthenticated evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:36-40`
- **CWE**: CWE-732
- **Evidence**:
```
QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
// Can only call java.lang.String#length()
QLExpressRunStrategy.addSecureMethod(String.class, "length");
DefaultContext<String, Object> context = new DefaultContext<String, Object>();
Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: The security posture is enforced through static/global flags rather than per-request configuration, so concurrent requests (and especially the `/vuln1` handler, which never sets these) can race and execute under the wrong mode, and any request to `/vuln1` ignores the hardened settings entirely. Additionally, `/sec` is still an unauthenticated endpoint that evaluates attacker-controlled expressions and returns results, so it should not be exposed externally. The global-state approach means one request's configuration can leak into another, undermining the intended restriction.

_No other exploitable issues identified._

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
- **Explanation**: The `cmd` request parameter is passed directly to `Runtime.exec()`, which executes the string as an OS command. Any unauthenticated attacker can hit `/rce/runtime/exec?cmd=<shell command>` and run arbitrary commands on the server with the application's privileges (e.g., stealing files, reverse shells).

### [CRITICAL] OS command injection via ProcessBuilder with shell
- **File**: `src/main/java/org/joychou/controller/Rce.java:68`
- **CWE**: CWE-78
- **Evidence**:
```
        String[] arrCmd = {"/bin/sh", "-c", cmd};
        ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
```
- **Explanation**: `cmd` is passed verbatim to `/bin/sh -c`, so the entire value is interpreted by the shell. An attacker can supply e.g. `cmd=id; rm -rf /` via a GET request to `/rce/ProcessBuilder?cmd=...` and achieve arbitrary command execution.

### [CRITICAL] Remote code execution via nashorn JS engine load()
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
- **CWE**: CWE-94
- **Evidence**:
```
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
```
- **Explanation**: `jsurl` is interpolated into a `load()` call and evaluated by the Nashorn JavaScript engine. An attacker can load a remote script (server-controlled by the attacker) that calls into Java — as the javadoc PoC shows, `java.lang.Runtime.getRuntime().exec(...)` — achieving full remote code execution. It also enables SSRF (fetching attacker-influenced or internal URLs).

### [CRITICAL] Unsafe YAML deserialization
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
- **Explanation**: `new Yaml()` uses the default (unsafe) constructor, which instantiates arbitrary Java objects from YAML tags. Submitting a malicious payload (e.g., a gadget chain such as `!!javax.script.ScriptEngineManager` or `!!java.net.URLClassLoader`) to `/vuln/yarm?content=...` triggers remote code execution. Note the sibling `/sec/yarm` correctly uses `SafeConstructor` and is not vulnerable.

### [CRITICAL] Arbitrary code execution via GroovyShell.evaluate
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
- **Explanation**: The `content` parameter is evaluated directly as Groovy code. Any unauthenticated user can request `/rce/groovy?content=<arbitrary Groovy>` to run code with full application privileges (e.g., the documented `"open -a Calculator".execute()`), achieving remote code execution.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL injection via string concatenation with Statement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```java
Statement statement = con.createStatement();
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: The `username` request parameter is concatenated directly into SQL and executed through a raw `Statement`. An attacker can submit input such as `joychou' or '1'='1` or `' OR '1'='1' -- ` to read arbitrary rows, bypass authentication, and enumerate/extract the `users` table (including passwords, which are returned in the response body).

### [CRITICAL] SQL injection via improperly used PreparedStatement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);
```
- **Explanation**: The SQL is still built by concatenating untrusted input; the `PreparedStatement` provides no protection because no placeholder (`?`) is used. `username=joychou' or 'a'='a` executes attacker-controlled SQL. Wrapping concatenated SQL in `prepareStatement()` is security theater and leaves the query injectable.

### [CRITICAL] MyBatis SQL injection through findByUserNameVuln01
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: Raw user input is passed straight into the mapper call whose documented behavior is `select * from users where username = '<input>'`. Input like `joychou' or '1'='1` breaks out of the quoted literal and returns all users. The endpoint also reflects passwords in the returned `User` objects.

### [HIGH] MyBatis SQL injection through findByUserNameVuln02 (LIKE)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: The documented query is `where username like '%<input>%'`. Input such as `joychou' or '1'='1` closes the quoted fragment and injects arbitrary conditions, dumping the full user table through the API.

### [HIGH] SQL injection in ORDER BY clause (findByUserNameVuln03)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is spliced into the `ORDER BY` clause (e.g., `sort=id desc--`). Attackers can inject arbitrary SQL (e.g., subqueries, UNION, comment-out) into the ordering expression, enabling data extraction and manipulation unconstrained by parameter binding.

### [HIGH] Sensitive credential exposure in response body
- **File**: `src/main/java/org/joychou/controller/SQLI.java:70`
- **CWE**: CWE-200
- **Evidence**:
```java
String res_name = rs.getString("username");
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
logger.info(info);
```
- **Explanation**: Every vulnerable JDBC endpoint (and the MyBatis vuln endpoints returning `User` objects) serializes plaintext passwords into the HTTP response and logs them. Any unauthenticated caller can harvest all stored credentials.

## src/main/java/org/joychou/controller/SSRF.java

### [HIGH] Unauthenticated SSRF via `/urlConnection/vuln` (GET/POST)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```
@RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}
```
- **Explanation**: The endpoint accepts an arbitrary `url` with no validation, protocol restriction, or SSRF hook and passes it to `HttpUtils.URLConnection`. Per the javadoc, protocols like `file` and `ftp` are supported, so an attacker can read local files (e.g., `file:///etc/passwd`) and reach internal network services (cloud metadata endpoints, internal hosts).

### [HIGH] Unauthenticated SSRF via `/openStream`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```
URL u = new URL(url);
...
inputStream = u.openStream(); // send request
```
- **Explanation**: No scheme validation and no `SecurityUtil.startSSRFHook()`. The javadoc explicitly shows `?url=file:///etc/passwd`. An attacker can download/read arbitrary local files or internal resources into the HTTP response (content written verbatim to the response body). Response content-disposition is built from the URL-derived filename, but the body is attacker-controlled output.

### [HIGH] Unauthenticated SSRF via `/HttpURLConnection/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}
```
- **Explanation**: No protocol filter or SSRF protection; arbitrary URL is fetched (`HttpURLConnection` supports file/ftp/jar etc.), allowing internal network access and local file disclosure.

### [HIGH] Unauthenticated SSRF via `/HttpSyncClients/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpSyncClients/vuln")
public String HttpSyncClients(@RequestParam("url") String url) {
    return HttpUtils.HttpAsyncClients(url);
}
```
- **Explanation**: No validation or guard; attacker-controlled URL is requested by the async HTTP client, enabling SSRF to internal services/metadata endpoints.

### [HIGH] Unauthenticated SSRF via `/restTemplate/vuln1` and `/restTemplate/vuln2`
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
```
- **Explanation**: No SSRF validation on `url` in either endpoint; the attacker fully controls the destination URL. Despite the "BanRedirects" naming, the request itself is unrestricted, so internal/localhost URLs are reachable (also no authentication on these GET endpoints).

### [HIGH] Unauthenticated SSRF via `/hutool/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/hutool/vuln")
public String hutoolHttp(String url){
    return HttpUtil.get(url);
}
```
- **Explanation**: No scheme check or SSRF hook; `HttpUtil.get(url)` fetches any attacker-supplied URL, enabling internal network access and local protocol abuse.

### [HIGH] Unauthenticated SSRF via `/dnsrebind/vuln` (check-without-redirect bypass)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308`
- **CWE**: CWE-918
- **Evidence**:
```
java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
if (!SecurityUtil.checkSSRFWithoutRedirect(url)) {
    return "Dangerous url";
}
return HttpUtil.get(url);
```
- **Explanation**: Validation uses `checkSSRFWithoutRedirect`, but the actual request (`HttpUtil.get`) follows redirects and makes its own DNS resolution; the race/TOCTOU window (the whole point of the zero-TTL negative cache) plus redirect following allows bypassing the address whitelist. It also mutates global JVM security properties per-request. The endpoint is unauthenticated.

### [MEDIUM] SSRF endpoints expose internal/error details and lack authentication
- **File**: `src/main/java/org/joychou/controller/SSRF.java:97`
- **CWE**: CWE-200
- **Evidence**:
```
@GetMapping("/request/sec")
public String request(@RequestParam String url) {
    try {
        SecurityUtil.startSSRFHook();
        return HttpUtils.request(url);
    } catch (SSRFException | IOException e) {
        return e.getMessage();
    } finally {
```
- **Explanation**: Even the "/sec" guarded endpoints are reachable without authentication and reflect `e.getMessage()` to the caller, which can leak internal hostnames, ports, file paths and stack-related details, assisting SSRF/reconnaissance. The same pattern applies to `/urlConnection/sec`, `/HttpURLConnection/sec`, `/ImageIO/sec`, `/okhttp/sec`, `/httpclient/sec`, `/commonsHttpClient/sec`, `/Jsoup/sec`, and `/IOUtils/sec` (lines 50, 74, 153, 168, 187, 207, 226, 246).

Note: the "/sec" endpoints rely on the `SecurityUtil.startSSRFHook()` URLStreamHandler-level guard, which does not reliably cover all clients (e.g., OkHttp, Apache HttpAsync clients, Hutool, RestTemplate); several "sec"-labelled routes are in the demo list but the same no-authentication pattern applies across the controller.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection / Unsafe Velocity evaluation
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **CWE**: CWE-1336
- **Evidence**:
```
@GetMapping("/velocity")
public void velocity(String template) {
    Velocity.init();

    VelocityContext context = new VelocityContext();
    ...
    StringWriter swOut = new StringWriter();
    Velocity.evaluate(context, swOut, "test", template);
}
```
- **Explanation**: The attacker-controlled `template` request parameter is passed directly into unsandboxed `Velocity.evaluate(...)`. Velocity templates can perform arbitrary reflection/Java evaluation, allowing RCE (e.g., obtaining `java.lang.Runtime` and invoking `exec(...)`), as the file comment itself demonstrates. This endpoint appears unauthenticated and is exposed over HTTP GET, so any caller can execute arbitrary commands in the application JVM context.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] SpEL injection via unvalidated expression parsing
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-94
- **Evidence**:
```
ExpressionParser parser = new SpelExpressionParser();
return parser.parseExpression(value).getValue().toString();
```
- **Explanation**: The request parameter `value` is parsed as a SpEL expression and executed without restrictions. An attacker can supply expressions such as `T(java.lang.Runtime).getRuntime().exec('<command>')` to execute arbitrary commands and compromise the host.

### [CRITICAL] SpEL injection via StandardEvaluationContext and TemplateParserContext
- **File**: `src/main/java/org/joychou/controller/SpEL.java:39`
- **CWE**: CWE-94
- **Evidence**:
```
StandardEvaluationContext context = new StandardEvaluationContext();
SpelExpressionParser parser = new SpelExpressionParser();
Expression expression = parser.parseExpression(value, new TemplateParserContext());
Object x = expression.getValue(context);    // trigger vulnerability point
```
- **Explanation**: User-controlled input is parsed with `TemplateParserContext` and evaluated in a full `StandardEvaluationContext`, enabling `#{}` SpEL payloads that invoke dangerous classes and methods. This allows remote code execution and broader host impact.

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open redirect via `redirect:` view name
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:32`
- **CWE**: CWE-601
- **Evidence**:
```java
@GetMapping("/redirect")
public String redirect(@RequestParam("url") String url) {
    return "redirect:" + url;
}
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view, which issues an HTTP redirect to an attacker-controlled Location. An attacker can craft a link (e.g. `/urlRedirect/redirect?url=https://evil.example/phish`) that redirects victims to an external attacker site, enabling phishing and credential harvesting.

### [HIGH] Open redirect via manually set `Location` header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
response.setHeader("Location", url);
```
- **Explanation**: The attacker-controlled `url` is copied verbatim into the `Location` header of a 301 response. This performs an unvalidated redirect to any external URL, and because it is a 301 it can be cached by browsers/proxies, amplifying phishing exposure.

### [HIGH] Open redirect via `response.sendRedirect`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```java
String url = request.getParameter("url");
response.sendRedirect(url); // 302 redirect
```
- **Explanation**: The raw `url` parameter is passed directly to `sendRedirect`, producing an unvalidated 302 redirect to an arbitrary external origin — same phishing/credential-harvesting abuse as the other redirect endpoints.

### [MEDIUM] Unrestricted internal forward to arbitrary paths
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-639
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
- **Explanation**: `getRequestDispatcher(url)` accepts attacker-controlled paths, so the endpoint forwards the request to arbitrary internal application paths rather than a fixed set of destinations. Combined with the application's own dispatcher rules this can be abused to reach internal/dispatcher-only routes or bypass path-based endpoint exposure logic, under the attacker's own authenticated context. It does not forward external URLs, but it should not expose arbitrary internal dispatch targets to unauthenticated callers.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS in `/xss/reflect`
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
- **Explanation**: The attacker-controlled `xss` request parameter is returned unsanitized in the response body. An attacker crafts a link such as `/xss/reflect?xss=<script>alert(1)</script>`; when a victim clicks it, the script executes in the app's origin, enabling session theft, defacement, or actions performed as the victim.

### [HIGH] Stored XSS via `xss` cookie in `/xss/stored/store` and `/xss/stored/show`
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
and
```java
@RequestMapping("/stored/show")
@ResponseBody
public String show(@CookieValue("xss") String xss) {
    return xss;
}
```
- **Explanation**: Attacker-controlled input is persisted in a cookie without encoding/sanitization and later reflected by `/stored/show` without encoding. Any value stored (e.g., `<script>alert(1)</script>`) is rendered by the user on subsequent visits, executing attacker script in the application origin and persisting across requests. Additionally, the cookie is set without `HttpOnly` or `Secure` attributes, so it can be read by client-side scripts and sent over plain HTTP.

### [LOW] Cookie set without security flags
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```java
Cookie cookie = new Cookie("xss", xss);
response.addCookie(cookie);
```
- **Explanation**: The cookie is created with no `HttpOnly`, `Secure`, or `SameSite` attributes. It can be read by JavaScript (compounding the XSS impact), sent over unencrypted connections, and is vulnerable to CSRF/cross-origin leakage.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unsafe XStream deserialization of untrusted request body
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:28`
- **CWE**: CWE-502
- **Evidence**:
```
        String xml = WebUtils.getRequestBody(request);
        XStream xstream = new XStream(new DomDriver());
        xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
        xstream.fromXML(xml);
```
- **Explanation**: The endpoint reads the raw HTTP request body and deserializes it with XStream using `AnyTypePermission.ANY`. This removes XStream’s type restrictions, allowing attacker-controlled XML to instantiate arbitrary classes and trigger gadget chains that lead to remote code execution or other severe impact. The comment claims a fix via dependency update/`Content-Type`, but the `AnyTypePermission.ANY` call still disables the protection and the unsafe pattern remains regardless of XStream version. Any caller who can POST to `/xstream` can supply crafted XML and execute attacker-influenced Java object deserialization.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] XXE via unprotected XMLReader parsing of request body
- **File**: `src/main/java/org/joychou/controller/XXE.java:53-54`
- **CWE**: CWE-611
- **Evidence**:
```
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The parser is created without disabling DTD/external entities and parses fully attacker-controlled XML from the request body. An attacker can submit a malicious XML payload to read local files or trigger remote fetch/SSRF.

### [HIGH] XXE via unprotected SAXBuilder
- **File**: `src/main/java/org/joychou/controller/XXE.java:92-94`
- **CWE**: CWE-611
- **Evidence**:
```
SAXBuilder builder = new SAXBuilder();
// org.jdom2.Document document
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: jdom2 SAXBuilder parses untrusted request body with no DTD disabling or external-entity restrictions, enabling classic external-entity XXE.

### [HIGH] XXE via unprotected dom4j SAXReader
- **File**: `src/main/java/org/joychou/controller/XXE.java:129-131`
- **CWE**: CWE-611
- **Evidence**:
```
SAXReader reader = new SAXReader();
// org.dom4j.Document document
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j SAXReader with default settings parses attacker-supplied XML, allowing external entity expansion.

### [HIGH] XXE via unprotected SAXParser/SAXParserFactory
- **File**: `src/main/java/org/joychou/controller/XXE.java:166-168`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: Default SAXParserFactory allows DTD and external entities; attacker-controlled XML can trigger file disclosure or SSRF.

### [HIGH] XXE via unprotected Digester
- **File**: `src/main/java/org/joychou/controller/XXE.java:204-205`
- **CWE**: CWE-611
- **Evidence**:
```
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: Digester with default settings parses untrusted XML, enabling external-entity expansion.

### [HIGH] XXE via unprotected DocumentBuilderFactory with content reflected in response
- **File**: `src/main/java/org/joychou/controller/XXE.java:239-242`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
```
- **Explanation**: DocumentBuilder parses raw attacker input with no protections and the parsed node content is returned in the HTTP response, directly confirming file-read/XXE impact to the attacker.

### [HIGH] XInclude-based XXE via unprotected DocumentBuilder
- **File**: `src/main/java/org/joychou/controller/XXE.java:292-298`
- **CWE**: CWE-611
- **Evidence**:
```
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
DocumentBuilder db = dbf.newDocumentBuilder();
StringReader sr = new StringReader(body);
InputSource is = new InputSource(sr);
Document document = db.parse(is);  // parse xml
```
- **Explanation**: XInclude is explicitly enabled on an untrusted XML document with no feature restrictions, allowing attacker-controlled inclusion of local files or remote resources.

### [HIGH] XXE via unprotected XMLReader derived from SAXParserFactory
- **File**: `src/main/java/org/joychou/controller/XXE.java:348-351`
- **CWE**: CWE-611
- **Evidence**:
```
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: No DTD/entity restrictions are set on the reader, so attacker-controlled XML triggers external entity resolution.

### [HIGH] XXE via DocumentHelper.parseText
- **File**: `src/main/java/org/joychou/controller/XXE.java:391-392`
- **CWE**: CWE-611
- **Evidence**:
```
String body = WebUtils.getRequestBody(req);
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: Parses untrusted request body with a legacy/unprotected dom4j path (per the code comment, fixed only in dom4j 2.1.1+), enabling external entity processing.

### [HIGH] XXE via @XBRead/@ProjectedPayload (CVE-2018-1259)
- **File**: `src/main/java/org/joychou/controller/XXE.java:419-437`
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
- **Explanation**: The untrusted request body is projected via xmlbeam/XBRead with no disabled document type/entity handling; this is the documented vulnerable behavior addressed by CVE-2018-1259, allowing XXE-style processing of attacker-supplied XML.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [SEVERITY] XML External Entity (XXE) via Apache POI `XSSFWorkbook` on user-supplied file
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```
XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an unauthenticated, unvalidated `MultipartFile` from the client and feeds it directly into `new XSSFWorkbook(...)`. With Apache POI versions vulnerable to XXE, parsing the uploaded OOXML (`.xlsx`) package lets an attacker supply XML containing external entity declarations that the underlying XML parser resolves — enabling disclosure of local/sensitive files (e.g., via `SYSTEM` entity pointing at `/etc/passwd` or other readable files), and potentially other XXE side effects reached before or during sheet parsing. This is worsened by the fact that no file-type/size validation is applied before the parser runs, and the attacker-controlled content is partially reflected in the response string. Fix is to upgrade to a patched POI (>= 3.15, with XXE-safe settings as needed) and/or disable external entities explicitly (`setEnableExternalEntities(false)` / secure processing and a safe `XMLReader`), plus validate/restrict upload size and content type.

_No additional distinct vulnerabilities are evident beyond the above in this file; the endpoint is intentionally unauthenticated by design, which compounds the exposure of the XXE path._

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) in uploaded xlsx parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```
StreamingReader.builder().open(file.getInputStream());
```
- **Explanation**: `/readxlsx` accepts an unauthenticated multipart upload and passes the attacker-controlled stream directly to `StreamingReader.builder().open(...)` with no entity-expansion/DTD restrictions or safe XML parser configuration. A malicious xlsx containing external entities in `xl/workbook.xml` can cause the parser to resolve external/local resources, leaking file contents or triggering outbound requests depending on JVM/library behavior. The code comment also states the fix is updating xlsx-streamer to 2.1.0 or above.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] CSRF protection effectively disabled by default
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:32`
- **CWE**: CWE-352
- **Evidence**:
```java
@Value("${joychou.security.csrf.enabled}")
private Boolean csrfEnabled = false;
...
// return false表示不校验csrf
if (!csrfEnabled) {
    return false;
}
return allowedMethods.contains(request.getMethod());
```
- **Explanation**: `csrfEnabled` defaults to `false` and the matcher short-circuits to `return false` whenever it is false, meaning `requireCsrfProtectionMatcher` never triggers and no CSRF token is enforced. Any configuration that fails to set `joychou.security.csrf.enabled=true` (or a typo/missing property) silently disables CSRF protection for all POST/PUT/DELETE requests. An attacker can then craft cross-site requests (e.g., form posts) that execute state-changing actions on authenticated users' behalf.

### [HIGH] Hardcoded credentials and in-memory (plaintext-style) authentication with weak passwords
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:113`
- **CWE**: CWE-798
- **Evidence**:
```java
auth
    .inMemoryAuthentication()
    .withUser("joychou").password("joychou123").roles("USER").and()
    .withUser("admin").password("admin123").roles("USER", "ADMIN");
```
- **Explanation**: Credentials are hardcoded in source (and in memory), including an `ADMIN` account with the weak password `admin123`. Anyone with access to the repository or a leaked source artifact obtains a working authenticated admin identity. In-memory auth also means the users exist regardless of deployment environment and cannot be rotated without code changes, and the passwords are stored in cleartext form (no password encoder is configured), so a dump of the runtime state or source reveals the real credential material.

### [MEDIUM] Excessive CORS with credentials and a scheme-less origin entry
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:96`
- **CWE**: CWE-942
- **Evidence**:
```java
ArrayList<String> allowOrigins = new ArrayList<>();
allowOrigins.add("joychou.org");
allowOrigins.add("https://test.joychou.me"); // 区分http和https，并且默认不会拦截同域请求。
...
configuration.setAllowedOrigins(allowOrigins);
configuration.setAllowCredentials(true);
```
- **Explanation**: The configuration enables credentialed CORS (`allowCredentials(true)`) for the registered path, increasing the impact of any origin mismatch. The bare origin string `"joychou.org"` is not a valid scheme-qualified origin, so it behaves unpredictably and defeats the intent of a strict whitelist (an invalid/misparsed origin entry combined with credentialed CORS can cause browser-side trust decisions to be bypassed or prompt incorrect assumptions). The `test.joychou.me` origin with credentials sent is acceptable only if it is truly trusted; any compromise of that origin (or a lookalike/typo-squatted domain matching the pattern) yields credentialed cross-origin access.

### [LOW] Remember-Me protection enabled with defaults (non-secure cookie, no explicit expiry/secure flag)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:86`
- **CWE**: CWE-327
- **Evidence**:
```java
.rememberMe();
```
- **Explanation**: Remember-Me is enabled with framework defaults rather than an explicit configuration: the remember-me cookie is not given `secure`/`httpOnly`/`sameSite` attributes by the application and no expiry is set beyond the default. A credentialed session persists long after inactivity and the token can be replayed; if the app runs over plain HTTP the cookie is transmitted unprotected. An attacker who obtains the remember-me cookie gains persistent authenticated access that outlives the normal session lifetime.

## src/main/resources/logback-online.xml

### [LOW] Terminal control-sequence injection via raw log pattern
- **File**: `src/main/resources/logback-online.xml:5`
- **CWE**: CWE-117
- **Evidence**:
```
<withJansi>true</withJansi>
...
<pattern>[%thread] %highlight(%-5level) %cyan(%logger{15}) - %msg %n</pattern>
```
- **Explanation**: The pattern interpolates `%msg` without neutralizing control bytes, while Jansi color support is enabled. Attacker-influenced log content containing ANSI/VT control sequences can be written to the console/log stream and interpreted by terminals or log viewers, allowing UI/log spoofing, screen manipulation, or disrupted audit output.
