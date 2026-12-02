
## src/main/java/org/joychou/RMI/Server.java

### [HIGH] Unauthenticated remote RMI service exported and published
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-306
- **Evidence**:
```
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The server exports a remote object and binds it to the RMI registry on port 1099 with no authentication, authorization, access checks, TLS, or SecurityManager. An attacker who can reach the RMI registry/ephemeral export port can look up "Hello" and invoke remote methods, exposing server state/functionality and creating a network-accessible attack surface; in a broader application this increases impact to RMI deserialization/remote-method abuse.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS command injection via `filepath` parameter (unauthenticated RCE)
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
- **CWE**: CWE-78
- **Evidence**:
```
String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
```
- **Explanation**: The `filepath` request parameter is concatenated directly into a shell command run with `sh -c`. An unauthenticated attacker can supply shell metacharacters (e.g. `;`, `&&`, `|`, `$()`, backticks) to execute arbitrary commands on the host; output is returned in the HTTP response. This grants remote code execution and full access to the server, and the endpoint is reachable via a plain `GET` (no CSRF token/auth checks shown).

### [CRITICAL] OS command injection / SSRF via attacker-controlled `Host` header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78 (also CWE-918 for the outbound request)
- **Evidence**:
```
String host = request.getHeader("host");
logger.info(host);
String[] cmdList = new String[]{"sh", "-c", "curl " + host};
```
- **Explanation**: The `host` header value is concatenated into a `sh -c` command, so a crafted `Host` header injects arbitrary shell commands executed on the server. Even setting the header to an arbitrary URL makes the server issue outbound requests to attacker-chosen destinations (SSRF), including internal services, and the response body is returned to the attacker.

### [MEDIUM] Injection endpoint relies on an incomplete hand-rolled filter and still uses a shell string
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
- **Explanation**: The `filepath` value is only passed through `SecurityUtil.cmdFilter`, then still embedded into a `sh -c` string. If the filter misses any metacharacter, encoding, or separator (or is bypassable), the same arbitrary command-execution primitive is re-exposed (and consistent with the other endpoints). It also relies on a blacklist rather than parameterized execution or an allowlist. Note: the actual effectiveness depends on the `SecurityUtil` implementation, which is not shown here.

### [LOW] Unbounded response stream / resource exhaustion
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:31`
- **CWE**: CWE-400
- **Evidence**:
```
return WebUtils.convertStreamToString(process.getInputStream());
```
- **Explanation**: The process output is read entirely into memory without timeout/limit (and the process is never explicitly waited/destroyed). An attacker who can trigger the injectable endpoints can make the process emit huge output, exhausting memory/CPU or leaving orphaned processes.

_No vulnerabilities found._ is not applicable — the findings above are concrete and directly present in the shown code.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] Reflected Origin with credentialed CORS
- **File**: `src/main/java/org/joychou/controller/Cors.java:28`
- **CWE**: CWE-942 (Permissive Cross-domain Policy with Untrusted Domains) / CWE-352
- **Evidence**:
```
String origin = request.getHeader("origin");
response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
```
- **Explanation**: The endpoint copies the attacker-supplied `Origin` header verbatim into `Access-Control-Allow-Origin` and simultaneously enables `Access-Control-Allow-Credentials: true`. Any website the user visits can make a credentialed cross-origin request (with cookies) to this endpoint and read the response (`{"name":"JoyChou","phone":"18200001111"}` or any sensitive data returned), effectively exfiltrating authenticated content and enabling session/CSRF-style abuse.

### [MEDIUM] Wildcard CORS header served with sensitive data
- **File**: `src/main/java/org/joychou/controller/Cors.java:36`
- **CWE**: CWE-942
- **Evidence**:
```
response.setHeader("Access-Control-Allow-Origin", "*");
```
- **Explanation**: The `/vuln/setHeader` endpoint returns personal data (name/phone) with `Access-Control-Allow-Origin: *`. Any origin can read the response from browsers. Although credentials are not set here, any sensitive data returned to this endpoint is exposed to arbitrary websites; if credentials are added later (or the intent is to pair with credentialed requests), this becomes full cross-origin data leakage.

### [HIGH] Whitelist bypass risk / origin echo in `/sec/checkOrigin` when whitelist check is bypassed or origin is absent
- **File**: `src/main/java/org/joychou/controller/Cors.java:113`
- **CWE**: CWE-942
- **Evidence**:
```
if (origin != null && SecurityUtil.checkURL(origin) == null) {
    return "Origin is not safe.";
}
response.setHeader("Access-Control-Allow-Origin", origin);
response.setHeader("Access-Control-Allow-Credentials", "true");
```
- **Explanation**: This endpoint reflects the `Origin` value back into `Access-Control-Allow-Origin` along with credentials after only relying on `SecurityUtil.checkURL(origin)`. If that check is weak (e.g., only prefix-matches or accepts subdomains/userinfo-style values), attacker-controlled origins receive credentialed responses. Additionally, when `Origin` is absent (non-browser clients), `response.setHeader(..., null)` throws; relying on caller-controlled `Origin` without a hardcoded allowlist match is inherently unsafe.

_Note: `/sec/crossOrigin` uses `@CrossOrigin(origins={"joychou.org","http://test.joychou.me"})` with default `allowCredentials=false`, which is not directly exploitable as-is; not reported._

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Java deserialization via base64 cookie — remote code execution
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:49`
- **CWE**: CWE-502
- **Evidence**:
```
byte[] decoded = Base64.getDecoder().decode(rememberMe);

ByteArrayInputStream bytes = new ByteArrayInputStream(decoded);
ObjectInputStream in = new ObjectInputStream(bytes);
in.readObject();
```
- **Explanation**: The `/rememberMe/vuln` endpoint reads an attacker-controlled `REMEMBER_ME_COOKIE` value, base64-decodes it, and passes it directly to `ObjectInputStream.readObject()` with no validation, authentication, or type filtering. The class Javadoc explicitly documents the Commons-Collections gadget chain (`ysoserial`) as the intended proof of concept. An unauthenticated remote attacker can set the cookie to a crafted serialized object and achieve arbitrary command execution on the server (e.g., via the CommonsCollections5 gadget). Direct `readObject()` on untrusted input is the classic deserialization RCE pattern.

### [CRITICAL] Unsafe Jackson polymorphic deserialization of attacker-controlled input
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
- **CWE**: CWE-502
- **Evidence**:
```
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();
try {
    Object obj = mapper.readValue(payload, Object.class);
    mapper.writeValueAsString(obj);
```
- **Explanation**: `/jackson` accepts a `payload` request parameter and deserializes it with `ObjectMapper` configured via `enableDefaultTyping()` while reading as `Object.class`. With default typing enabled, Jackson will instantiate whatever concrete class the payload names (e.g., the `JscksonDeserialize` gadget classes), allowing an unauthenticated attacker to trigger gadget-chain RCE via crafted JSON such as the commented-out `JndiRealmFactory` example in the source. Reading attacker-controlled JSON into `Object.class` with default typing disabled-safely is required; here no type allow-list is enforced.

_No other issues found._

## src/main/java/org/joychou/controller/Fastjson.java

### [HIGH] Unsafe Fastjson deserialization of untrusted request body
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```
JSONObject ob = JSON.parseObject(params);
```
- **Explanation**: `params` is attacker-controlled request content parsed with `JSON.parseObject` and no `Feature.DisableAutoType`/`ParserConfig.getGlobalInstance().setAutoTypeSupport(false)`. On vulnerable Fastjson versions, attacker-supplied JSON with an `@type` field (e.g., `TemplatesImpl`/`JdbcRowSetImpl` with `_bytecodes`) triggers arbitrary class instantiation and remote code execution. The embedded PoC payload in `main` (line 32) confirms the attack pattern is viable against this parser configuration. The endpoint is exposed via `POST /fastjson/deserialize` with no authentication or input restriction.

### [LOW] Sensitive deserialization PoC / non-public field feature in main
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:33`
- **CWE**: CWE-502
- **Evidence**:
```
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The `main` method parses an attacker-style payload with `Feature.SupportNonPublicField`, a dangerous option that enables instantiation of classes with non-public fields/methods (and bypasses safety restrictions). While it is only executed in `main` and not reachable over HTTP, the same vulnerable code path (`JSON.parseObject` + `SupportNonPublicField`) demonstrates and enables the deserialization attack class; shipping the payload/feature in the source is itself a security weakness.

## src/main/java/org/joychou/controller/FileUpload.java

### [HIGH] Path traversal in arbitrary file upload endpoint
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```
Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: The original filename is concatenated directly onto `/tmp/` with no sanitization, so a filename such as `../../etc/cron.d/backdoor` resolves outside the upload directory. An unauthenticated attacker can write arbitrary files (e.g., overwrite existing files the process can write) by crafting a multipart request to `/file/upload`. This is unauthenticated arbitrary file write.

### [HIGH] Path traversal in picture upload endpoint
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:92`
- **CWE**: CWE-22
- **Evidence**:
```
String filePath = UPLOADED_FOLDER + fileName;
...
byte[] bytes = multifile.getBytes();
Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
Files.write(path, bytes);
```
- **Explanation**: Despite the suffix/MIME/image validation, the final write again uses the raw `getOriginalFilename()`. An attacker can supply a filename like `../../some/path.png`; after passing the (bypassable) image checks, content is written outside `/tmp/`, yielding arbitrary file write with attacker-controlled content. The validation operates on a randomly-named temp file, not on the path used for the final write, so it does not prevent traversal.

### [MEDIUM] Unhandled exception / DoS from malformed filename
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:90`
- **CWE**: CWE-248
- **Evidence**:
```
String Suffix = fileName.substring(fileName.lastIndexOf(".")); // 获取文件后缀名
```
- **Explanation**: If the original filename contains no `.`, `lastIndexOf(".")` returns -1 and `substring(-1)` throws `StringIndexOutOfBoundsException`. The same pattern exists in `convert()` (line 176). Each such request throws an exception (and, in `convert()`, can leave state inconsistent), enabling repeated requests that produce error responses/stack traces — a minor availability/robustness flaw.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] JWT token cookie set without HttpOnly (and SameSite)
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1004 (Sensitive Cookie) / CWE-525
- **Evidence**:
```
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The JWT session cookie is created with `Secure` but never has `HttpOnly` set (nor `SameSite`), so it remains readable from client-side JavaScript. Any XSS in the application can read `document.cookie` (or via injected scripts) to exfiltrate the bearer token, and the token can be replayed/reused by an attacker. `SameSite` is also missing, weakening CSRF protection for a state-bearing token cookie. Fix by setting `httpOnly` on the cookie (e.g., via `ResponseCookie`/`Set-Cookie: HttpOnly; SameSite=Lax`).

_No other clearly exploitable vulnerabilities found in this file._

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4j JNDI injection via user-controlled log message
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-917 (Improper Neutralization of Special Elements Used in a Command — Log4j JNDI substitution)
- **Evidence**:
```
@RequestMapping(value = "/log4j")
public String log4j(String token) {
    logger.error(token);
    return token;
}
```
- **Explanation**: The `token` request parameter is passed unmodified into Log4j's message-handling path. On vulnerable Log4j 2.x versions (pre-2.15 style behavior), attacker-supplied `${jndi:...}` lookups are resolved during logging, allowing outbound JNDI lookups and, depending on the resolved service/environment, remote execution, internal network probing, or denial of service. The `main` method and the repeated JNDI PoC string confirm the vulnerable behavior is intentional in this sample. Fix by upgrading Log4j to a patched release and by never logging untrusted input as a message/pattern string; bind structured logging parameters instead.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unrestricted path traversal reading arbitrary files via `/path_traversal/vul`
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
private String getImgBase64(String imgFile) throws IOException {
    ...
    File f = new File(imgFile);
    if (f.exists() && !f.isDirectory()) {
        byte[] data = Files.readAllBytes(Paths.get(imgFile));
        return new String(Base64.encodeBase64(data));
    ...
}
```
- **Explanation**: The endpoint takes a user-supplied `filepath` and reads it directly with no validation, normalization, or allowlist. An attacker can request `/path_traversal/vul?filepath=../../../../../etc/passwd` (or an absolute path such as `/etc/passwd`) and receive the file contents base64-encoded in the response, exposing arbitrary files readable by the application (credentials, config, source, etc.). The `sec` endpoint depends on `SecurityUtil.pathFilter(filepath)` whose implementation is not provided here, so it cannot be verified; the `/vul` endpoint is exploitable as shown.

Note: the `/path_traversal/sec` endpoint is not flagged as independently vulnerable solely from this file, but its safety hinges entirely on the unseen `SecurityUtil.pathFilter`; if that filter is weak or bypassable (e.g., no canonicalization/symlink handling), the same traversal applies there.

_No other vulnerabilities found._

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Arbitrary expression/code execution via `/vuln1`
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:27`
- **CWE**: CWE-94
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
- **Explanation**: The endpoint reads the raw HTTP request body and passes it directly to `ExpressRunner.execute(...)` as an expression to evaluate. The inline comment shows the intended abuse: loading a remote class (`java.net.URLClassLoader`, `loadClass('Hello')`, `newInstance()`). Because `/vuln1` does not install the secure-method restrictions used by `/sec`, a remote attacker can submit an expression that evaluates dangerous methods/classes and execute arbitrary code or load an attacker-controlled remote class. There is no shown authentication or request authorization before execution, so this is high-impact RCE/remote class loading rather than a benign sandboxed helper.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] Unauthenticated remote command execution via Runtime.exec
- **File**: `src/main/java/org/joychou/controller/Rce.java:36`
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
- **Explanation**: The `cmd` parameter is passed directly to `Runtime.exec()` with no validation or authentication. Any remote caller hitting `/rce/runtime/exec?cmd=<command>` executes arbitrary OS commands with the privileges of the application process, enabling full server compromise.

### [CRITICAL] Unauthenticated remote code execution via ProcessBuilder / shell
- **File**: `src/main/java/org/joychou/controller/Rce.java:68`
- **CWE**: CWE-78
- **Evidence**:
```
    @GetMapping("/ProcessBuilder")
    public String processBuilder(String cmd) {

        StringBuilder sb = new StringBuilder();

        try {
            String[] arrCmd = {"/bin/sh", "-c", cmd};
            ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
```
- **Explanation**: User-supplied `cmd` is passed as the argument to `/bin/sh -c`, giving arbitrary shell command execution. The POC in the comment (`/rce/ProcessBuilder?cmd=whoami`) confirms this is reachable by any unauthenticated caller.

### [CRITICAL] Remote JS execution via ScriptEngine load()
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
- **CWE**: CWE-94
- **Evidence**:
```
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
```
- **Explanation**: `jsurl` is used unsanitized inside a `load()` script executed by the JS engine. An attacker can supply a URL (or, via string-format injection, arbitrary JS) to execute attacker-controlled script — including access to Java system classes via the engine — achieving RCE. Additionally, the URL is fetched server-side, creating SSRF capability.

### [CRITICAL] Insecure YAML deserialization (default constructor)
- **File**: `src/main/java/org/joychou/controller/Rce.java:113`
- **CWE**: CWE-502
- **Evidence**:
```
    @GetMapping("/vuln/yarm")
    public void yarm(String content) {
        Yaml y = new Yaml();
        y.load(content);
    }
```
- **Explanation**: Unlike the `/sec/yarm` endpoint which correctly uses `SafeConstructor`, this endpoint uses the default `Yaml()` constructor, which permits arbitrary Java class instantiation during deserialization. A crafted YAML payload supplied by the caller can instantiate attacker-controlled classes (e.g., a `URLClassLoader` loading a remote jar) to achieve remote code execution.

### [CRITICAL] Arbitrary Groovy script execution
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
- **Explanation**: The `content` parameter is evaluated directly by a `GroovyShell`. Any unauthenticated caller can run arbitrary Groovy/Java code — including process execution — via the `/rce/groovy` endpoint.

### [HIGH] Vulnerable demo endpoints exposed with no authentication or authorization
- **File**: `src/main/java/org/joychou/controller/Rce.java:27`
- **CWE**: CWE-306
- **Evidence**:
```
@RestController
@RequestMapping("/rce")
public class Rce {
```
- **Explanation**: All endpoints under `/rce` are exposed as plain `@GetMapping` handlers with no security annotations, role checks, or request signing. Any network-reachable caller can invoke every destructive endpoint, making the RCE/deserialization flaws above trivially exploitable without credentials.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection in `/sqli/jdbc/vuln` via string concatenation
- **File**: `src/main/java/org/joychou/controller/SQLI.java:65`
- **CWE**: CWE-89
- **Evidence**:
```
String sql = "select * from users where username = '" + username + "'";
logger.info(sql);
ResultSet rs = statement.executeQuery(sql);
```
- **Explanation**: `username` is appended directly into the SQL statement and executed through `Statement`. An attacker can pass `' OR '1'='1` (or UNION/stacked payloads) to bypass authentication-style filters, dump arbitrary rows, and exfiltrate data. The endpoint is unauthenticated and returns `username: password` rows in the response body.

### [CRITICAL] SQL Injection in `/sqli/jdbc/ps/vuln` (PreparedStatement misuse)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149-150`
- **CWE**: CWE-89
- **Evidence**:
```
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);
```
- **Explanation**: The SQL is built by concatenating user input before `prepareStatement`, so the parameterized-statement protection never applies to the concatenated fragment. Attackers can inject `' or 'a'='a` to read all user rows and passwords via this endpoint.

### [HIGH] SQL Injection in MyBatis endpoints `/sqli/mybatis/vuln01`, `/sqli/mybatis/vuln02`, `/sqli/mybatis/orderby/vuln03`
- **File**: `src/main/java/org/joychou/controller/SQLI.java:182`
- **CWE**: CWE-89
- **Evidence**:
```
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
...
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: Request parameters are passed unsanitized to mapper methods whose documented/example payloads (`joychou' or '1'='1`, `id desc--`) show the mapper builds SQL by interpolation rather than parameter binding. Attackers can inject into the `username`/`like`/`ORDER BY` clauses to read arbitrary rows and modify sort behavior; `/mybatis/orderby/vuln03` also allows injecting arbitrary ORDER BY clauses.

### [HIGH] Sensitive credential disclosure in `/sqli/jdbc/sec` response
- **File**: `src/main/java/org/joychou/controller/SQLI.java:115-117`
- **CWE**: CWE-200
- **Evidence**:
```
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
```
- **Explanation**: Although the query is parameterized, the endpoint returns every matching user's `password` in plaintext in the HTTP response body (and logs it) to any unauthenticated caller. This exposes stored credentials even where injection is not possible.

### [MEDIUM] Sensitive data logged (including user-supplied SQL and credentials)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:66`
- **CWE**: CWE-532
- **Evidence**:
```
logger.info(sql);
...
logger.info(info);
```
- **Explanation**: The full SQL (including attacker-controlled `username`) and the matched `username: password` lines are written to logs, persisting credentials and injected payloads in log storage accessible to anyone with log access.

## src/main/java/org/joychou/controller/SSRF.java

### [HIGH] Unauthenticated SSRF via unvalidated URL parameter (`/urlConnection/vuln`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```
@RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
public String URLConnectionVuln(String url) {
    return HttpUtils.URLConnection(url);
}
```
- **Explanation**: The endpoint accepts an arbitrary `url` with no protocol/host validation and passes it straight to a URLConnection. An attacker can reach internal services, read `file:///etc/passwd`, or hit cloud metadata endpoints (e.g. `http://169.254.169.254/...`), returning the response body.

### [HIGH] Unauthenticated SSRF + arbitrary file download (`/openStream`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```
URL u = new URL(url);
...
inputStream = u.openStream(); // send request
```
- **Explanation**: No validation and no SSRF hook — `u.openStream()` follows `file:`, `http:`, `ftp:` etc. protocols and streams the content directly to the HTTP response, so an attacker can read local files (e.g. `?url=file:///etc/passwd`) or internal HTTP services and exfiltrate them through the response body.

### [HIGH] Unauthenticated SSRF (`/HttpURLConnection/vuln`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpURLConnection/vuln")
public String httpURLConnectionVuln(@RequestParam String url) {
    return HttpUtils.HttpURLConnection(url);
}
```
- **Explanation**: Arbitrary URL is fetched without any `SecurityUtil` checks or protocol restrictions, allowing server-side requests to internal/private resources.

### [HIGH] Unauthenticated SSRF via Hutool (`/hutool/vuln`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/hutool/vuln")
public String hutoolHttp(String url){
    return HttpUtil.get(url);
}
```
- **Explanation**: No validation of `url`; the server issues HTTP requests to attacker-controlled destinations (internal network, metadata services) and returns the response to the caller.

### [HIGH] Unauthenticated SSRF via RestTemplate (`/restTemplate/vuln1`, `/restTemplate/vuln2`)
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
```
@GetMapping("/restTemplate/vuln2")
public String RestTemplateUrl(String url){
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_JSON_UTF8);
    return httpService.RequestHttp(url, headers);
}
```
- **Explanation**: Both endpoints pass an unvalidated user-supplied URL to server-side HTTP clients with no allowlist/protocol restriction, enabling SSRF to internal hosts and services.

### [HIGH] Unauthenticated SSRF via async client and DNS-rebinding bypass (`/HttpSyncClients/vuln`, `/dnsrebind/vuln`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308`
- **CWE**: CWE-918
- **Evidence**:
```
@GetMapping("/HttpSyncClients/vuln")
public String HttpSyncClients(@RequestParam("url") String url) {
    return HttpUtils.HttpAsyncClients(url);
}
```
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
- **Explanation**: `/HttpSyncClients/vuln` fetches an arbitrary URL with no checks. `/dnsrebind/vuln` clears the negating DNS cache TTL globally and then performs only a static (non-redirect-aware) check before fetching, so an attacker-controlled authoritative name can resolve to an internal address after validation, bypassing the SSRF guard and reaching internal targets. The endpoint also mutates JVM-global security state on each request.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection via Velocity.evaluate on untrusted input
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```
Velocity.evaluate(context, swOut, "test", template);
```
- **Explanation**: The `template` HTTP parameter is passed directly to `Velocity.evaluate()` without sanitization or allowlist validation. Velocity's scripting language allows reflection and method calls, so an attacker can supply a template that executes arbitrary code in the server JVM (e.g., invoking `Runtime.exec`), leading to full remote code execution on the host. The method returns `void`, so the result is also never constrained or handled. Fix: do not evaluate user-controlled input with Velocity; render from trusted templates only, or use a sandboxed expression engine/allowlist, and avoid `Velocity` script evaluation of request data.

Note: the class/method are unauthenticated (no `@PreAuthorize`, no security annotations), so the `/ssti` endpoint is reachable by anonymous callers in addition to the injection itself.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Unsafe SpEL expression evaluation (remote code execution) — `/spel/vuln1`
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
- **Evidence**:
```java
@RequestMapping("/spel/vuln1")
public String spel_vuln1(String value) {
    ExpressionParser parser = new SpelExpressionParser();
    return parser.parseExpression(value).getValue().toString();
}
```
- **Explanation**: The request parameter `value` is passed directly to `SpelExpressionParser.parseExpression(...)` and evaluated via `getValue()` with no restrictions. An attacker can supply arbitrary SpEL, e.g. `T(java.lang.Runtime).getRuntime().exec('id')`, achieving arbitrary command execution on the server. This is a full remote code execution primitive with no authentication or authorization checks.

### [CRITICAL] Unsafe SpEL expression evaluation with StandardEvaluationContext — `/spel/vuln2`
- **File**: `src/main/java/org/joychou/controller/SpEL.java:40`
- **CWE**: CWE-94 (Improper Control of Generation of Code)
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
- **Explanation**: `value` is parsed (as a template expression) and evaluated against a fully featured `StandardEvaluationContext`. SpEL template expressions allow class access and method invocation, so a request like `#{T(java.lang.Runtime).getRuntime().exec('id')}` executes arbitrary commands server-side. No input validation, allowlisting, or restricted context is applied.

_The `spel/sec` endpoint at lines 47–54 uses `SimpleEvaluationContext.forReadOnlyDataBinding()`, which is the intended secure pattern and is not reported._

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open redirect via `"redirect:"` view resolver
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
@GetMapping("/redirect")
public String redirect(@RequestParam("url") String url) {
    return "redirect:" + url;
}
```
- **Explanation**: The user-supplied `url` parameter is concatenated directly into the redirect view target with no validation. An attacker can craft a link such as `/urlRedirect/redirect?url=https://attacker.example/phish` to redirect authenticated users to an external/malicious site, enabling phishing and credential harvesting.

### [HIGH] Open redirect via directly set Location header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
String url = request.getParameter("url");
response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
response.setHeader("Location", url);
```
- **Explanation**: The `Location` header is set to the raw user-controlled `url` value. Any external URL can be supplied, producing an unvalidated 301 redirect. This is exploitable for phishing and bypassing security controls that trust same-site redirects.

### [HIGH] Open redirect via `response.sendRedirect()`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601 (URL Redirection to Untrusted Site)
- **Evidence**:
```
String url = request.getParameter("url");
response.sendRedirect(url); // 302 redirect
```
- **Explanation**: The raw `url` parameter is passed to `sendRedirect()`, which issues a 302 to whatever destination the attacker supplies (including external origins). This is a classic open redirect and can be used to lure victims to attacker-controlled pages.

### [MEDIUM] Unvalidated internal path forward (`RequestDispatcher`)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-425 (Incorrect Authorization, internal forward)
- **Evidence**:
```
String url = request.getParameter("url");
RequestDispatcher rd = request.getRequestDispatcher(url);
try {
    rd.forward(request, response);
} catch (Exception e) {
    e.printStackTrace();
}
```
- **Explanation**: The attacker controls the forward target path. When the current application is reachable without the same authorization constraints the servlet container applies to the target resource, this can be abused to reach internal/sensitive paths (e.g., forwarding to administrative or restricted endpoints) that should not be directly accessible. At minimum it exposes unintended internal routing behavior.

Note: the `/sendRedirect/sec` endpoint uses `SecurityUtil.checkURL(url)` for validation and is not vulnerable per the shown code; findings above cover the intentionally unsafe non-validated endpoints.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unescaped request parameter returned in response body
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
- **Explanation**: The `xss` parameter is echoed back verbatim. With `@ResponseBody`, Spring's StringHttpMessageConverter serves the value as HTML when the request's Accept header allows `text/html`, so an attacker-supplied payload such as `/xss/reflect?xss=<script>alert(1)</script>` executes in the victim's browser (reflected XSS), enabling session/data theft or UI spoofing.

### [HIGH] Stored XSS via unescaped cookie value persisted and re-rendered
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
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
```
    @RequestMapping("/stored/show")
    @ResponseBody
    public String show(@CookieValue("xss") String xss) {
        return xss;
    }
```
- **Explanation**: An attacker stores arbitrary HTML/JS into the `xss` cookie via `/xss/stored/store?xss=<script>alert(1)</script>`; that value is later read back by `/xss/stored/show` and returned unescaped, causing stored XSS executed in any victim whose browser carries the cookie.

### [LOW] Cookie set without HttpOnly / Secure / SameSite attributes
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is created with default flags (not HttpOnly, not Secure, no SameSite). It is readable from JavaScript, so any script in the page (or an XSS payload stored in it) can exfiltrate its contents, and the response carries no protection against cross-site reuse.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unrestricted XStream deserialization enables remote code execution
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:28`
- **CWE**: CWE-502
- **Evidence**:
```
xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
xstream.fromXML(xml);
```
- **Explanation**: The `/xstream` endpoint reads the raw request body and lets XStream construct arbitrary classes by granting `AnyTypePermission.ANY`. An unauthenticated attacker can POST a crafted XML payload containing a gadget chain to trigger deserialization and obtain remote code execution or other severe side effects. The comment says the fix is an XStream version update, but the explicit ANY permission negates version-based mitigation and makes the endpoint exploitable as written.

## src/main/java/org/joychou/controller/XXE.java

### [HIGH] XML External Entity (XXE) via xmlReader/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:54`
- **CWE**: CWE-611
- **Evidence**:
```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The raw request body is parsed with no disallow-doctype-decl or external-entity protection, allowing an attacker to inject a DOCTYPE and external general/parameter entities to read local files or trigger outbound requests.

### [HIGH] XML External Entity (XXE) via SAXBuilder/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:94`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXBuilder builder = new SAXBuilder();
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: jdom2 SAXBuilder is used with no entity-disabling features, so a crafted XML payload with external entities is processed, enabling local file disclosure and SSRF-like behavior.

### [HIGH] XML External Entity (XXE) via SAXReader/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:131`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXReader reader = new SAXReader();
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j SAXReader parses the untrusted body without disabling doctype declarations or external entities, permitting classic XXE file-read and remote-entity attacks.

### [HIGH] XML External Entity (XXE) via SAXParser/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:168`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: A default SAXParserFactory instance allows external entities and DTDs, so attacker-controlled XML can resolve local files and remote DTDs/entities.

### [HIGH] XML External Entity (XXE) via Digester/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:205`
- **CWE**: CWE-611
- **Evidence**:
```java
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: Apache Commons Digester is instantiated without disabling doctype/external entities; attacker-supplied XML can trigger entity expansion and file read.

### [HIGH] XML External Entity (XXE) via DocumentBuilder/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:242`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
```
- **Explanation**: Default DocumentBuilderFactory permits external entities; the raw input stream (allowing UTF-16) is parsed directly, enabling XXE including file disclosure and remote entity fetch, with parsed content echoed back in the response.

### [HIGH] XXE and XInclude processing via DocumentBuilder/xinclude/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:298`
- **CWE**: CWE-611
- **Evidence**:
```java
dbf.setXIncludeAware(true);   // 支持XInclude
dbf.setNamespaceAware(true);  // 支持XInclude
...
Document document = db.parse(is);  // parse xml
```
- **Explanation**: XInclude-aware parsing is enabled with no doctype/entity restrictions, so attacker XML can pull in local/remote resources via XInclude and external entities; node values are logged/echoed.

### [HIGH] XML External Entity (XXE) via XMLReader/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:351`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: The XMLReader is obtained from a default SAXParserFactory with no security features set, allowing DOCTYPE-based external entity exploitation.

### [HIGH] XML External Entity (XXE) via DocumentHelper/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
String body = WebUtils.getRequestBody(req);
DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: dom4j DocumentHelper.parseText processes the attacker-controlled body with no entity protections, enabling XXE against the installed dom4j version.

### [HIGH] Insecure XML payload binding / projection via xmlbeam/vuln endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:420`
- **CWE**: CWE-918
- **Evidence**:
```java
@PostMapping(value = "/xmlbeam/vuln")
HttpEntity<String> post(@RequestBody UserPayload user) {
    ...
    return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
```
- **Explanation**: The endpoint binds untrusted JSON/XML to an @ProjectedPayload interface with @XBRead XPath (`//userName`) via xmlbeam without restricting entity/DOCTYPE processing (CVE-2018-1259 context), allowing crafted payloads to trigger unsafe XML processing and unintended binding behavior against the application.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] Unauthenticated XXE via untrusted XLSX parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The `/ooxml/readxlsx` endpoint accepts an attacker-controlled multipart XLSX and instantiates `XSSFWorkbook` directly from its input stream without disabling external entities/DTDs (e.g., via `XMLReader`/`XSSFRelation` protections, disabling DTD/external entities, or upgrading POI to >= 3.15). An attacker can submit a crafted OOXML/XML payload containing entity/DTD definitions to trigger XML external entity processing, enabling local file read/disclosure, SSRF, or denial of service. The endpoint is also unauthenticated and does not validate file type/size.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) vulnerability via xlsx-streamer StreamingReader
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```
@PostMapping("/readxlsx")
public void xllx_streamer_xxe(MultipartFile file) throws IOException {
    StreamingReader.builder().open(file.getInputStream());
}
```
- **Explanation**: The endpoint accepts an attacker-controlled uploaded XLSX file and parses it with the vulnerable xlsx-streamer version as indicated by the class comment ("Fix: update xlsx-streamer to 2.1.0 or above"). An attacker can craft an XLSX whose XML content (e.g., xl/workbook.xml) contains a malicious external-entity declaration; the vulnerable parser will expand the entity, enabling file-disclosure/SSRF-style reads and potentially denial of service. This is an unauthenticated remote endpoint, so any unauthenticated caller can trigger it.

_No vulnerabilities found._ — (that second line is omitted; the above is the only finding)

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded in-memory credentials with weak passwords
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:113`
- **CWE**: CWE-798
- **Evidence**:
```
.withUser("joychou").password("joychou123").roles("USER").and()
.withUser("admin").password("admin123").roles("USER", "ADMIN");
```
- **Explanation**: Real-looking credentials (including an admin account) and plaintext passwords are committed to source control. Anyone with source access (repo, build artifacts, backups) knows the admin credentials and can log in as ADMIN. Passwords are also stored in memory in plaintext (`password(...)` without encoding), so they are visible in heap dumps and logs.

### [MEDIUM] CSRF protection disabled by default
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:32`
- **CWE**: CWE-352
- **Evidence**:
```
@Value("${joychou.security.csrf.enabled}")
private Boolean csrfEnabled = false;
```
and
```
if (!csrfEnabled) {
    return false;
}
```
- **Explanation**: When the `joychou.security.csrf.enabled` property is absent or false, the request matcher matches everything as "no CSRF check", so all state-changing requests are accepted without a CSRF token. Additionally, `.ignoringAntMatchers(csrfExcludeUrl)` (line 67) means any URL placed in that exclude list is fully exempt from CSRF validation; if state-changing endpoints are excluded, an attacker can drive authenticated POST requests against the app from a third-party page.

### [LOW] CORS configuration uses an invalid/malformed origin and permits credentials
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:97`
- **CWE**: CWE-942
- **Evidence**:
```
allowOrigins.add("joychou.org");
allowOrigins.add("https://test.joychou.me");
...
configuration.setAllowCredentials(true);
```
- **Explanation**: The origin `"joychou.org"` is not a valid CORS origin (no scheme), so it is meaningless as an allow-list entry, and the class mixes a placeholder entry with a real one while setting `allowCredentials(true)`. Any origin matching the test domain will be granted credentialed cross-origin access; if the list is later widened (e.g., `*`), credentialed CORS with credentials is a classic cross-site request risk. The configuration is fragile and not production-safe as written.

No other verifiable exploitable issues were found (e.g., CSRF exclude list and `noNeedLoginUrl` contents are deployment-dependent and not exploitable in the fixed code as shown).

## src/main/resources/logback-online.xml

### [LOW] Logback JMX configurator exposes mutable logging MBeans
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-200 (Exposure of sensitive information) / CWE-250 (Execution with unnecessary privileges)
- **Evidence**:
```
    <jmxConfigurator/>
```
- **Explanation**: `<jmxConfigurator/>` registers Logback's runtime configuration and metrics MBeans on the JMX MBeanServer. Any code/process able to reach that MBeanServer (locally, or via an exposed/remote JMX/RMI connector) can read current configuration state and change logging levels/appenders at runtime, which can be used to suppress or alter logging of security-relevant events or to switch levels to verbose/debug and increase information disclosure in logs. By default this binds only to the local platform MBeanServer, so exploitability depends on how JMX is exposed; it should be omitted or restricted unless JMX operations are required.

_No vulnerabilities found._
