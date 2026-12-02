
## challenges/single/AccessControlMatrix/index.php

### [MEDIUM] Reflected XSS via unsanitized `$_POST['user']` and `$_POST['resource']` output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$resource` (from `$_POST['resource']`) are concatenated directly into the HTML response without escaping or sanitization. An attacker can submit a POST body with `user` or `resource` set to an HTML/JS payload (e.g., `<script>...</script>`), which will be echoed back in the lesson page, enabling script execution in the context of the application (session/cookie theft, phishing, actions as the victim user). Note the completion check at line 79 also trusts the posted `user` value without validating that the requester is authorized to impersonate/query other users.

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Broken access control on delete action (any logged-in user can delete arbitrary users)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91-106`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-862
- **Evidence**:
```php
} elseif ($_POST['action'] == "Delete") {
    $loggedUser = $this->getSessionData(self::SESSION_NAME);

    if ($_POST['user'] == $loggedUser) {
        //User trying to delete himself. Error!!
        $this->addErrorMessage("Cannot delete itself");
    } else {

        $loggedInUserRole = $this->getRole($loggedUser);
        if ($loggedInUserRole == "employee") {
            $this->setCompleted(true);
        }

        $this->deleteUser($_POST['user']);
    }
}
```
- **Explanation**: The UI only renders a Delete button for admins, but there is no server-side authorization check. Any authenticated session (including an employee) can POST `action=Delete&user=<victim_id>` and the code deletes the target user regardless of role. An attacker can delete admin/manager accounts and data.

### [HIGH] Broken access control on View/PII disclosure (any user can view any other user's PII)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87-89` and `:202-244`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```php
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
}
```
```php
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The View action is processed without verifying that the current session belongs to or is authorized to view the requested user. An employee can POST `action=View&user=<admin_id>` to read another user's street, city, phone, salary, credit card number, and card limit.

### [MEDIUM] Stored XSS via unescaped user data in HTML output
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:130` (also `:161,:169-181,:212-240`)
- **CWE**: CWE-79
- **Evidence**:
```php
foreach ($users as $user) {
    $this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
}
```
and in showScreen3: `<td>$userDetails[first_name]</td>` etc.
- **Explanation**: Database values are concatenated into HTML without escaping. Any stored/controllable user data containing markup (e.g. `<script>` in first_name/last_name/street/city/phone/cc_no) executes in the browser of the victim, enabling script injection in the authenticated viewing session.

### [MEDIUM] Passwords stored and compared in plaintext
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:263-267`
- **CWE**: CWE-256 / CWE-327 (cleartext storage/comparison)
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Credentials are stored in the `password` column in cleartext (see seed data `'larry'`, `'curly'`, etc.) and validated via equality against the stored value. Anyone with read access to the table (or who reaches the cleartext-rendered data) can recover all credentials and replay them to log in as other users.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication bypass via uncaught exception path
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-636 (Not Failing Securely)
- **Evidence**:
```
$this->saveSessionData(self::SESSION_NAME, $_POST['username']);

try {
    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
        // Login successful using valid credentials
        // Do nothing
    } else {
        $this->deleteSessionData(self::SESSION_NAME);
        $this->addErrorMessage("Invalid username or password");
    }
} catch (\Exception $e) {
    // Because of the exception session
    // is not deleted and Login in successful
    $this->setCompleted(true);
}
```
- **Explanation**: The session is written to the session store before validation runs. If an exception is thrown inside the `try` block (e.g., omitting the `password` parameter, causing the `$_POST['password']` access to raise an error/exception), the `catch` branch does not delete the session and marks the lesson/login as complete. An attacker simply submits the login form with a username and no password (or a malformed/missing parameter) and gains an authenticated session / bypasses authentication entirely.

### [MEDIUM] Stored/reflected XSS via unsanitized username echoed into HTML
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (XSS)
- **Evidence**:
```
private function showWelcomeMessage($username)
{
    $this->removeHTMLForm();
    $this->htmlContent .= "<h4>Welcome $username.</h4><br>
    <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
}
```
- **Explanation**: The username stored in the session (`$_POST['username']`, saved at line 76) is concatenated directly into the response HTML with no output encoding. An attacker can submit a username containing markup/script, which is then rendered for the authenticated session, allowing arbitrary script execution in the victim's browser.

### [LOW] Hardcoded credentials in source
- **File**: `challenges/single/FailOpenAuthentication/index.php:32`
- **CWE**: CWE-798 (Hard-coded Credentials)
- **Evidence**:
```
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The authentication credentials are hardcoded and shipped with the application source, allowing anyone with access to the code (or the deployed source tree) to authenticate as the valid user.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Missing authorization / forced browsing into protected configuration path
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-862
- **Evidence**:
```
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Access to the configuration page is granted solely by the request path matching `/conf$`, with no authentication, session check, role check, or server-side authorization. A user who can guess/craft the path can reach the protected configuration flow and obtain the “reset the admin password” interface/lesson completion. In a real application this is a forced-browsing/broken access-control flaw; here it also relies on `$_REQUEST['__r']` being present without validation, which can trigger errors and should not be used as a security gate.

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unescaped `$_POST['username']` in password message
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
```
- **Explanation**: `$_POST['username']` is interpolated directly into the HTML response. An attacker who can submit a valid username/color pair (or craft a crafted request) can inject arbitrary HTML/JavaScript, e.g. submit `username = <script>alert(document.cookie)</script>`, causing script execution in the victim's session context (reflected XSS).

### [HIGH] Hardcoded credentials/secrets in source
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username and password are hardcoded in source code, visible to anyone with access to the repository or deployed source tree. This exposes a known credential pair and the password is then echoed back in the page.

### [MEDIUM] No rate limiting / lockout on credential guessing
- **File**: `challenges/single/ForgotPassword/index.php:71-87`
- **CWE**: CWE-307
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: The check simply compares POSTed values; there is no attempt throttling or lockout, so an attacker can brute-force the username/color combination and, once matched, receive the hardcoded password in the response.

Note: this is a deliberately vulnerable training application (WebGoat); the findings above reflect the intended lesson flaws rather than a production system problem.

## challenges/single/HTTPOnly/index.php

### [LOW] Session cookie set without HTTPOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is deliberately issued with `httponly = false` (and no `Secure` flag). Any XSS or script injection in the page can read `document.cookie` and exfiltrate the `unique2u` session identifier, allowing the attacker to replay/hijack the session. (Note: this appears to be the intentional teaching mechanism of the WebGoat lesson.)

### [LOW] Predictable/hardcoded session identifier
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-330
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a fixed, hardcoded constant (`SESSION-123456678`) used for every visitor and every request. The identifier is trivially guessable and not randomized per user, so an attacker who learns the value can forge or replay sessions and there is no uniqueness/unpredictability protecting the session.

## challenges/single/HiddenFields/index.php

### [HIGH] Trust of client-supplied price in hidden field
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
...
if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price is taken directly from a POST field (a hidden form field) without server-side validation or lookup, so any client can tamper with it (e.g., set `price` to 1) to under-charge or complete the lesson/condition. Server must derive the price from a trusted source and never trust client-supplied values. Note this is an intentionally vulnerable training lesson ("Exploiting Hidden Fields"), but as shipped code it is a concrete, exploitable weakness.

### [LOW] Unescaped output of computed amount into HTML
- **File**: `challenges/single/HiddenFields/index.php:66`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";
```
- **Explanation**: `$amountCharged` is written into the response without HTML escaping. While its value is constrained by PHP numeric-multiplication semantics, the field is reflected unsanitized, so output handling should still be escaped rather than relying on numeric coercion.

_No other vulnerabilities found._

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unescaped username output
- **File**: `challenges/single/LogSpoofing/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$userName = urldecode($_POST['username']);
...
$this->htmlContent .= " $userName";
```
- **Explanation**: The submitted username is decoded and concatenated directly into the HTML response without any output encoding or sanitization (the `<br>` replacement only applies when a newline is present). An attacker can supply `<script>...</script>` or an `onerror`/`onload` payload in the `username` field, causing arbitrary script execution in the victim's browser in the application's origin (reflected XSS), which can be used for session theft or further attacks.

### [MEDIUM] Log/record injection via unsanitized CRLF input
- **File**: `challenges/single/LogSpoofing/index.php:67`
- **CWE**: CWE-117
- **Evidence**:
```
$userName = urldecode($_POST['username']);

if (strpos($userName, "\n") !== false) {
    $this->setCompleted(true);
    $userName = str_replace("\n", "<br>", $userName);
}
```
- **Explanation**: Decoded control characters (`\r`/`\n`) are accepted and embedded into log-like output. This allows an attacker to inject forged log entries / spoof additional records in log files (e.g., a fabricated "Login Succeeded" line), corrupting audit trails and misleading log analysis. Legitimate remediation is to strip/escape CR/LF before writing to logs or rendering.

Note: This file is part of WebGoat, an intentionally vulnerable training application — the injection is the designed lesson mechanic rather than a production flaw. The XSS above is real in the sense that the code does not encode output, but it should not be treated as a finding in a production deployment.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] Numeric SQL Injection via concatenated POST parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `station` value taken from `$_POST` (line 106) is concatenated directly into the SQL query without sanitization or parameterization. An attacker can submit an arbitrary SQL fragment (e.g., `101 OR 1=1`) to alter the query logic, bypassing the intended station filter and retrieving all rows from the `weather` table (and, depending on the DB privileges, potentially more). The query is also rendered unescaped in the HTML (line 89), which additionally enables reflected XSS via script injection in the `<div>` output. Note this is a deliberately vulnerable training lesson in WebGoat, so it is expected behavior for the exercise, but as audited code it is a genuine, exploitable flaw.

### [MEDIUM] Unsanitized output / reflected XSS
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw `$_POST['station']` value is echoed into the HTML response without any output encoding or escaping. A malicious station value containing `<script>` or other HTML/JS can execute in the victim's browser (reflected XSS). The same lack of escaping appears when rendering query results (lines 111–115 and line 69), which would also permit XSS if the stored data or the injected query returns attacker-influenced content. Note: in this intentionally vulnerable training context, the XSS/SQLi are the designed lesson objectives.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unvalidated POST parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:87`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    // Add pre tags so that file is displayed in actual format
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
    $this->htmlContent .= "</pre>";
```
- **Explanation**: The user-supplied `file` POST value is concatenated directly onto the allowed directory with no canonicalization, allowlist check, or `..` filtering. An attacker can submit values such as `../../etc/passwd` (or absolute paths, depending on how `$allowedDir.$fileName` resolves) to bypass the "Path Based Access Control" boundary and read arbitrary files readable by the web process (source code, credentials, etc.). The `file_exists()` check does not restrict the path, and the `strpos($fileName, "/")` test on line 95 is only used to mark the lesson complete — it does not block access.

### [MEDIUM] Unescaped output of file contents / file name (XSS)
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: Both the attacker-controlled `$fileName` and the raw contents of the read file are concatenated into the HTML response without any output encoding. Any HTML/JavaScript contained in a readable file (or supplied through the file parameter) is rendered as live markup, allowing stored/reflected XSS and session/content tampering in the browser. The same unescaped pattern also appears at line 77 (`<option value='$file'>$file</option>`), though that value comes from directory listing rather than raw user input.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored/reflected XSS via unescaped user-supplied email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
- **Explanation**: `$emailContent` is the raw, unsanitized `$_POST['content']` from Stage 1 (line 79), stored in the session and later concatenated directly into the response HTML. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` in the email content; it is persisted in the session and emitted unescaped in the page, executing in the victim's browser (and following the same session-fixation path as the lesson). No `htmlspecialchars()`/escaping or Content-Security-Policy is applied anywhere in the method.

### [LOW] Hardcoded credentials in source code
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Authentication credentials are hardcoded as class constants and are also echoed back in the rendered hints (`Stage 3: Log in as Jane with user name jane and password tarzan`, line 67), so anyone who reads the source or the page can log in as Jane. Secrets must not live in source control; they should come from configuration or a secrets store.

No other vulnerabilities found.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, hardcoded authentication cookie enabling impersonation
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```php
const USERNAME3 = "alice";
const SALT = "12345";
...
private function encode($string)
{
    for ($i = 0; $i < strlen($string); $i++) {
        $string[$i] = chr(ord($string[$i]) + 1);
    }
    return strrev($string);
}
```
- **Explanation**: The cookie value is a deterministic, non-cryptographic encoding (each byte incremented by 1, then reversed) of `username . SALT`, where the salt is a hardcoded constant (`"12345"`) shipped in the source. An attacker can compute the valid cookie for `alice` (the protected identity whose cookie sets `setCompleted(true)`) offline with trivial arithmetic, set `AuthCookie` in the request, and be authenticated as `alice` without any credentials. No signature or expiry is used, so the cookie is replayable and cannot be tied to a session.

### [MEDIUM] Hardcoded credentials and salt in source code
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798 (Use of Hard-Coded Credentials)
- **Evidence**:
```php
const USERNAME1 = "webgoat";
const USERNAME2 = "owasp";
const SALT = "12345";
...
if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
```
- **Explanation**: Both the logins (`webgoat`/`webgoat` and `owasp`/`owasp`) and the HMAC-like salt are committed in plaintext. Anyone with source access can authenticate as the known users and derive the cookie encoding, defeating the authentication boundary.

Note: The code is part of an intentionally vulnerable training app (WebGoat), but it is real, exploitable weakness in the shown code: the cookie authenticates the user, so the weakness is exploitable as described.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized XPath query construction in authentication
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-91
- **Evidence**:
```
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are concatenated directly into an XPath expression without sanitization or parameterization. An attacker can break out of the predicate and alter the query, bypassing the login logic and retrieving employee records that should not be returned; it can also manipulate the `count($employees)` check to mark the lesson complete or expose account data.

## challenges/single/XSS1/index.php

### [HIGH] Reflected cross-site scripting via unescaped POST input
- **File**: `challenges/single/XSS1/index.php:71`
- **CWE**: CWE-79
- **Evidence**:
```php
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The attacker-controlled `pin` value is reflected directly into the HTML response without output encoding when the validation fails. A victim who submits a crafted `pin` can have attacker-supplied markup/script rendered in the page context, enabling script execution in the victim's browser and impact such as session/cookie exposure or access to adjacent page content.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unsanitized message rendering
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
$allMessages = $this->getMessages();
if ($allMessages) {     //If there are some messages
    foreach ($allMessages as $message) {
        $this->htmlContent .= "<li>$message[message]</li>";
    }
}
```
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is persisted to the database via `addMessage()` and later concatenated directly into the HTML response without output encoding. Any attacker (or user) who submits a message containing HTML/JavaScript payloads (e.g. `<script>...</script>`) will have it executed in the context of the page for any visitor who views the lesson, enabling session/cookie theft, DOM manipulation, or further client-side attacks. Note this file is part of an intentionally vulnerable training app (WebGoat), but as written the flaw is real and exploitable in any deployment of this code.

## challenges/single/XSS3/index.php

_No vulnerabilities found._
