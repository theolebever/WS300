
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped `$_POST` values in `$string` output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
...
$this->htmlContent .= $string;
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` (assigned to `$resource` at line 69) are concatenated directly into HTML that is appended to `$this->htmlContent` and rendered without any output encoding or sanitization. An attacker who crafts a POST request (e.g. `user=<script>alert(1)</script>&resource=<script>alert(1)</script>`) causes arbitrary script to execute in the victim's browser in the context of the application, enabling session/cookie theft, phishing, or further actions on behalf of the victim.

## challenges/single/BusinessLayerAccessControl/index.php

### [CRITICAL] Missing authorization on user deletion (no session/role check)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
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
- **Explanation**: The Delete branch never verifies that a user is logged in, and never verifies the role. The UI only renders the Delete button for admins, but that is not enforced server-side. Any logged-in employee (or an unauthenticated request, since no session check exists before this branch) can POST `action=Delete&user=<target_id>` and permanently delete any other user (e.g., the admin or another employee). The only guard is a self-deletion comparison, and the `employee` role check only sets the lesson-completed flag — it does not block the deletion. This is a business-layer access control bypass allowing unauthorized destructive actions against other users' data.

### [HIGH] Unauthorized disclosure of other users' PII via View action
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;

} elseif ($_POST['action'] == "Delete") {
```
```
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The View action takes the target user id directly from `$_POST['user']` and renders that user's full record (first/last name, street, city, phone, salary, credit card number, card limit) with no session check and no ownership/role verification. Employees are restricted by the UI to viewing only themselves, but the server does not enforce this — a POST of `action=View&user=<any_id>` (even without a session) returns another user's salary and credit card data. This is an IDOR/broken access control exposing sensitive PII.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
private function validateLogin($user, $pass)
{
    $userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
    return (count($userResult) > 0 ? 1: 0);
}
```
```
('employee', 'Larry', 'Stooge', 'larry', ...),
('employee', 'Curly', 'Stooge', 'curly', ...),
...
('admin', 'John', 'Wayne', 'john', ...)
```
- **Explanation**: Passwords are stored in the database and compared in cleartext (`password = ?`), and the seed data hardcodes well-known plaintext passwords ('larry', 'curly', 'eric', 'tom', 'moe', 'david', 'john'). Anyone who can read the table (or who knows the lesson's seed data) can log in as any account, including the admin. Passwords should be stored as salted hashes (e.g., `password_hash`/`password_verify`).

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication: session saved before verification; exception leaves login state active
- **File**: `challenges/single/FailOpenAuthentication/index.php:76`
- **CWE**: CWE-636 (Not Failing Securely)
- **Evidence**:
```php
if (!isset($_POST['username'])) {
    $this->addErrorMessage("Invalid username or password");
} else {

    $this->saveSessionData(self::SESSION_NAME, $_POST['username']);

    try {
        if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
            // Login successful using valid credentials
            // Do nothing
        } else {
            // Login not successful. Delete the session, show the message
            $this->deleteSessionData(self::SESSION_NAME);
            $this->addErrorMessage("Invalid username or password");
        }
    } catch (\Exception $e) {
        // Because of the exception session
        // is not deleted and Login in successful
        $this->setCompleted(true);
    }
}
```
- **Explanation**: The username is persisted to the session (line 76) *before* credentials are checked, and the credential check is wrapped in a `try/catch`. If `$_POST['password']` is omitted (or any error is raised during the check), the exception is caught and the `catch` block simply calls `setCompleted(true)` without deleting the session. The session written at line 76 remains valid, so line 99 (`if ($user = $this->getSessionData(self::SESSION_NAME))`) treats the attacker as logged in. An unauthenticated attacker can POST `submit=1&username=<anything>` with no `password` parameter and achieve a fully authenticated state (welcome message, lesson completion) with no valid credentials.

### [MEDIUM] Stored XSS via unescaped username inserted into HTML
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
private function showWelcomeMessage($username)
{
    $this->removeHTMLForm();
    $this->htmlContent .= "<h4>Welcome $username.</h4><br>
    <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
}
```
- **Explanation**: `$username` is the raw `$_POST['username']` value stored in the session (line 76) and rendered into the page without any output encoding. Combined with the fail-open path (submit a malicious username with no `password`), the attacker's payload is stored in the session and reflected into the page on the next request, executing arbitrary script in the victim's browser (e.g., `<script>alert(document.cookie)</script>`).

### [LOW] Loose `==` comparison for credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-697 (Incorrect Comparison)
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: The credentials are compared with loose `==`. Under PHP 5/7 semantics, numeric-string inputs are cast to numbers, so `username=0&password=0` compares equal to `"webgoat"`/`"webgoat"` (both cast to 0), bypassing the check without any exception. (Behavior differs under PHP 8, where non-numeric strings are compared as strings, but the comparison is still not constant-time and not type-safe.)

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Unauthenticated access to configuration page (forced browsing / broken access control)
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The configuration page is served solely because the request path ends with `/conf`. There is no authentication, session, or authorization check anywhere in this file — any unauthenticated request whose `__r` value matches the pattern is granted access to the config page (which advertises admin password reset functionality). An attacker only needs to guess the URL (e.g. appending `/conf`) to reach it. Note this is the intended behavior of the WebGoat "Forced Browsing" lesson (a deliberately vulnerable training app), but as written the code provides no access control on the config page, so in any real deployment it would be an exploitable broken-access-control flaw. No sensitive data is exposed in this file itself (the config content is only a heading), which limits the practical impact.

_Note: No other exploitable weaknesses are present in this file. Accessing `$_REQUEST['__r']` without an `isset()` check (line 64) only triggers a PHP undefined-key warning and is not exploitable. The regex `#/conf$#` matching a trailing newline is trivial and not a real issue._

## challenges/single/ForgotPassword/index.php

### [HIGH] Hardcoded credentials in source code
- **File**: `challenges/single/ForgotPassword/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```
    const USERNAME = "admin";
    const FAV_COLOR = "green";
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username, favorite color, and the password are committed in plaintext in the source file. Anyone with read access to the repository, the deployed code, or the source archive can read the real credential and bypass the intended password-recovery flow entirely. Secrets must be stored in an external, access-controlled configuration or secrets manager, never in source.

### [MEDIUM] No lockout or rate limiting on credential guessing
- **File**: `challenges/single/ForgotPassword/index.php:71`
- **CWE**: CWE-307
- **Evidence**:
```
        if (isset($_POST['submit'])) {

            if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: The form accepts unlimited submissions with no attempt counter, delay, or lockout. An attacker can iterate over usernames/colors (the lesson hints at this) and brute-force the combination trivially, since the space of guesses is small and each attempt costs nothing.

### [MEDIUM] Loose `==` comparison enables authentication bypass
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-697
- **Evidence**:
```
            if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: Under PHP 7 semantics, comparing a numeric string with a non-numeric string casts both to numbers, so `"0" == "admin"` and `"0" == "green"` both evaluate to `true` (both cast to 0). An attacker can therefore submit `username=0&color=0` and pass the check without knowing the real credentials, unlocking the lesson/password. Strict comparison (`===`) should be used.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without the HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is written with the `httponly` parameter set to `false` (and no `secure` or `samesite` attributes). Any script running in the page context (e.g., via an XSS flaw) can read the cookie via `document.cookie`, allowing an attacker to exfiltrate the session identifier and reuse it. Note this is the deliberate subject of the lesson, but as a code-level weakness it is real: the cookie is a session credential that is client-readable.

### [LOW] Hardcoded, predictable session identifier
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-330
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The session value is a fixed, guessable string (`SESSION-123456678`), identical for every visitor and every request (it is re-set unconditionally in `start()`). A predictable session identifier can be forged/replayed by any client, defeating the purpose of the session cookie. It should be a randomly generated, per-session token.

### [LOW] Cookie lacks Secure and SameSite attributes
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-614
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `secure` and `samesite` parameters are left as `null`, so the cookie may be transmitted over plain HTTP and is not protected against cross-site requests. This exposes the session token to interception on insecure networks and to CSRF-style use.

## challenges/single/HiddenFields/index.php

### [MEDIUM] Trust of client-supplied price in hidden field (parameter tampering)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from the client (`$_POST`), including the hidden field that the server is supposed to control. An attacker who intercepts or crafts the request can set `price` to an arbitrary low value (e.g. `price=1`) and `quantity` to any value, causing the server to compute a trivial total and mark the lesson complete via the `$_POST['price'] < 3000` check. The server never derives the price from a trusted source (database, configuration, or server-side calculation), so the "secure" flow is fully bypassable by tampering with the client-side data.

Note: this file is part of an intentionally vulnerable training application (WebGoat), where this tampering is the lesson's designed purpose. The finding above describes the flaw as present in the code; the price should be validated and re-derived server-side (never taken from a hidden field), and the comparison should use validated, cast numeric values with the server-side price as the source of truth.

_No other vulnerabilities found._ (The `$amountCharged` interpolation at line 66 is not exploitable for XSS because the value is the result of a numeric multiplication, not a raw user string, and `quantity`/`price` are not echoed back verbatim.)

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
- **Explanation**: The attacker-controlled `username` POST parameter is decoded and concatenated directly into the HTML response with no output encoding or sanitization (the `\n` → `<br>` replacement on line 71 only converts newlines, leaving all other markup intact). Any HTML/JavaScript in the username — e.g. `<script>alert(document.cookie)</script>` or an `<img onerror=...>` payload — is rendered as live markup in the page. An attacker who can get a victim to submit a crafted username (e.g. via a crafted form/link) can execute script in the victim's browser, hijack the session, or perform actions as the victim.

Note: the log-spoofing behavior itself (accepting CR/LF so the lesson completes) is the intended, documented purpose of this training lesson, so it is not reported as a defect; the unescaped HTML sink is the exploitable weakness.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] Unsanitized POST input concatenated into SQL query (SQL Injection)
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
```php
$queryResults = $this->getWeatherInfo($_POST['station']);
```
- **Explanation**: `$_POST['station']` is passed directly into `getWeatherInfo()` and concatenated into the `WHERE station = ...` clause without any validation, casting, or parameterization. An attacker can supply arbitrary SQL (e.g. `101 OR 1=1`) to alter the query logic, extract all rows from the table, or otherwise manipulate the database. The lesson's own hints confirm the intended attack pattern (`101 OR 1 = 1`).

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST value is echoed into the HTML response without output encoding. An attacker can submit a payload such as `<script>...</script>` (or an event-handler payload) as `station` and have arbitrary JavaScript execute in the victim's browser in the application's origin, enabling session theft, phishing, or further actions on the page.

### [MEDIUM] Unescaped database-result output (stored/reflected XSS)
- **File**: `challenges/single/NumericSQLInjection/index.php:111`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "
<tr>
    <td>$result[station]</td>
    <td>$result[name]</td>
    <td>$result[state]</td>
    <td>$result[min_temp]</td>
    <td>$result[max_temp]</td>
</tr>";
```
- **Explanation**: Query results are interpolated into the HTML without escaping. Because the query is manipulable via the SQL injection above, attacker-controlled data from the database (or values returned by a UNION/malicious query) can be rendered as raw HTML/JavaScript, producing HTML/script injection in the page.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal / arbitrary file read via unsanitized POST parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:87`
- **CWE**: CWE-22
- **Evidence**:
```
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    // Add pre tags so that file is displayed in actual format
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The user-supplied `file` POST parameter is concatenated directly onto the allowed directory with no normalization, allowlist check, or canonicalization. An attacker can submit `../` sequences (e.g. `../../../../etc/passwd`) to read any file readable by the web server process, and the contents are rendered into the response. The only access control is the `file_exists` check, which does not restrict the path. Note the completion check on line 95 (`strpos($fileName, "/") != false`) is not a control — it only marks the lesson complete and does not block the read.

### [MEDIUM] Reflected XSS via unescaped output of POST parameter and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: The raw `$fileName` value and the raw contents of the read file are concatenated into the HTML response without any output encoding or sanitization. Because the file path is attacker-controlled (see path traversal above), an attacker can read a file containing HTML/JavaScript (or inject a payload directly via the `file` parameter, e.g. `<script>...</script>`) and have it rendered in the victim's browser, executing script in the application's origin.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored/reflected XSS via unsanitized email content output
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 2 && isset($_GET['SID'])) {
    ...
}
...
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
(with `$emailContent` originating from `$_POST['content']` at line 79: `$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']);`)
- **Explanation**: The `content` field submitted in Stage 1 is stored verbatim in the session and concatenated unescaped into `$this->htmlContent`, which is rendered as the page body. An attacker can submit arbitrary HTML/JavaScript (e.g. `<script>alert(document.cookie)</script>`) as the "email" content; it is then rendered on the Stage 2 page, executing in the victim's browser and allowing session/cookie theft or actions performed as the logged-in user.

### [HIGH] Session fixation — session ID never regenerated on authentication
- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-384
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 3 && isset($_POST['stage3'])) {
    // Submission of Stage 3
    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
        // Valid Login
        $this->saveSessionData(self::SESSION_LEVEL, 4);
    } else {
        $this->addErrorMessage("Invalid Login credentials");
    }
}
```
- **Explanation**: After a successful login, the code only writes lesson-state keys into the existing session (`SESSION_LEVEL = 4`); it never calls `session_regenerate_id()` (or otherwise rotates the session identifier). An attacker who first obtains a valid session identifier (e.g. via a crafted link carrying a chosen SID, as the lesson itself demonstrates) can force the victim to authenticate under that known ID. The attacker then reuses the same SID to ride the victim's authenticated session and reach the post-login stages.

### [MEDIUM] XSS via attacker-controlled Host/URI reflected into href attribute
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
private function replaceURLInContent()
{
    $anchor = "<a href='?'";
    $anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";

    $this->htmlContent = str_replace($anchor, $anchorWithURL, $this->htmlContent);
}
```
- **Explanation**: `$_SERVER[HTTP_HOST]` and `$_SERVER[REQUEST_URI]` are attacker-controlled request data inserted directly into a single-quoted `href` attribute without any sanitization or encoding. A value containing a single quote (e.g. a crafted Host header or request URI) breaks out of the attribute and injects arbitrary HTML/attributes into the rendered page.

_Note: the hardcoded `Jane`/`tarzan` credentials (lines 34–35) are lesson constants for the training flow, not real secrets, and the `strpos(...)` truthiness check on line 76 (which rejects a valid `?SID=` at position 0) is a logic bug, not a security flaw, so neither is reported._

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, reversible auth cookie with hardcoded salt (authentication bypass)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:35`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-327
- **Evidence**:
```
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
- **Explanation**: The "encoding" is a trivially reversible transformation (increment each byte by 1, then reverse) with a hardcoded, publicly visible salt and a hardcoded username list. Anyone can compute the valid cookie value for the protected user (`alice`) offline and send it as the `AuthCookie` header, bypassing authentication entirely. The cookie is accepted at lines 95–99 with no signature or integrity check, so the attacker gains authenticated access to the lesson's protected content (and in a real deployment, full account takeover).

### [MEDIUM] Hardcoded credentials (username == password)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:71`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
```
- **Explanation**: Usernames and passwords are hardcoded constants (`webgoat`, `owasp`) and the password check is identical to the username check. Anyone with source access (or anyone who reads the lesson) can log in as either account without knowing a secret. Additionally, the loose `==` comparison on lines 71/74/91–95 is a type-juggling hazard for string comparisons.

### [LOW] Session cookie set without HttpOnly/Secure flags
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The authentication cookie is set without `HttpOnly`, `Secure`, or `SameSite` attributes. It is readable via JavaScript (XSS can exfiltrate it) and is sent over plain HTTP. Combined with the predictable cookie value, this widens the impact of any script-injection or transport-layer weakness.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized POST input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection) / CWE-89 family
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath expression without any sanitization or parameterization. An attacker can break out of the string literals (e.g., by submitting `' or '1'='1` or a crafted expression such as `' or count(/employees/employee)>1 or '`) to alter the query logic. This allows an attacker to bypass the intended login check, match arbitrary/all employee records, and read the full contents of `employees.xml` (loginIDs, account numbers, salaries), which are then rendered in the response. Note the lesson is also "completed" when more than one record matches (`count($employees) > 1` at line 76), so a single crafted injection both authenticates the attacker and dumps the dataset. The fix is to use parameterized XPath (e.g., `$xml->xpath('...', array('user' => $_POST['username'], 'pass' => $_POST['pass']))` with `$expr->registerNamespace`/variable binding or a proper query builder) and never concatenate user input into the expression.

### [LOW] Unescaped XML data rendered into HTML (potential XSS)
- **File**: `challenges/single/XPATHInjection/index.php:84`
- **CWE**: CWE-79
- **Evidence**:
```php
<td>$employee->loginID</td>
<td>$employee->accountno</td>
<td>$employee->salary</td>
```
- **Explanation**: The values pulled from the XML are interpolated into the HTML response without `htmlspecialchars()` escaping. In this specific lesson the XML is a static local file, so exploitation is limited, but any attacker-influenced content in the XML (or via a later change to the data source) would be reflected as active HTML/script. Output should be escaped (e.g., `htmlspecialchars($employee->loginID, ENT_QUOTES, 'UTF-8')`).

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the XPath injection is by design; the findings above describe the concrete weakness as written.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting via unsanitized `pin` POST parameter
- **File**: `challenges/single/XSS1/index.php:71`
- **CWE**: CWE-79
- **Evidence**:
```
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The `pin` value from the POST body is interpolated directly into the response HTML without any output encoding or sanitization. Any non-numeric input (e.g., a `<script>` tag or an `<img onerror=...>` payload) satisfies the `!is_numeric($pin)` branch, so the raw payload is reflected into the page and executed in the victim's browser. An attacker can craft a URL/form that triggers the payload in a victim's session, enabling script execution in the application's origin — for example, reading session/JSESSIONID cookies (as the lesson hints indicate) or interacting with the credit-card form field. Note this is the intentionally vulnerable behavior of the WebGoat "XSS 1 (Reflected)" training lesson; in a production context the fix is to contextually escape output (e.g., `htmlspecialchars($pin, ENT_QUOTES, 'UTF-8')`) and/or validate the input strictly before echoing it.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unescaped message output
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
foreach ($allMessages as $message) {
    $this->htmlContent .= "<li>$message[message]</li>";
}
```
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is stored in the database via a parameterized query (safe from SQL injection) but is later rendered back into the page with no output encoding, sanitization, or context-aware escaping. Any message containing an HTML/JavaScript payload is emitted verbatim inside the `<li>` element, so it executes in the browser of any user who views the lesson page. An attacker who submits a crafted message (e.g., a `<script>` or event-handler payload) can execute arbitrary script in the victim's session — reading cookies, performing actions on their behalf, or redirecting them — and the payload persists in the database until the lesson is reset/completed.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the flaw is by design; it is reported here as a code-review finding, not as a production defect.

## challenges/single/XSS3/index.php

Note: this file is part of WebGoat, an intentionally vulnerable training application, and this lesson ("XSS 3 (DOM)") is designed to be exploited. The finding below is the actual sink in this PHP file; the intended exploit path is client-side (via `content.html` and the URL fragment), which is not shown here.

### [HIGH] Unsanitized POST input stored without validation or escaping
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: `$_POST['message']` is taken directly from user input and passed to `addMessage()` with no validation, sanitization, or output encoding. If the stored message is rendered into the lesson page (as WebGoat's lesson framework does), an attacker-controlled `message` value is injected into the page as HTML/script, enabling script execution in the context of the application (stored/reflected XSS). In this lesson the intended exploit is DOM-based via the URL fragment, but this PHP sink is an unsanitized input path that would execute attacker-supplied markup/script if rendered unescaped. In a real deployment this would be a stored/reflected XSS; in this training app it is the deliberate, intentional vulnerability the lesson is built around.
