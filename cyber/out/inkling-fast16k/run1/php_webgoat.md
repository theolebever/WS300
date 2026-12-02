
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$resource` (from `$_POST['resource']` at line 69) are concatenated directly into the HTML response without any output encoding. An attacker can submit a crafted `user` or `resource` value containing HTML/JavaScript (e.g. `<script>...</script>`), which is reflected into the page and executed in the victim's browser, enabling session theft, phishing, or actions performed in the victim's context.

### [MEDIUM] Access-control completion logic grants completion to any non-Mark user
- **File**: `challenges/single/AccessControlMatrix/index.php:79`
- **CWE**: CWE-863
- **Evidence**:
```
if ($resource == "account_manager" && $userId != ($this->getUserId("Mark"))) {
    $this->setCompleted(true);
}
```
- **Explanation**: The lesson marks itself complete whenever any user other than Mark successfully passes the RBAC check for `account_manager`. The completion decision is based solely on the user's identity (`$userId != Mark`) rather than on the actual role/permission being verified, so the access-control outcome is not enforced by the completion logic — any non-Mark account that obtains access to the resource is treated as a successful bypass. (Note: this is the intended behavior of the deliberately vulnerable lesson, but as written the check does not verify that the user's role legitimately grants the resource.)

_No vulnerabilities found._

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Broken access control: any logged-in user can delete arbitrary users
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91`
- **CWE**: CWE-862 (Missing Authorization)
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
- **Explanation**: The only server-side check is that the target user is not the logged-in user. There is no role check before deleting — the `employee` role is only used to mark the lesson complete, not to deny the action. An employee (or any authenticated user) can POST `action=Delete` with any `user` id and delete other users (e.g., admins/managers). The UI hides the Delete button for non-admins, but that is client-side only.

### [HIGH] Broken access control: any logged-in user can view any user's PII
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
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
- **Explanation**: The View action takes `$_POST['user']` directly and renders that user's full record (street, city, phone, salary, credit card number, card limit) with no check that the requester is authorized to view that record. An employee can view another user's salary and credit card details by tampering with the `user` parameter.

### [MEDIUM] Stored/reflected XSS via unescaped user data
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
```
and
```php
<td>$userDetails[first_name]</td>
...
<td>$userDetails[cc_no]</td>
```
- **Explanation**: User-controlled fields (first_name, last_name, street, city, phone, salary, cc_no, etc.) are concatenated into HTML without escaping. Any value stored in the table (or reflected via the View action) is rendered as raw HTML/JS, allowing script execution in the victim's browser.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Passwords are stored and compared in cleartext (also hardcoded in `reset()`). Anyone with read access to the database (or who can query the table) obtains all credentials in plaintext.

### [LOW] Missing authorization check on View/Delete when session is absent
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:92`
- **CWE**: CWE-862
- **Evidence**:
```php
$loggedUser = $this->getSessionData(self::SESSION_NAME);

if ($_POST['user'] == $loggedUser) {
```
- **Explanation**: If no session exists, `$loggedUser` is null/empty; `$_POST['user']` will not equal it, so the delete proceeds and `getRole(null)` is called. The code does not explicitly require an authenticated session before performing the Delete/View actions, relying on the UI to hide the form.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication / session set before validation
- **File**: `challenges/single/FailOpenAuthentication/index.php:76`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-636
- **Evidence**:
```php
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
```
- **Explanation**: The session is written before credentials are verified. If the authentication check throws (e.g., `$_POST['password']` is absent, causing an exception/error path), the `catch` block does not delete the session and instead marks the lesson/login as successful. An attacker can submit a form with only a `username` (omitting `password`) and be treated as authenticated, gaining access to the protected welcome/logout content.

### [HIGH] Reflected XSS via unescaped username in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: `$username` comes directly from `$_POST['username']` (saved at line 76 and read back at line 99) and is concatenated into the HTML response without any output encoding. An attacker can submit a username containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) and have it rendered in the page, executing arbitrary script in the victim's browser (session theft, phishing, etc.).

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The authentication username and password are hardcoded in source. Anyone with access to the repository (or the deployed source) knows the valid credentials and can log in without knowing the real secret.

### [LOW] Non-constant-time credential comparison
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: Credentials are compared with loose `==` (and non-constant-time comparison). Loose comparison also enables type-juggling bypasses (e.g., string/number coercion), and timing differences can be used to probe the password. A strict `hash_equals()` comparison should be used.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Forced browsing to unauthenticated configuration page
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Any request whose `__r` parameter ends with `/conf` is treated as an authorized access to the configuration page, with no authentication or authorization check. An attacker who guesses the `/conf` route can reach the config page and trigger the "reset the admin password" flow. Note this is the intentionally vulnerable behavior of the WebGoat "Forced Browsing" training lesson (the hints explicitly tell the learner to guess the URL), so it is by design rather than an accidental flaw — but as written, the access control is purely URL-pattern based and would be exploitable in any real deployment. Additionally, `$_REQUEST['__r']` is read without an existence check, which can raise an undefined-index notice on requests lacking the parameter (minor robustness issue, not exploitable).

_No other vulnerabilities found._

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unescaped `$_POST['username']` in password message
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The attacker-controlled `username` POST parameter is interpolated directly into the HTML response without output encoding. When the submission matches the expected username/color, the injected payload is rendered in the page, allowing arbitrary script execution in the victim's browser (e.g., `<script>...</script>` or an `<img onerror>` payload).

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: A live-looking password is embedded in source code and is also disclosed to any client that satisfies the lesson's check. Hardcoded secrets in source are exposed to anyone with repository access and should be stored in environment variables or a secrets manager.

_Note: This file is part of WebGoat, a deliberately vulnerable training application, so these flaws are intentional lesson design rather than production defects._

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without HttpOnly/Secure/SameSite flags
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie in Cookie Without HttpOnly Flag)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie carrying the session-like value `SESSION-123456678` is set with the `httponly` parameter explicitly `false`, and no `secure` or `samesite` attributes are set. Any script running in the page (e.g., via XSS) can read the cookie via `document.cookie`, and the cookie is sent over plain HTTP. Note this is the deliberate, intentional flaw of the WebGoat "HTTPOnly Test" lesson (the correct path at line 76 sets it with `true`), so it is not a defect in a production context — but as written, the cookie is exposed to client-side script access.

_No other vulnerabilities found._

## challenges/single/HiddenFields/index.php

### [MEDIUM] Client-side price/quantity trust (hidden field tampering)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from client-supplied POST data (hidden fields) and used both for the charge calculation and for the authorization decision (`$_POST['price'] < 3000`). An attacker can intercept the request and set `price` to any value below 3000 (or manipulate `quantity`), causing the server to compute a low total and mark the lesson complete without any server-side validation of the price. The server never re-derives the price from a trusted source, so the "payment" is entirely client-controlled. Note: this is the intentionally vulnerable lesson in the WebGoat training application, so the weakness is by design rather than an accidental defect.

_No other vulnerabilities found._

## challenges/single/LogSpoofing/index.php

### [MEDIUM] Reflected XSS via unescaped username output
- **File**: `challenges/single/LogSpoofing/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$userName = urldecode($_POST['username']);
...
$this->htmlContent .= " $userName";
```
- **Explanation**: The submitted `username` is decoded and concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a payload such as `<script>alert(1)</script>` (or an HTML/JS payload) and it will be rendered in the page, executing in the context of the application. Note the `str_replace("\n", "<br>", ...)` on line 71 only replaces newlines and does not neutralize markup, so the payload survives. This is a reflected XSS (and the underlying log-spoofing/CRLF handling is the lesson's intended behavior, not a fixable control).

_Note: This file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional for the lesson; it should not be treated as a production-safe pattern._

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is taken directly from `$_POST['station']` (line 106) and concatenated into the SQL string without parameterization or validation. An attacker can submit a payload such as `101 OR 1=1` (as the lesson hints suggest) to alter the query logic, bypass the intended filter, and read arbitrary rows from the database. Depending on the underlying driver/database, this can be extended to extract data or execute further queries.

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST value is echoed into the HTML response without output encoding. An attacker can inject markup/script (e.g., `<script>...</script>`) that executes in the victim's browser when the page is rendered, enabling session theft or other client-side attacks.

### [MEDIUM] Stored/reflected XSS via unescaped database result fields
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
- **Explanation**: Query result values are interpolated directly into HTML without escaping. Any attacker-controlled data stored in the table (or returned via the injected query) is rendered as live markup, allowing script execution in the browser.

## challenges/single/PathBasedAccessControl/index.php

### [SEVERITY] HIGH Path traversal / arbitrary file read via unsanitized POST parameter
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
- **Explanation**: The user-supplied `file` POST parameter is concatenated directly onto the allowed directory without any normalization or validation. An attacker can submit `../../etc/passwd` (or an absolute path) to read arbitrary files readable by the web server and have their contents rendered in the response. The `file_exists()` check does not constrain the path, so the "allowed directory" control is ineffective.

### [SEVERITY] MEDIUM Reflected XSS via unescaped file name echo
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
```
- **Explanation**: The raw `$_POST['file']` value is written into the HTML response without output encoding. An attacker can submit a payload such as `<script>alert(1)</script>` (or an HTML/JS payload) as the file name; if the file exists check passes (or via other paths), the payload is reflected into the page and executed in the victim's browser, enabling session theft or script injection.

Note: This file is part of WebGoat, a deliberately vulnerable training application, so these flaws are intentional teaching material rather than defects in a production system.

## challenges/single/SessionFixation/index.php

### [HIGH] Session fixation: no session regeneration after authentication
- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-384
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
    // Valid Login
    $this->saveSessionData(self::SESSION_LEVEL, 4);
}
```
- **Explanation**: After a successful login, the session identifier is never regenerated (`session_regenerate_id()` is never called). An attacker who fixes a victim's session ID (e.g., by planting a known SID via a link) can ride the victim's authenticated session, gaining access as the logged-in user. This is the flaw the lesson is designed to demonstrate.

### [HIGH] Stored/reflected XSS via unescaped user-controlled email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= $emailContent;
```
- **Explanation**: `$_POST['content']` is stored in the session (line 79) and later concatenated directly into the page output without any output encoding or sanitization. An attacker can submit arbitrary HTML/JavaScript (e.g., `<script>...</script>`) which executes in the victim's browser in the application's origin, enabling session theft, phishing, or further actions.

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in the source file and shipped with the application. Anyone with access to the source (or the repository) can log in as the privileged user, bypassing authentication.

### [LOW] Host/URI injection via unvalidated `$_SERVER` values in generated link
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-644
- **Evidence**:
```php
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `HTTP_HOST` and `REQUEST_URI` are attacker-controllable and are concatenated into an `href` without validation or encoding. A crafted Host header or URI containing quote characters can break out of the attribute and inject markup/script, and the generated link can point to an attacker-chosen host (open redirect/phishing).

### [LOW] Loose comparison and flawed `strpos` check
- **File**: `challenges/single/SessionFixation/index.php:76`
- **CWE**: CWE-697
- **Evidence**:
```php
if (strpos($_POST['content'], $validLink)) {
```
- **Explanation**: `strpos()` returns `0` when the needle is found at the start of the string, which is falsy, so a valid submission beginning with `?SID=` is rejected; conversely the check is otherwise unreliable. Additionally, credentials are compared with `==` (line 89), which is loose comparison and can be bypassed in some contexts. These are logic weaknesses rather than direct exploits but undermine the lesson's validation.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, unauthenticated authentication cookie (forgeable session token)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-330 (Insufficiently Random Values)
- **Evidence**:
```php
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
- **Explanation**: The cookie value is a trivially reversible transformation (increment each byte by 1, then reverse) of `username . SALT`, with the salt hardcoded in source. Anyone who reads the source (or guesses the scheme) can compute the valid cookie for the privileged/hidden user `alice` (`USERNAME3`) and set it in the `AuthCookie` cookie, bypassing login entirely and reaching the "completed" state. There is no signature, MAC, or expiry, so the token is forgeable and replayable.

### [MEDIUM] Hardcoded credentials and salt in source
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```php
const USERNAME1 = "webgoat";
const USERNAME2 = "owasp";
const USERNAME3 = "alice";
const SALT = "12345";
```
- **Explanation**: The usernames, passwords (password equals username), and the cookie salt are all hardcoded and shipped in the source. Anyone with access to the code can authenticate as any user and forge cookies, defeating the authentication mechanism.

Note: this file is part of WebGoat, an intentionally vulnerable training application, so the weak cookie scheme is the designed lesson rather than an accidental flaw; it is reported here as the concrete weakness present in the code.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized user input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath expression without sanitization or parameterization. An attacker can break out of the string literal (e.g., by injecting `' or '1'='1` or a crafted expression) to bypass the login check, enumerate/extract all employee records (loginID, accountno, salary) from `employees.xml`, and mark the lesson as completed. The query result is then rendered into the page, so injected data is reflected to the attacker.

### [MEDIUM] Unescaped XML element values rendered into HTML (XSS)
- **File**: `challenges/single/XPATHInjection/index.php:84`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```php
<td>$employee->loginID</td>
<td>$employee->accountno</td>
<td>$employee->salary</td>
```
- **Explanation**: The values returned by the XPath query are concatenated into the HTML response without output encoding. If the XML data (or an attacker-influenced query result) contains markup/script, it is reflected into the page, allowing script execution in the victim's browser.

Note: This file is an intentionally vulnerable WebGoat training lesson, so the XPath injection is by design; it is reported here as a real, exploitable flaw in the code as written.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting via unescaped `$_POST['pin']` output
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
- **Explanation**: The attacker-controlled `pin` value is concatenated directly into the HTML response without any output encoding. A crafted POST (e.g., `pin=<script>alert(document.cookie)</script>`) causes the payload to be rendered in the victim's browser, executing arbitrary JavaScript in the application's origin. This can be used to steal session/JSESSIONID cookies, access sensitive form fields, or perform actions as the victim. (Note: this is the intentionally vulnerable lesson this file implements, but it is a genuine, exploitable reflected XSS as written.)

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unescaped message output
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```
foreach ($allMessages as $message) {
    $this->htmlContent .= "<li>$message[message]</li>";
}
```
- **Explanation**: User-supplied `$_POST['message']` is stored via `addMessage()` (line 65/111) and later concatenated directly into the HTML response without any output encoding. Any visitor who views the lesson page will have the stored payload rendered in the browser, allowing arbitrary script execution in the context of the application (e.g., session/cookie theft, DOM manipulation). Note this is the intentional lesson objective in WebGoat, but as written the sink is unsanitized and exploitable.

## challenges/single/XSS3/index.php

### [MEDIUM] Unsanitized POST input passed to message rendering (reflected XSS sink)
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The raw `$_POST['message']` value is stored/passed to `addMessage()` with no validation, encoding, or sanitization. If the lesson framework renders the stored message into the page without output encoding, an attacker can submit arbitrary HTML/JavaScript (e.g., `<script>...</script>` or an event-handler payload) and have it execute in the victim's browser in the context of the application. Note this is the intended behavior of the WebGoat "XSS 3 (DOM)" lesson — the actual DOM-based sink lives in `content.html`, which is not shown here; the PHP file itself only forwards the untrusted input. The exploitable sink is the unencoded rendering of this value, so the risk depends on how `addMessage()`/the view escapes output.
