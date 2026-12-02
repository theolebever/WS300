
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are concatenated directly into the HTML response without any output encoding or sanitization. An attacker can craft a POST request with a payload such as `<script>...</script>` in either parameter and have it executed in the victim's browser in the context of the application, enabling session theft, phishing, or further actions on behalf of the user.

### [MEDIUM] Broken access control: "user" role granted account_manager permission
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-269
- **Evidence**:
```
\jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: `$roleId2` is the "User" role and `$permId5` is the "account_manager" permission. Because the user role is assigned the account_manager permission, any user holding the "user" role (e.g., Shivam, user_id 101) passes `\jf::Check($resource, $userId)` for the `account_manager` resource, granting access to a resource that should be restricted to administrators. This is the intended lesson flaw, but as written it is a concrete broken access control weakness: authorization is enforced solely by the role-permission assignment, and the assignment grants excessive privileges.

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Broken access control: any logged-in user can delete arbitrary users by tampering the POST action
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
- **Explanation**: The "Delete" button is only rendered for admins (see `showScreen2`), but the server-side handler never checks the caller's role before deleting. Any authenticated user (e.g., an employee) can POST `action=Delete&user=<victim_id>` and delete any other user. The only server-side guard is a self-delete check, which is trivially bypassed by targeting another user. Impact: unauthorized deletion of user records (data loss).

### [HIGH] Broken access control / IDOR: any logged-in user can view any other user's PII
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
}
```
```
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The "View" action is not role-restricted server-side; `$_POST['user']` is used directly to fetch and render the target user's full record (street, city, phone, salary, credit card number, card limit). An employee (whose UI only offers their own record) can POST `action=View&user=<other_id>` to read another user's sensitive personal and financial data. Impact: unauthorized disclosure of PII/financial data.

### [MEDIUM] Stored/reflected XSS via unescaped user data in HTML output
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
foreach ($users as $user) {
    $this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
}
```
and
```
<h4 style="display:inline">Welcome '.$currentUserDetails["first_name"].'</h4>
```
```
<td>$userDetails[first_name]</td>
```
- **Explanation**: Database-stored values (first_name, last_name, street, city, phone, salary, cc_no, cc_limit) are concatenated into HTML without escaping. Any value containing HTML/JS (e.g., via the seeded data or any path that writes user-controlled fields) is rendered as markup, allowing script execution in the victim's browser. Impact: session theft / script execution in the application context.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Passwords are stored and compared in cleartext (also hardcoded in `reset()`, e.g. `'larry'`, `'curly'`). Anyone with read access to the table (or who can query it) obtains all credentials, enabling full account takeover. Impact: credential compromise for all users.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication via exception path
- **File**: `challenges/single/FailOpenAuthentication/index.php:78-91`
- **CWE**: CWE-636 (Not Fail-Safe Defaults) / CWE-754
- **Evidence**:
```php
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
- **Explanation**: The session is saved (`saveSessionData`) before credential validation. If the `password` parameter is omitted (or otherwise causes an exception, e.g., undefined index), the `catch` block swallows the error and marks the lesson/login as successful without deleting the session. An attacker who submits a login form with only `username` (no `password`) bypasses authentication entirely and is treated as logged in.

### [MEDIUM] Reflected XSS via unescaped username in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: `$username` is taken from `$_POST['username']` (stored in the session at line 76) and concatenated directly into the HTML output. An attacker can submit a username containing HTML/JavaScript payloads (e.g., `<script>...</script>`) and have it rendered in the page, executing script in the victim's browser.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31-32`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: Credentials are hardcoded in source. Anyone with access to the source (or the repository) can authenticate as the built-in user. (Note: this is the intended design of the training lesson.)

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Unauthenticated access to configuration page via forced browsing
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Any request whose `__r` parameter ends with `/conf` is treated as authorized and renders the configuration page ("You can reset the admin password") with no authentication, authorization, or session check. An attacker who guesses the URL can reach the config page directly. Note: this is the intended, by-design behavior of the WebGoat "Forced Browsing" training lesson (the lesson exists to demonstrate this flaw), so it is not an accidental defect — but as written, the access control is purely URL-based and would be a real broken-access-control issue in any production context.

_No other vulnerabilities found._

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unescaped `$_POST['username']` in password message
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
```
- **Explanation**: The attacker-controlled `username` POST parameter is interpolated directly into the HTML response without any output encoding or sanitization. An attacker who submits a crafted `username` (e.g., `<script>alert(document.cookie)</script>`) along with the correct `color` value causes arbitrary script execution in the victim's browser, enabling session theft and other client-side attacks.

### [MEDIUM] Hardcoded credential in source code
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: A real-looking password is embedded as a class constant in the source tree. Anyone with access to the repository (or the deployed file) can read it and reuse the credential. Secrets should be stored in environment variables or a secrets manager, not in source code.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaws are intentional teaching material rather than production defects.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without HttpOnly (and Secure) flags
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie in Cookie Without HttpOnly Flag)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie carrying the session-like value `SESSION-123456678` is set with the `httponly` parameter explicitly `false` (and no `secure` flag). Any XSS in the page can read this cookie via `document.cookie` and exfiltrate it, allowing session hijacking. The lesson only sets the cookie with `httponly=true` after the user submits the correct answer (line 76), so the default state is insecure. Note this is the intended behavior of the WebGoat lesson, but as written the code ships an insecure cookie.

_No other vulnerabilities found._

## challenges/single/HiddenFields/index.php

### [MEDIUM] Client-supplied price/quantity trusted for charging (hidden-field tampering)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from POST data (hidden form fields) and used both to compute the charge and to decide completion, with no server-side validation or re-computation from a trusted source. An attacker who intercepts/modifies the form can set `price` to a value below 3000 (or 0) and complete the lesson / "pay" an arbitrary amount. Note: this is the intentionally vulnerable lesson in the WebGoat training app, so the flaw is by design rather than an accidental defect.

_No other vulnerabilities found._ (The `$amountCharged` output is not directly injectable because the multiplication coerces POST values to numeric; no other injection, auth, or crypto issues are present in this file.)

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unescaped username output
- **File**: `challenges/single/LogSpoofing/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$userName = urldecode($_POST['username']);

if (strpos($userName, "\n") !== false) {   // If the submission is correct
    $this->setCompleted(true);
    $userName = str_replace("\n", "<br>", $userName);   //To display a new line in HTML
}
$this->htmlContent .= " $userName";
```
- **Explanation**: The submitted `username` is only URL-decoded and then concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an event-handler/img-based payload) and it will be rendered as live markup in the page, executing in the context of the application. The `str_replace("\n", "<br>", ...)` only rewrites newlines and does not neutralize HTML/JS, so the XSS is reachable regardless of whether the newline check passes. Impact: arbitrary script execution in the victim's browser (session theft, phishing, etc.).

Note: this file is part of a deliberately vulnerable training application (WebGoat), so the flaw is intentional for the lesson; it should not be deployed as-is in a real environment.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` comes directly from `$_POST['station']` (line 106) with no validation or parameterization. An attacker can submit a payload such as `101 OR 1=1` (as the lesson hints suggest) to alter the query, bypass the intended filter, and read arbitrary rows from the `weather` table — or, depending on the database driver/permissions, execute further statements. This is a classic unauthenticated SQL injection.

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST value is echoed into the HTML response without encoding. An attacker can inject markup/script (e.g. `<script>...</script>`) that executes in the victim's browser when the page is rendered, enabling session theft or other client-side attacks.

### [MEDIUM] Unescaped output of database query results (stored/reflected XSS)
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
- **Explanation**: Values returned from the database are concatenated into the HTML without escaping. Any attacker-controlled data stored in the table (or reflected via the injected query) is rendered as live markup, allowing script execution in the browser.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unsanitized file parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:87`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```php
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    // Add pre tags so that file is displayed in actual format
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The user-supplied `file` POST parameter is concatenated directly onto the allowed directory without any normalization or validation. An attacker can submit `../../etc/passwd` (or any path) to read arbitrary files readable by the web server, and the file contents are rendered into the response. The `strpos($fileName, "/")` check at line 95 only gates the "completed" flag, not access control, so it provides no protection.

### [MEDIUM] Reflected XSS via unescaped file name and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The attacker-controlled `$fileName` is echoed into the HTML without escaping, and the contents of the read file are also inserted raw. If the file contents (or the file name) contain HTML/JavaScript, it is rendered in the victim's browser, enabling script execution in the application's origin.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so these flaws are intentional teaching material rather than accidental defects.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unescaped user-supplied email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```
$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']); //Save the email contents
...
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `content` POST parameter is stored in the session and later concatenated directly into the page HTML without any output encoding. An attacker who can submit the stage-1 form (or coerce a victim into doing so) can inject arbitrary HTML/JavaScript that executes in the victim's browser in the application's origin, enabling session theft and other client-side attacks.

### [MEDIUM] Host header injection via unvalidated HTTP_HOST
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-113
- **Evidence**:
```
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `$_SERVER[HTTP_HOST]` is attacker-controlled and is inserted into an HTML attribute without escaping or validation. A crafted Host header can inject markup/attributes into the generated link, leading to HTML/attribute injection and potentially phishing or XSS-style content manipulation.

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in source. Anyone with access to the repository can log in as the lesson user, defeating the authentication check at line 89.

### [MEDIUM] Session fixation — session not regenerated on login
- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-384
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
    // Valid Login
    $this->saveSessionData(self::SESSION_LEVEL, 4);
}
```
- **Explanation**: After successful authentication the session identifier is never regenerated (no `session_regenerate_id()`), so a pre-login session ID supplied by an attacker remains valid post-authentication. An attacker who plants a known SID (e.g., via the `?SID=` parameter flow) can ride the victim's authenticated session. Note this is the intentional subject of the lesson, but it is a genuine session-management flaw in the code as written.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Reflected XSS via unescaped username in welcome message
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:119`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $name! You have been logged in.</h4><br>
```
with `$name` passed from `$_POST['username']` (lines 73 and 76).
- **Explanation**: When a login form is submitted, the attacker-controlled `username` value is concatenated directly into the HTML response without any output encoding. An attacker can submit a username containing HTML/JavaScript (e.g. `<script>...</script>`) and have it rendered in the page, executing arbitrary script in the victim's browser (session theft, etc.).

### [MEDIUM] Predictable, non-cryptographic authentication cookie
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-330
- **Evidence**:
```php
private function encode($string)
{
    for ($i = 0; $i < strlen($string); $i++) {
        $string[$i] = chr(ord($string[$i]) + 1);
    }
    return strrev($string);
}
```
- **Explanation**: The "authentication" cookie is a trivially reversible transformation (increment each byte by 1, then reverse) of a username plus a hardcoded, publicly visible salt (`const SALT = "12345"`, line 35). Anyone who reads the source can compute the valid cookie for the protected account (`alice`) and forge it, bypassing authentication entirely. There is no signature, encryption, or server-side session validation.

### [LOW] Hardcoded credentials and salt
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME1 = "webgoat";
const USERNAME2 = "owasp";
const USERNAME3 = "alice";
const SALT = "12345";
```
- **Explanation**: Credentials and the cookie salt are hardcoded in source, so anyone with access to the code can authenticate as any account and forge valid cookies. (Note: this is the intended design of the WebGoat training lesson, but it is a genuine weakness if deployed outside the training context.)

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized user input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (Improper Neutralization of Special Elements used in an XPath Query)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are inserted directly into the XPath expression without escaping or parameterization. An attacker can break out of the string literals (e.g., `' or '1'='1`) to alter the query logic, bypass authentication, or extract arbitrary data from the XML document (e.g., all employee records, including salary/account numbers). This is exploitable by any unauthenticated user who can submit the form.

### [MEDIUM] Unescaped XML element values rendered into HTML (Reflected/Stored XSS)
- **File**: `challenges/single/XPATHInjection/index.php:84`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
foreach ($employees as $employee) {
    $this->htmlContent .= "
    <tr>
        <td>$employee->loginID</td>
        <td>$employee->accountno</td>
        <td>$employee->salary</td>
    </tr>";
}
```
- **Explanation**: The values read from the XML (`loginID`, `accountno`, `salary`) are concatenated into the HTML response without output encoding. If the XML content (or attacker-influenced data) contains HTML/JavaScript, it is rendered in the browser, allowing script execution in the context of the application. Combined with the XPath injection, an attacker can also influence which nodes are returned and thus control the injected content.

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
- **Explanation**: The attacker-controlled `pin` value is concatenated directly into the HTML response without any output encoding or sanitization. A crafted POST request (e.g., `pin=<script>alert(document.cookie)</script>`) causes arbitrary JavaScript to execute in the victim's browser in the context of the application, enabling session/cookie theft, credential/form-field access, and other client-side attacks.

## challenges/single/XSS2/index.php

### [SEVERITY] HIGH Stored Cross-Site Scripting via unescaped message output
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```
$allMessages = $this->getMessages();
if ($allMessages) {     //If there are some messages
    foreach ($allMessages as $message) {
        $this->htmlContent .= "<li>$message[message]</li>";
    }
}
```
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is stored in the database via `addMessage()` and later concatenated directly into the HTML response without any output encoding or sanitization. An attacker who submits a message containing HTML/JavaScript (e.g., `<script>...</script>` or an `<img onerror=...>` payload) causes the payload to be rendered in the browser of any user viewing the lesson, executing arbitrary script in their session (session theft, phishing, actions performed as the victim). This is a stored XSS affecting every visitor of the page.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the flaw is intentional by design; it is reported here as requested.

## challenges/single/XSS3/index.php

_No vulnerabilities found._
