
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a crafted `user` or `resource` value containing HTML/JavaScript (e.g. `<script>...</script>`), which is reflected into the page and executed in the victim's browser, enabling session theft, phishing, or further actions in the application context.

### [MEDIUM] Excessive privilege: `user` role granted `account_manager` permission
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-269
- **Evidence**:
```
\jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: `$roleId2` is the `user` role and `$permId5` is the `account_manager` permission. Any user assigned the `user` role (e.g. Shivam, id 101) is therefore authorized to access the `account_manager` resource, which should be restricted to administrators. An attacker with a low-privilege account can request the `account_manager` resource and receive "Access Granted", bypassing the intended access control matrix.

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
- **Explanation**: The Delete branch only checks that the target user is not the logged-in user; it never verifies that the caller is an admin. An employee (or manager) can POST `action=Delete&user=<victim_id>` and delete any other user. The role check is inverted/misused (it only marks the lesson complete for employees) and does not gate the destructive operation.

### [HIGH] Broken access control: any logged-in user can view arbitrary users' PII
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
- **Explanation**: The View action trusts the client-supplied `user` parameter with no role or ownership check. An employee can POST `action=View&user=<any_id>` to read another user's street, city, phone, salary, credit card number and limit.

### [MEDIUM] Stored/reflected XSS via unescaped user data
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:212`
- **CWE**: CWE-79
- **Evidence**:
```php
<td>$userDetails[first_name]</td>
...
<td>$userDetails[cc_no]</td>
```
and
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
```
- **Explanation**: User-controlled fields (first/last name, street, city, phone, salary, cc_no, etc.) are concatenated directly into HTML without output encoding. A user with a crafted name/field value can inject arbitrary script that executes in the browser of any user viewing the record (stored XSS), and the login/user-selection dropdowns are also unescaped.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Passwords are stored and compared in cleartext (see also the hardcoded plaintext seed data in `reset()`). Anyone with read access to the table (or via the PII/data exposure above) obtains all credentials.

Note: the SQL queries use parameterized placeholders, so no SQL injection is present. The lesson is intentionally vulnerable (it is a WebGoat training challenge), but the above are the concrete, exploitable weaknesses in the code as written.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication via exception swallowing
- **File**: `challenges/single/FailOpenAuthentication/index.php:78`
- **CWE**: CWE-636 (Not Properly Controlling Externally-Controlled Input / Improper Error Handling)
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
- **Explanation**: The session is saved before authentication is verified. If the `password` parameter is omitted (or otherwise triggers an exception), the `catch` block swallows the error and marks the lesson/login as successful without deleting the session. An attacker can log in by submitting only `username` (and `submit`), bypassing the password check entirely.

### [HIGH] Stored/reflected XSS via unescaped username output
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
<form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
```
- **Explanation**: The username is taken from `$_POST['username']`, stored in the session, and echoed back into the HTML without any output encoding. An attacker can submit a username containing HTML/JavaScript (e.g., `<script>...</script>`) and have it rendered in the page, executing script in the victim's browser (stored XSS via the session).

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: Credentials are hardcoded in source. Anyone with access to the code (or the repository) knows the valid login, defeating the authentication check.

### [LOW] Session data saved before authentication completes
- **File**: `challenges/single/FailOpenAuthentication/index.php:76`
- **CWE**: CWE-384 (Session Fixation / Improper Session Management)
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_NAME, $_POST['username']);
```
- **Explanation**: The session is populated with the username before the credential check runs. Any path that skips the deletion branch (e.g., the exception path) leaves an authenticated-looking session in place, and the session is never regenerated on login.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Unauthenticated access to configuration page (forced browsing)
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Any request whose `__r` parameter ends with `/conf` is granted access to the configuration page with no authentication, authorization, or session check. An attacker can simply guess/append the `/conf` path to reach the admin configuration page (the lesson's stated objective). Note: this is the intended behavior of the WebGoat "Forced Browsing" training lesson, so it is a deliberate, by-design weakness rather than an accidental defect — in a production application this would be a real broken-access-control vulnerability.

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
- **Explanation**: The attacker-controlled `username` POST parameter is interpolated directly into the HTML response without any output encoding. An attacker who submits a valid `username`/`color` combination (or otherwise triggers the success branch) can inject arbitrary HTML/JavaScript, e.g. `username=<script>alert(document.cookie)</script>`, executing in the victim's browser session.

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username and password are stored in plaintext in the source code and are also echoed back to the user in the success message. Anyone with access to the repository or the source file can read the credential and reuse it.

Note: the loose `==` comparison on line 73 is a weakness but is not independently exploitable here beyond the intended lesson behavior, so it is not reported as a separate finding.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without the HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie in Client-Side Storage)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is written with the `httponly` parameter explicitly set to `false`, so the session-like value (`SESSION-123456678`) is readable from client-side JavaScript. Any XSS in the page (or a compromised third-party script) can exfiltrate the cookie via `document.cookie`, allowing an attacker to replay the session. Note this is the intentional subject of the WebGoat lesson (the "true" branch at line 76 sets it with HttpOnly), so it is a deliberate training weakness rather than an accidental flaw — but as written, the default state is insecure.

### [LOW] Hardcoded session-like credential value
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a fixed, publicly visible string (`SESSION-123456678`) rather than a per-user, cryptographically random token. Anyone reading the source (or observing the cookie) knows the value, so it provides no session uniqueness or unpredictability. Again, this is inherent to the training lesson rather than a production defect.

_Note: This file is part of WebGoat, a deliberately vulnerable training application; the insecure cookie is the intended lesson content. The findings above describe the weaknesses as present in the code, not a production deployment._

## challenges/single/HiddenFields/index.php

### [HIGH] Client-supplied price/quantity trusted for payment calculation (hidden-field tampering)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-345
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from POST data (including a hidden form field) and used both to compute the charge and to decide whether the lesson is "completed" (`price < 3000`). An attacker who intercepts and modifies the request can set `price` to 0 or any value below 3000 and bypass the intended server-side check, completing the lesson / obtaining the "paid" state without paying. The server never re-derives the price from a trusted source. Note: this is the deliberately vulnerable lesson this file implements (WebGoat "Exploiting Hidden Fields"), so the flaw is intentional for training rather than an accidental defect — but it is a genuine, exploitable client-side-enforcement weakness if this code were used outside the training context.

_No other exploitable issues found: `$amountCharged` is a numeric product of the POST values, so it is not an XSS sink; no injection, auth, or crypto flaws are present in this file._

## challenges/single/LogSpoofing/index.php

### [MEDIUM] Reflected XSS via unescaped username output
- **File**: `challenges/single/LogSpoofing/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$userName = urldecode($_POST['username']);

if (strpos($userName, "\n") !== false) {   // If the submission is correct
    $this->setCompleted(true);
    $userName = str_replace("\n", "<br>", $userName);   //To display a new line in HTML
}
$this->htmlContent .= " $userName";
```
- **Explanation**: The attacker-controlled `username` POST parameter is decoded and concatenated directly into the HTML response without any output encoding. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an event-handler payload) and it will be rendered in the page, executing in the context of the application. This is a reflected XSS; in a real deployment it could be used to steal session cookies or perform actions as the victim. Note the `str_replace("\n", "<br>", ...)` only rewrites newlines and does not sanitize markup, so the payload survives intact.

### [LOW] CRLF / log-injection via unsanitized newline handling
- **File**: `challenges/single/LogSpoofing/index.php:67-71`
- **CWE**: CWE-117
- **Evidence**:
```php
$userName = urldecode($_POST['username']);

if (strpos($userName, "\n") !== false) {   // If the submission is correct
    $this->setCompleted(true);
    $userName = str_replace("\n", "<br>", $userName);   //To display a new line in HTML
}
```
- **Explanation**: The input is explicitly allowed to contain CR/LF (`%0d%0a`), which is the intended lesson behavior. If this value is ever written to a log or other line-oriented sink, an attacker can inject forged log entries (e.g., `Smith%0d%0aLogin Succeeded for username: admin`), corrupting log integrity and misleading audit/monitoring. The code itself only renders it in HTML, but the lack of any CR/LF stripping before any logging path is a concrete weakness.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the log-spoofing behavior is intentional by design; the XSS above is the concrete, exploitable weakness in the code as written.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is passed directly from `$_POST['station']` (line 106) with no validation or parameterization. An attacker can submit a payload such as `101 OR 1=1` (as the lesson hints) to alter the query, bypass the intended filter, and read arbitrary rows from the database. Because the query is executed through the same connection, a crafted payload can also be used to extract data from other tables or, depending on the driver/permissions, perform further actions.

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST value is concatenated into the HTML response without output encoding. An attacker can inject markup/script (e.g., `<script>...</script>`) into the `station` parameter, which executes in the victim's browser when the page is rendered, enabling session theft or other client-side attacks.

### [LOW] Stored/reflected XSS via unescaped database result fields
- **File**: `challenges/single/NumericSQLInjection/index.php:111`
- **CWE**: CWE-79
- **Evidence**:
```
<td>$result[station]</td>
<td>$result[name]</td>
<td>$result[state]</td>
```
- **Explanation**: Query result values are echoed into the HTML without escaping. If any stored value contains HTML/JavaScript (e.g., via an injected or malicious record), it is rendered as markup, allowing script execution in the browser.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unsanitized file parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:87`
- **CWE**: CWE-22
- **Evidence**:
```php
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    // Add pre tags so that file is displayed in actual format
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The user-supplied `file` POST parameter is concatenated directly onto the allowed directory without any normalization or validation. An attacker can submit `../../etc/passwd` (or any path) to read arbitrary files readable by the web server, and the contents are rendered into the response. The `file_exists` check does not prevent traversal, and the completion check (`strpos($fileName, "/")`) is only a lesson-progress flag, not a control.

### [MEDIUM] Reflected XSS via unescaped file name and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The attacker-controlled `$fileName` is echoed into the HTML without escaping, and the contents of the read file are also emitted raw inside `<pre>`. A file containing HTML/JavaScript (or a crafted `file` value such as `<script>...`) can inject markup/script into the page, executing in the context of the application. Additionally, the `<option value='$file'>$file</option>` loop (line 77) reflects directory-listing names unescaped.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unescaped user-controlled email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']); //Save the email contents
...
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
- **Explanation**: The `content` POST parameter is stored in the session and later concatenated directly into the HTML response without any output encoding. An attacker who submits a payload such as `<script>...</script>` (or an `<img onerror>` tag) in the stage-1 form causes arbitrary script execution in the browser of the user viewing stage 2, enabling session theft/account takeover in a real deployment.

### [MEDIUM] Host header injection via unvalidated `$_SERVER['HTTP_HOST']`
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-644 (or CWE-80/CWE-113)
- **Evidence**:
```php
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: The attacker-controlled `Host` header is reflected into an `href` attribute. A crafted `Host` value can break out of the attribute context (e.g., containing quotes/spaces) and inject arbitrary markup/links into the page, enabling phishing or content injection.

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34-35`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in source and compared with `==` (loose comparison) at line 89. In any real deployment this exposes a valid login; the loose comparison also permits type-juggling bypasses (e.g., array/null-ish inputs).

### [MEDIUM] Session fixation by design (session not regenerated on login)
- **File**: `challenges/single/SessionFixation/index.php:87-94`
- **CWE**: CWE-384
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 3 && isset($_POST['stage3'])) {
    // Submission of Stage 3
    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
        // Valid Login
        $this->saveSessionData(self::SESSION_LEVEL, 4);
    } else {
```
- **Explanation**: After successful authentication the session identifier is never regenerated (no `session_regenerate_id()`), so a pre-login session ID supplied by an attacker remains valid post-login. This is the intended lesson mechanic, but in a real application it allows an attacker who plants a session ID before the victim logs in to hijack the authenticated session.

Note: this file is part of a deliberately vulnerable training application (WebGoat), so the session-fixation behavior is intentional lesson content; the XSS, host-header reflection, and hardcoded credentials are still concrete weaknesses in the code as written.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, unauthenticated authentication cookie (forgeable session token)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-330 (Insufficiently Random Values)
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
- **Explanation**: The "authentication" cookie is a trivially reversible transformation (increment each byte by 1, then reverse) of `username . SALT`, with the salt hardcoded in the source (`const SALT = "12345"`). Anyone who reads the source or observes one valid cookie can compute the cookie for the privileged/unauthorized user (`alice`, USERNAME3) and set it in the `AuthCookie` header. The server then trusts it (`$_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)`) and grants access, bypassing authentication entirely. No signature, MAC, or randomness is used, so the token is forgeable by any client.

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
- **Explanation**: The usernames, passwords (password equals username), and the cookie salt are all committed in plaintext. Anyone with access to the repository or the deployed source can log in as any user and forge cookies, defeating the authentication mechanism.

### [LOW] Loose string comparison for credential checks
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:71`
- **CWE**: CWE-697 (Incorrect Comparison)
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
```
- **Explanation**: Using `==` instead of `===` for credential comparison is fragile and can admit unexpected matches under type juggling (e.g., numeric-string coercion). Strict comparison should be used for authentication checks.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized user input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath expression without any escaping or parameterization. An attacker can break out of the string literals (e.g., by injecting `' or '1'='1` or a crafted predicate) to alter the query logic, bypass the login check, and enumerate/extract employee records (loginID, accountno, salary) from `employees.xml`. In this lesson the "completed" state is also granted when more than one employee matches, so a crafted payload can trivially satisfy the condition and dump the full dataset.

Note: this file is an intentionally vulnerable WebGoat training lesson, so the flaw is by design; it should not be deployed as-is in any real application.

## challenges/single/XSS1/index.php

### [HIGH] Reflected XSS via unescaped `pin` parameter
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
- **Explanation**: The attacker-controlled `pin` value is concatenated directly into HTML output without any output encoding or sanitization. An attacker can submit a POST request with a `pin` containing an HTML/JavaScript payload (e.g., `<script>...</script>` or an `onerror`/`onload` handler), and the payload is reflected into the page, executing in the victim's browser in the application's origin. This can be used to steal session cookies (e.g., `JSESSIONID`), forge requests, or deface the page. Note the `is_numeric()` check does not prevent this — it only gates the branch, and the raw value is still echoed in the error message.

### [LOW] Client-controlled lesson completion flag
- **File**: `challenges/single/XSS1/index.php:79`
- **CWE**: CWE-602
- **Evidence**:
```php
if (isset($_POST['success'])) {
    $this->setCompleted(true);
}
```
- **Explanation**: Lesson completion is granted purely by the presence of a `success` POST parameter, which the client controls. Anyone can mark the lesson complete without performing the intended action. This is by design in a training app, but it means the "completion" state is not a reliable signal of actual security behavior.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unescaped message output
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
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is stored in the database via a parameterized insert (line 111), but when rendering the message list it is concatenated directly into the HTML without any output encoding (e.g., `htmlspecialchars()`). An attacker who submits a message containing a script payload (e.g., `<script>...</script>` or an event-handler payload) causes that payload to execute in the browser of any user who views the lesson page, enabling session theft, phishing, or actions performed in the victim's context. Note this is the intended behavior of the WebGoat "XSS 2 (Stored)" training lesson; in a production context it would be a genuine stored XSS vulnerability.

_No other vulnerabilities found._

## challenges/single/XSS3/index.php

### [MEDIUM] Unsanitized POST data passed to message rendering (reflected/DOM XSS sink)
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The raw `message` parameter from the POST body is stored/rendered without any sanitization or output encoding. The lesson is explicitly designed as a DOM XSS exercise ("XSS 3 (DOM)"), and the message is later injected into the page (via `content.html` / client-side DOM handling), allowing an attacker to supply script content that executes in the victim's browser session. Impact: script execution in the page context (e.g., session/token theft, DOM manipulation) for anyone who triggers the lesson with a crafted payload. Note this is an intentionally vulnerable training lesson, not a production sink.
