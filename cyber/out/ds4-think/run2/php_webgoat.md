
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Broken Access Control - overprivileged role assignment
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-269
- **Evidence**:
```
\jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: In `reset()`, `$roleId2` is the `user` role and `$permId5` is the `account_manager` permission. This grants every normal user access to an admin-only resource. An attacker can POST `user=Shivam&resource=account_manager`; `\jf::Check()` returns true and access is granted, allowing unauthorized access to account management functionality.

### [MEDIUM] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/AccessControlMatrix/index.php:73-74`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: The `user` and `resource` POST parameters are interpolated directly into HTML without escaping. An attacker can submit values such as `"><script>alert(document.cookie)</script>` in either parameter, causing arbitrary JavaScript to execute in the victim's browser when the lesson page is rendered. This can lead to session hijacking or actions performed on behalf of the victim.

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Missing access control on "View" action exposes all user data
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87-89`
- **CWE**: CWE-639
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
}
```
- **Explanation**: The `View` branch calls `showScreen3()` without verifying that the requester is authenticated or authorized to view the selected user. `showScreen3()` uses `$_POST['user']` directly in `getUsers()`, so an attacker can submit `action=View&user=<id>` for any user ID and read that user's salary, credit card number, and card limit. Because this branch executes before the session check at line 109, even an unauthenticated request can reach it.

### [HIGH] Missing authorization on "Delete" action allows any logged-in user to delete arbitrary users
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91-105`
- **CWE**: CWE-862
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
- **Explanation**: The only check performed is that the target user is not the current user. The `$loggedInUserRole` value is fetched but only used to mark the lesson complete; it is never used to authorize the deletion. Therefore any authenticated employee or manager can submit `action=Delete&user=<admin_id>` and delete any other user, including administrators.

### [MEDIUM] Cross-Site Request Forgery on "Delete" action
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91-104`
- **CWE**: CWE-352
- **Evidence**:
```
} elseif ($_POST['action'] == "Delete") {
    $loggedUser = $this->getSessionData(self::SESSION_NAME);

    if ($_POST['user'] == $loggedUser) {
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
- **Explanation**: The `Delete` action is a state-changing POST request with no CSRF token. If a logged-in user visits an attacker-controlled page that automatically submits a form to this endpoint with `action=Delete&user=<target>`, the victim's browser will include the session cookie and the target user will be deleted without the victim's consent.

## challenges/single/FailOpenAuthentication/index.php

### [CRITICAL] Fail-open authentication bypass via exception handling
- **File**: `challenges/single/FailOpenAuthentication/index.php:76-91`
- **CWE**: CWE-287
- **Evidence**:
```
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
- **Explanation**: The login session is stored before credentials are verified. If any exception is raised during the comparison of `$_POST['username']`/`$_POST['password']` — for example, by omitting the `password` parameter so the undefined-index access is converted to an exception by the PHP error handler — the `catch` block marks the user as authenticated and does not delete the session. An attacker can bypass authentication by causing an error during login.

### [MEDIUM] Stored XSS in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: `$_POST['username']` is stored in the session and later interpolated directly into HTML in `showWelcomeMessage()` without escaping. A crafted username such as `<script>alert(document.cookie)</script>` will execute in the victim's browser when the welcome page is rendered. This can be combined with the authentication bypass to store the payload without knowing valid credentials.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31-32`
- **CWE**: CWE-798
- **Evidence**:
```
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The application contains static credentials in source code. Anyone with access to the source, or who knows the default values, can authenticate as the fixed user. Hardcoded credentials should be replaced with a secure credential store or environment configuration.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Missing authorization on configuration page (Forced Browsing)
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-425
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The handler exposes the configuration page whenever the request parameter `__r` ends in `/conf`, with no authentication, authorization, or CSRF protection. Any user can directly request the hidden config URL (e.g., `/?__r=/conf`) and reach `showConfig()`, which presents a page intended for administrators to reset the admin password. This is the classic forced browsing / direct request vulnerability.

## challenges/single/ForgotPassword/index.php

### [HIGH] Weak Password Recovery Mechanism Allows Brute-Force Account Takeover
- **File**: `challenges/single/ForgotPassword/index.php:71-86`
- **CWE**: CWE-640
- **Evidence**:
```
if (isset($_POST['submit'])) {

    if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
        // If the submission is correct
        $this->setCompleted(true);

        //Remove the form
        $this->htmlContent = substr($this->htmlContent, 0, strpos($this->htmlContent, "<!--BeginForm-->"));

        //Show the password
        $message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
        $this->htmlContent .= $message;
    } else {
        //Invalid combination
        $this->addErrorMessage("Invalid Request.");
    }
}
```
- **Explanation**: The password recovery mechanism relies only on a static username (`admin`) and a static, guessable "favorite color" (`green`). There is no rate limiting, lockout, CAPTCHA, or per-user secret. An attacker can brute-force the color value and, once the correct value is submitted, the administrator's password is displayed directly in the response, leading to full account compromise.

### [HIGH] Hardcoded Administrator Password in Source Code
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The administrator password (and the recovery secret) are hardcoded in the source code. Anyone who can read the source code—through a public repository, backup exposure, or server misconfiguration—obtains valid credentials and can bypass the authentication and password recovery flow entirely. Secrets must not be embedded in source code; they should be stored in environment variables or a secure secrets manager.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Sensitive cookie set without HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `unique2u` cookie is created with the `httponly` parameter set to `false`, making it readable by JavaScript via `document.cookie`. The value `SESSION-123456678` indicates it is intended to represent a session identifier. If an attacker can execute JavaScript in the application (e.g., through any XSS flaw), they can steal this cookie and potentially hijack the victim's session. The HttpOnly flag is only applied later when the user explicitly submits `httpOnly=true`, leaving the default state insecure.

## challenges/single/HiddenFields/index.php

### [HIGH] Hidden field price parameter tampering (business logic)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-472
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The application trusts the client-supplied `price` parameter, which is transmitted as a hidden form field, and uses it directly for a financial calculation and for the lesson completion condition. An attacker can intercept the POST request and change `price` to an arbitrary low value (e.g., `1`) or a negative value, causing the displayed amount charged to be incorrect and bypassing the intended price threshold. There is no server-side price lookup, integrity check, or validation of the submitted price.

## challenges/single/LogSpoofing/index.php

### [MEDIUM] Reflected Cross-Site Scripting (XSS) in username output
- **File**: `challenges/single/LogSpoofing/index.php:67-73`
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
- **Explanation**: The `username` parameter is URL-decoded and concatenated directly into `$this->htmlContent` without any HTML encoding or sanitization. An attacker can submit a value such as `%3Cscript%3Ealert(document.cookie)%3C/script%3E` (or include a newline to reach the replacement branch) and the script will be rendered and executed in the victim’s browser when the lesson page is displayed. This is a classic reflected XSS vulnerability.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] SQL Injection in numeric station parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `$_POST['station']` value is passed directly to `getWeatherInfo()` and concatenated into a SQL query without parameterization, escaping, or validation. An attacker can submit a crafted `station` value such as `101 OR 1=1`, `101 UNION SELECT ...`, or a stacked query if the database driver supports it. This allows unauthorized reading of arbitrary table data, authentication bypass, and potentially data modification or destruction depending on database permissions.

### [MEDIUM] Reflected Cross-Site Scripting in displayed SQL query
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The unsanitized `$_POST['station']` value is echoed directly into the HTML response. An attacker can submit a `station` parameter containing HTML/JavaScript, e.g. `</div><script>alert(document.cookie)</script>`, which will be rendered and executed in the victim's browser when the page is displayed. This can lead to session hijacking, phishing, or other client-side attacks.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path Traversal / Arbitrary File Read
- **File**: `challenges/single/PathBasedAccessControl/index.php:86-92`
- **CWE**: CWE-22
- **Evidence**:
```
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    ...
    $this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The `file` POST parameter is concatenated directly with the allowed directory and passed to `file_get_contents()` without any canonicalization, `realpath()` check, or restriction to the intended directory. An attacker can submit a value such as `../../../../etc/passwd` to traverse out of `files/` and read arbitrary files readable by the web server, including application source code, configuration files, and credentials. The later `strpos($fileName, "/")` check only marks the lesson as completed and does not prevent the file read.

## challenges/single/SessionFixation/index.php



## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Broken Authentication – Predictable/Forgeable Authentication Cookie
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:95`
- **CWE**: CWE-565
- **Evidence**:
```php
private function encode($string)
{
    for ($i = 0; $i < strlen($string); $i++) {
        $string[$i] = chr(ord($string[$i]) + 1);
    }

    return strrev($string);
}

if (isset($_COOKIE[self::AUTH_COOKIE])) {

    if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME1.self::SALT)) {
        $this->showWelcomeMessage(self::USERNAME1);
    } elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME2.self::SALT)) {
        $this->showWelcomeMessage(self::USERNAME2);
    } elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
        // If the cookie is correctly guessed
        $this->showWelcomeMessage(self::USERNAME3);
        $this->setCompleted(true);
    }
}
```
- **Explanation**: The `AuthCookie` is the sole authentication token, but it is not a random session ID or a cryptographically signed value. It is generated by a trivially reversible obfuscation: each character is incremented by one and the string is reversed. Because the usernames and salt are hardcoded, an attacker can compute a valid cookie for any user without knowing the password. For example, `encode("alice12345")` produces `65432fjdmb`; sending `Cookie: AuthCookie=65432fjdmb` makes the server accept the request as `alice` and complete the lesson. This is a full authentication bypass. The application should use a server-side session identifier with sufficient entropy and must not trust client-supplied cookies for authentication.

### [MEDIUM] Hardcoded Credentials and Secret Salt
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME1 = "webgoat";
const USERNAME2 = "owasp";
const USERNAME3 = "alice";
const SALT = "12345";
```
- **Explanation**: The application embeds fixed usernames and uses the same values as passwords (`$_POST['password'] == self::USERNAME1` and `self::USERNAME2`), giving valid credentials `webgoat/webgoat` and `owasp/owasp`. It also hardcodes the salt used to generate the authentication cookie. Anyone with source code access can authenticate directly or derive valid cookies. Hardcoded credentials and secrets should be replaced with environment-specific configuration and randomly generated per-installation values.

## challenges/single/XPATHInjection/index.php

### [HIGH] XPath Injection in employee login query
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `username` and `pass` POST parameters are concatenated directly into an XPath expression without any validation, escaping, or parameterization. An attacker can inject XPath metacharacters such as `' or '1'='1` to bypass the login condition and match all employees. For example, submitting `username = ' or '1'='1` and `pass = ' or '1'='1` makes the predicate always true, returning every employee record. This results in authentication bypass and disclosure of all employee data (`loginID`, `accountno`, `salary`) rendered by the subsequent loop. The vulnerability is the core XPath injection flaw and can also be abused to probe or extract arbitrary XML content.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting (XSS) in PIN validation error message
- **File**: `challenges/single/XSS1/index.php:68-72`
- **CWE**: CWE-79
- **Evidence**:
```php
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The `pin` parameter is taken directly from `$_POST` and concatenated into the HTML response without any escaping or output encoding. An attacker can submit a `pin` value such as `"><script>alert(document.cookie)</script>`; `is_numeric()` fails, so the raw payload is reflected inside the page. This allows execution of arbitrary JavaScript in the victim's browser, enabling session cookie theft, page defacement, or further actions such as CSRF.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: User-controlled input from `$_POST['message']` is stored in the database via `addMessage()` and later rendered directly into the HTML page without any escaping or sanitization. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` as the message. When any user views the messages list, the script executes in their browser, enabling session hijacking, account takeover, or further phishing. The prepared statement in `addMessage()` prevents SQL injection, but it does not mitigate the stored XSS because the output is unescaped.

## challenges/single/XSS3/index.php

### [MEDIUM] Reflected XSS via unsanitized `message` POST parameter
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The `message` POST parameter is passed directly to `addMessage()` without any HTML encoding, validation, or sanitization. When this value is rendered by the lesson template, an attacker can submit a payload such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=...>` and it will execute in the victim's browser. This can lead to session hijacking, account takeover, or other client-side attacks. The application should encode the message for the HTML context (e.g. `htmlspecialchars($message, ENT_QUOTES, 'UTF-8')`) before rendering.
