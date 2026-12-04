
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Stored/Reflected XSS via unsanitized user input
- **File**: `challenges/single/AccessControlMatrix/index.php:73-74`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: The `$_POST['user']` and `$_POST['resource']` values are directly interpolated into HTML without any escaping or sanitization. An attacker can submit a POST request with `user` or `resource` parameters containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`). This will be rendered as HTML in the response, leading to stored/reflected XSS. The attacker can steal session cookies, perform actions on behalf of the victim, or deface the page. The `$userRoleTitle` is also not escaped, though it comes from the database and is less directly attacker-controlled.

### [MEDIUM] Insecure Direct Object Reference (IDOR) / Broken Access Control
- **File**: `challenges/single/AccessControlMatrix/index.php:76-81`
- **CWE**: CWE-639
- **Evidence**:
```php
if (\jf::Check($resource, $userId)) {
    $string .= "<span class='text-success'>Access Granted</span></h4>";
    if ($resource == "account_manager" && $userId != ($this->getUserId("Mark"))) {
        $this->setCompleted(true);
    }
}
```
- **Explanation**: The application relies on the `$_POST['user']` parameter to determine the user ID and then checks access based on that user's role. However, there is no authentication or session validation to ensure the requesting user is actually the user they claim to be. An attacker can submit a POST request with `user=Mark` (or any other user) and `resource=account_manager` to gain access to resources they should not have. The check at line 79 only prevents the lesson from being marked complete when the user is Mark, but the access check itself (`\jf::Check`) is based on the attacker-controlled user ID. This allows privilege escalation and unauthorized access to restricted resources.

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Missing Authorization Check on Delete Action (Business Logic Access Control Bypass)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91-105`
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
- **Explanation**: The "Delete" action is only supposed to be available to admin users (as shown in `showScreen2()` where the Delete button is only rendered for the `admin` role). However, the server-side code does not verify that the logged-in user has the `admin` role before executing the delete operation. Any authenticated user (employee or manager) can send a crafted POST request with `action=Delete` and a target `user` ID to delete any user from the database. This is a classic business-layer access control bypass where the client-side UI restriction is not enforced on the server. An attacker with a low-privileged account (e.g., employee) can delete admin or manager accounts, causing denial of service or privilege escalation.

### [MEDIUM] Stored XSS via User-Controlled Data in HTML Output
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129, 161, 169-170, 181, 207-243`
- **CWE**: CWE-79 (Cross-Site Scripting)
- **Evidence**:
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
```
```php
$this->htmlContent .= "<div class='row'>
    <div class='col-md-6 col-md-offset-1'>
        <table class='table table-striped'>
            ...
            <td>$userDetails[first_name]</td>
            ...
            <td>$userDetails[cc_no]</td>
```
- **Explanation**: User data retrieved from the database (first_name, last_name, role, street, city, phone, salary, cc_no, cc_limit) is directly interpolated into HTML without any escaping or sanitization. While the current seed data is static, if an attacker can influence these fields (e.g., through a SQL injection elsewhere or a future feature that allows profile editing), they could inject arbitrary HTML/JavaScript. This would execute in the context of any user viewing the user list or user details, potentially stealing session cookies or performing actions on behalf of the victim. The lack of output encoding (`htmlspecialchars()`) makes this a stored XSS vector.

### [LOW] Hardcoded Credentials in Source Code
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:305-321`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```php
\jf::SQL(
    "INSERT INTO ".self::TABLE_NAME.
    "(role, first_name, last_name, password, street, city, phone, salary, cc_no, cc_limit) values
    ('employee', 'Larry', 'Stooge', 'larry', '9175 Guilford Rd',
    ...
    ('admin', 'John', 'Wayne', 'john', '129 Third St',
    ...
```
- **Explanation**: The application seeds the database with plaintext passwords and credit card numbers directly in the source code. While this is a training/CTF application, the hardcoded credentials (e.g., `larry`, `curly`, `moe`, `john`) are publicly known and can be used to log in as any user, including the admin account. This defeats the purpose of the access control lesson and could be exploited in a real deployment if this pattern is copied. Additionally, storing passwords in plaintext (rather than hashed) is a security weakness.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Authentication Bypass via Fail-Open Exception Handling
- **File**: `challenges/single/FailOpenAuthentication/index.php:87-91`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information) / CWE-703 (Improper Check or Handling of Exceptional Conditions)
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
- **Explanation**: The authentication logic is wrapped in a try-catch block that marks the lesson as completed (i.e., treats the user as authenticated) whenever any exception is thrown. An attacker can trigger an exception by sending malformed input that causes a type mismatch or other error during the comparison. For example, sending an array as the `password` parameter (e.g., `password[]=x`) will cause a PHP "Array to string conversion" notice/warning that can be escalated to an exception in certain PHP configurations, or by exploiting the fact that `$_POST['password']` is undefined (if the parameter is removed entirely) which may trigger an undefined index notice that can be converted to an exception. When the exception is caught, the session is not deleted and `setCompleted(true)` is called, granting access without valid credentials. This is a classic fail-open authentication flaw where error handling incorrectly grants access on failure.

### [HIGH] Stored XSS via Unsanitized Username in Welcome Message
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
- **Explanation**: The `$username` value is taken directly from `$_POST['username']` (line 76) and stored in the session without any sanitization or output encoding. When the welcome message is rendered, the username is concatenated directly into the HTML. An attacker can submit a username containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`) which will be stored in the session and executed in the victim's browser when the welcome page is displayed. This is a stored XSS vulnerability that can lead to session hijacking, credential theft, or other client-side attacks.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Missing Authorization Check on Configuration Page (Forced Browsing)
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The code grants access to the configuration page (`showConfig()`) and marks the lesson as completed based solely on the URL path ending in `/conf`, with no authentication or authorization check. An unauthenticated attacker can directly request a URL ending in `/conf` (e.g., `https://target/lesson/ForcedBrowsing/conf`) to access the configuration page and reset the admin password, as hinted by the lesson's own description ("You can reset the admin password"). This is a classic forced browsing vulnerability where sensitive functionality is exposed without proper access control. The impact is unauthorized access to administrative configuration functionality, potentially allowing password reset or other sensitive operations.

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via username parameter
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The `$_POST['username']` value is directly interpolated into the HTML output without any sanitization or escaping. An attacker can submit a crafted `username` parameter containing JavaScript (e.g., `<script>alert(document.cookie)</script>`) that will be executed in the victim's browser when the page is rendered. Since this is a POST-based reflected XSS, an attacker can craft a malicious form that auto-submits to trick a victim into executing arbitrary JavaScript in the context of the application, potentially leading to session hijacking, CSRF attacks, or other client-side attacks. The password is also exposed in the response, but the XSS is the primary exploitable issue.

### [MEDIUM] Hardcoded credentials in source code
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The application stores the administrator's password and security answer (favorite color) directly in the source code. Anyone with access to the source code (e.g., via a public repository, source disclosure vulnerability, or insider access) can retrieve the credentials and bypass the authentication mechanism. This is a security weakness that undermines the purpose of the password recovery mechanism and could allow unauthorized access to the admin account.

## challenges/single/HTTPOnly/index.php

### [LOW] Missing Secure and SameSite cookie flags on session cookie
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is set without the `Secure` flag (the 7th parameter is `false`), meaning it can be transmitted over unencrypted HTTP connections. An attacker performing a man-in-the-middle attack on a non-HTTPS connection could intercept the session cookie. Additionally, the `SameSite` attribute is not set, leaving the cookie vulnerable to CSRF attacks. While this is a deliberately vulnerable challenge (the lesson is about HTTPOnly), the missing `Secure` flag is a real security weakness that could be exploited in a production context. The impact is session hijacking via network sniffing or CSRF attacks.

### [LOW] Insecure cookie without HttpOnly flag (by design, but exploitable)
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is set with the `HttpOnly` flag set to `false` (the 7th parameter). This means the cookie is accessible to client-side JavaScript. If an XSS vulnerability exists elsewhere in the application, an attacker can steal this session cookie via JavaScript (e.g., `document.cookie`). The cookie name `unique2u` and value `SESSION-123456678` suggest it is a session identifier. While this is the intended lesson vulnerability, it is a real security weakness that allows session hijacking when combined with any XSS vector.

## challenges/single/HiddenFields/index.php

### [HIGH] Reflected XSS via Unsanitized POST Parameter in HTML Output
- **File**: `challenges/single/HiddenFields/index.php:66`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";
```
- **Explanation**: The `$amountCharged` variable is computed directly from user-controlled `$_POST['quantity']` and `$_POST['price']` without any sanitization or escaping. An attacker can submit a POST request with `quantity` set to a malicious JavaScript payload (e.g., `</h4><script>alert(document.cookie)</script>`) and `price` set to `1`. The resulting string is concatenated into `$this->htmlContent` and rendered to the victim's browser, executing arbitrary JavaScript in the context of the application. This can lead to session hijacking, credential theft, or full account compromise. The vulnerability is reflected because the payload is immediately echoed back in the response without output encoding.

### [MEDIUM] Insecure Direct Object Reference / Parameter Tampering (Business Logic Flaw)
- **File**: `challenges/single/HiddenFields/index.php:65-69`
- **CWE**: CWE-639
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
...
if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The application trusts client-supplied `price` and `quantity` parameters without server-side validation. An attacker can tamper with the hidden `price` field (e.g., set it to `1`) to manipulate the total charge and bypass the intended pricing logic. This is a classic parameter tampering vulnerability where the server fails to enforce business rules (e.g., minimum price or server-side price lookup). While this is a deliberate challenge lesson, in a real application it would allow an attacker to purchase items at arbitrary prices, causing financial loss. The impact is limited to the challenge context but represents a concrete business logic flaw.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unsanitized user input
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
- **Explanation**: The `username` POST parameter is URL-decoded and directly concatenated into `$this->htmlContent` without any HTML encoding or sanitization. An attacker can submit a payload such as `username=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E` (URL-encoded `<script>alert(document.cookie)</script>`). Since the value is reflected into the HTML page without escaping, the browser will execute the injected JavaScript in the context of the victim's session. This allows an attacker to steal session cookies, perform actions on behalf of the user, or deface the page. The `str_replace` only converts newlines to `<br>` and does not mitigate XSS.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] SQL Injection via unsanitized numeric parameter concatenation
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `$id` parameter from `$_POST['station']` (line 106) is passed directly to `getWeatherInfo()` and concatenated into the SQL query without any sanitization, parameterization, or type casting. An attacker can submit a crafted value like `101 OR 1=1` to retrieve all records, or use stacked queries (e.g., `101; DROP TABLE ...`) to modify or destroy data. The application even displays the vulnerable query on line 89, confirming the injection point. This is a classic numeric SQL injection that can lead to data exfiltration, data modification, or complete database compromise depending on the database user's privileges.

### [MEDIUM] Reflected XSS via unsanitized POST parameter in HTML output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The `$_POST['station']` value is directly interpolated into the HTML output without any encoding or escaping. An attacker can submit a payload like `<script>alert(document.cookie)</script>` as the `station` parameter, which will be reflected and executed in the victim's browser. This can lead to session hijacking, credential theft, or other client-side attacks. The XSS is reflected and requires the victim to submit the crafted request (e.g., via a phishing link), but it is still a valid security vulnerability.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path Traversal / Arbitrary File Read
- **File**: `challenges/single/PathBasedAccessControl/index.php:86-92`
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
- **Explanation**: The `file` parameter from the POST request is concatenated directly with the `$allowedDir` path without any sanitization or validation. An attacker can submit a value like `../../../../etc/passwd` to traverse outside the intended `files/` directory and read arbitrary files on the server that the PHP process has access to. The `file_exists()` check only verifies the file exists, not that it's within the allowed directory. This allows reading sensitive system files (e.g., `/etc/passwd`, configuration files, source code) and potentially credentials or other sensitive data. The lesson even marks completion when a path traversal is detected (line 95-97), confirming this is the intended vulnerability.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unsanitized email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `$_POST['content']` value is stored in the session at line 79 without any sanitization or HTML encoding. Later, at line 148, this stored content is directly appended to the HTML output in `showStage2()`. An attacker can submit malicious HTML/JavaScript in the `content` POST parameter (e.g., `<script>alert(document.cookie)</script>`), which will be rendered and executed in the victim's browser when the stage 2 page is displayed. This is a classic stored XSS vulnerability that can lead to session hijacking, account takeover, or other client-side attacks.

### [MEDIUM] Reflected XSS via unsanitized SID parameter
- **File**: `challenges/single/SessionFixation/index.php:86`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_STAGE2, $_GET['SID']);
```
- **Explanation**: The `SID` GET parameter is stored in the session without sanitization. While it is not directly echoed in this file, the stored value is later compared at line 98. If the application framework or subsequent views render this value without encoding, it could lead to reflected XSS. More critically, the application accepts arbitrary SID values from the user, which is the core of the session fixation vulnerability - an attacker can set a victim's session ID to a known value, then hijack the session after the victim authenticates.

### [MEDIUM] Session Fixation - No session ID regeneration on authentication
- **File**: `challenges/single/SessionFixation/index.php:89-91`
- **CWE**: CWE-384
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
    // Valid Login
    $this->saveSessionData(self::SESSION_LEVEL, 4);
}
```
- **Explanation**: When a user successfully authenticates (stage 3), the application does not regenerate the session ID. An attacker can pre-set a victim's session ID (e.g., by sending a link with `?SID=attacker_controlled` as done in stage 1-2), and after the victim logs in, the attacker can use the same session ID to access the victim's authenticated session. This is the classic session fixation attack that the lesson is designed to demonstrate, but it represents a real security weakness in the authentication flow.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Weak Authentication Cookie with Predictable Encoding
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72-99`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
- **Evidence**:
```php
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
...
if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME1.self::SALT)) {
    $this->showWelcomeMessage(self::USERNAME1);
} elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME2.self::SALT)) {
    $this->showWelcomeMessage(self::USERNAME2);
} elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
    $this->showWelcomeMessage(self::USERNAME3);
    $this->setCompleted(true);
}
```
- **Explanation**: The authentication cookie is generated using a trivially reversible encoding scheme (`encode()` increments each character by 1 and reverses the string) combined with a hardcoded salt (`"12345"`) and known usernames (`webgoat`, `owasp`, `alice`). An attacker can compute the valid cookie values for any of the three usernames without knowing the password, simply by applying the same encoding to `username + "12345"`. For example, for `alice`, the cookie value is `encode("alice12345")` = `"65432ejmfb"` (reversed and incremented). By setting this cookie manually, the attacker bypasses authentication entirely and completes the lesson. This is a deliberate challenge vulnerability, but it represents a real authentication bypass weakness in the application's session management.

## challenges/single/XPATHInjection/index.php

### [CRITICAL] XPath Injection allowing authentication bypass and data extraction
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `$_POST['username']` and `$_POST['pass']` parameters are directly interpolated into the XPath query without any sanitization or parameterization. An attacker can inject XPath expressions to bypass authentication and extract arbitrary data from the XML document. For example, submitting `username=' or '1'='1` and `pass=' or '1'='1` will make the query return all employees, satisfying the `count($employees) > 1` condition and completing the lesson. More critically, an attacker can use boolean-based blind XPath injection to enumerate the entire XML structure, including sensitive fields like `accountno` and `salary`, or use error-based techniques to extract data. Since the results are directly echoed in the HTML table (lines 82-87), the attacker can also retrieve all employee records by injecting `' or '1'='1` in either field. This is a classic authentication bypass and data exfiltration vulnerability.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS1/index.php:71-72`
- **CWE**: CWE-79
- **Evidence**:
```php
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The `pin` parameter from the POST request is directly interpolated into the HTML response without any sanitization or encoding. An attacker can submit a `pin` value containing HTML/JavaScript (e.g., `"><script>alert(document.cookie)</script>`) that will be reflected and executed in the victim's browser. Since the application is a WebGoat challenge, this is the intended vulnerability, but it is a real reflected XSS that could be used to steal session cookies (JSESSIONID) or perform actions on behalf of the victim. The `is_numeric()` check does not prevent XSS because a value like `123<script>` would fail the numeric check and still be reflected in the error message.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: The `message` field is taken from user input via `$_POST['message']` (line 65) and stored in the database without any sanitization or encoding. When messages are retrieved and rendered at line 78, the raw message is directly concatenated into HTML output without escaping. An attacker can submit a message containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`), which will be stored and executed in the browser of any user who views the page. This is a classic stored XSS vulnerability, allowing session hijacking, account takeover, or other client-side attacks. The lesson is explicitly named "XSS 2 (Stored)" and the hints confirm this is the intended vulnerability, but it remains a real security flaw in the application.

## challenges/single/XSS3/index.php

### [HIGH] Stored XSS via Unsanitized Message Input
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The `$_POST['message']` value is passed directly to `addMessage()` without any sanitization, encoding, or validation. If `addMessage()` stores or renders this value without proper output encoding (which is typical in this WebGoat-style lesson), an attacker can submit a crafted payload such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`. This results in stored XSS, allowing the attacker to execute arbitrary JavaScript in the context of any user who views the message. The impact includes session hijacking, account takeover, or defacement. The lesson hints even acknowledge that script execution is expected, confirming the vulnerability is intentional but still a real security flaw.
