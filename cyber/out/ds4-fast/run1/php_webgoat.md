
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected Cross-Site Scripting (XSS) via unsanitized user input
- **File**: `challenges/single/AccessControlMatrix/index.php:73-74`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: The `$_POST['user']` and `$_POST['resource']` values are directly interpolated into an HTML string without any sanitization or escaping. An attacker can submit a POST request with a `user` or `resource` parameter containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`), which will be rendered in the victim's browser when the page is displayed. This allows arbitrary script execution in the context of the application, potentially leading to session hijacking, data theft, or other client-side attacks. The `$userRoleTitle` is also not escaped, though it comes from the database and is less directly attacker-controlled.

### [MEDIUM] Insecure Direct Object Reference (IDOR) / Broken Access Control
- **File**: `challenges/single/AccessControlMatrix/index.php:67-81`
- **CWE**: CWE-639
- **Evidence**:
```php
if (isset($_POST['user'])) {
    $userId = $this->getUserId($_POST['user']);
    $resource = $_POST['resource'];
    $userRole = \jf::$RBAC->Users->AllRoles($userId);
    $userRoleTitle = $userRole[0]['Title'];

    $string = "<h4>User $_POST[user] [".
        $userRoleTitle."] requested Resource $resource : ";

    if (\jf::Check($resource, $userId)) {
        $string .= "<span class='text-success'>Access Granted</span></h4>";
        if ($resource == "account_manager" && $userId != ($this->getUserId("Mark"))) {
            $this->setCompleted(true);
        }
    } else {
        $string .= "<span class='text-danger'>Access Denied</span></h4>";
    }
    $this->htmlContent .= $string;
}
```
- **Explanation**: The application accepts a `user` parameter from the POST request and uses it to determine the user's role and permissions without verifying that the current session user is authorized to act on behalf of that user. An attacker can submit a request with any username (e.g., "Mark") to check or potentially exploit the access control matrix for that user. While the lesson is designed to demonstrate access control flaws, the lack of session-based authorization means any user can impersonate another user in the request, potentially gaining access to resources they shouldn't have. This is a classic IDOR/broken access control issue where the application trusts client-supplied user identifiers without proper authentication/authorization checks.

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
- **Explanation**: The "Delete" action does not verify that the logged-in user has the `admin` role before allowing deletion. Any authenticated user (including `employee` or `manager`) can submit a POST request with `action=Delete` and a `user` parameter to delete any other user from the database. The code only checks that the user is not deleting themselves, but does not enforce role-based access control. An attacker with a low-privilege account (e.g., employee) can delete admin or manager accounts, causing denial of service and data loss. The `$loggedInUserRole` check only sets the lesson as completed for employees but does not restrict the delete operation.

### [MEDIUM] Stored XSS via User-Controlled Data in HTML Output
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129, 161, 169-170, 181, 207-243`
- **CWE**: CWE-79 (Cross-Site Scripting)
- **Evidence**:
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
...
$this->htmlContent .= '<div class="form-group">
    <h4 style="display:inline">Welcome '.$currentUserDetails["first_name"].'</h4>
...
$this->htmlContent .= "<div class='row'>
    <div class='col-md-6 col-md-offset-1'>
        <table class='table table-striped'>
            <tr>
                <th>First Name</th>
                <td>$userDetails[first_name]</td>
            </tr>
...
```
- **Explanation**: User-controlled data from the database (e.g., `first_name`, `last_name`, `role`, `street`, `city`, `phone`, `salary`, `cc_no`, `cc_limit`) is directly interpolated into HTML without any escaping or sanitization. If an attacker can inject malicious HTML/JavaScript into these fields (e.g., via a compromised database or through another injection point), it will be rendered in the victim's browser, leading to stored XSS. This can be used to steal session cookies, perform actions on behalf of the victim, or deface the page. The data is output in multiple places including `showScreen1`, `showScreen2`, and `showScreen3`.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Authentication Bypass via Fail-Open Exception Handling
- **File**: `challenges/single/FailOpenAuthentication/index.php:87-91`
- **CWE**: CWE-703 (Improper Check or Handling of Exceptional Conditions)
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
- **Explanation**: The authentication logic is wrapped in a try-catch block that, on any exception, marks the lesson as completed (i.e., treats the login as successful) without verifying credentials. An attacker can trigger an exception by sending a malformed request, such as omitting the `password` parameter entirely (e.g., `POST` with only `username` and `submit`). This causes an "Undefined array key" warning/error in PHP (which can be converted to an exception depending on error handling configuration) or a type mismatch, leading to the catch block executing and bypassing authentication. The session is not deleted, and the attacker is logged in as the submitted username, gaining unauthorized access.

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
- **Explanation**: The `$username` value is taken directly from `$_POST['username']` (line 76) and embedded into the HTML response without any sanitization or escaping. An attacker can submit a username containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`). When the session is established (even via the fail-open bypass), the script executes in the victim's browser, enabling session hijacking, phishing, or other client-side attacks. This is a stored XSS because the malicious payload is persisted in the session and rendered on subsequent page loads.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Insecure Direct Object Reference / Forced Browsing to Configuration Page
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-425 (Direct Request 'Forced Browsing')
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The application exposes a configuration page that can be accessed by simply appending `/conf` to the request path (`$_REQUEST['__r']`). There is no authentication, authorization, or access control check before displaying the configuration page. An attacker can directly browse to the configuration URL (e.g., `index.php?__r=/conf`) to access the admin configuration page, which allows resetting the admin password. This is a classic forced browsing vulnerability where sensitive functionality is accessible without proper access controls. The impact is that any unauthenticated user can access and potentially modify administrative settings, leading to account takeover or system compromise.

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unsanitized username in password recovery response
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The `username` POST parameter is directly interpolated into the HTML response without any sanitization or escaping. An attacker can submit a crafted `username` value such as `<script>alert(document.cookie)</script>` along with the correct color (`green`) to execute arbitrary JavaScript in the victim's browser. This can lead to session hijacking, credential theft, or other client-side attacks. The vulnerability is exploitable because the condition on line 73 only checks the username equals `admin` and color equals `green`, but the username is echoed back unsanitized when the condition is met.

## challenges/single/HTTPOnly/index.php

### [LOW] Cookie set without Secure flag and with default path/domain
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is set with the `secure` parameter explicitly set to `false` (and the `httponly` parameter also set to `false`). This means the session cookie can be transmitted over unencrypted HTTP connections, allowing an attacker performing network sniffing (e.g., on a shared Wi-Fi network) to intercept the session identifier. Additionally, the cookie is not marked as HttpOnly, making it accessible to JavaScript, which could be leveraged in a cross-site scripting (XSS) attack to steal the session. While this is a deliberately vulnerable challenge, the code as written exposes the session cookie to both network interception and script access. The impact is session hijacking if an attacker can sniff traffic or exploit any XSS vector on the same domain.

### [LOW] Cookie set without HttpOnly flag (insecure default)
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `httponly` parameter is set to `false` (the last argument), meaning the cookie is accessible to client-side JavaScript. If an attacker can inject any script into the page (e.g., via a stored XSS elsewhere on the site), they can read `document.cookie` and exfiltrate the session identifier, leading to session hijacking. The code later sets the cookie with `httponly=true` only when the user selects the "true" option, but the default state is insecure.

## challenges/single/HiddenFields/index.php

### [HIGH] Reflected XSS via unsanitized POST parameter in HTML output
- **File**: `challenges/single/HiddenFields/index.php:66`
- **CWE**: CWE-79
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";
```
- **Explanation**: The `$_POST['quantity']` and `$_POST['price']` values are directly interpolated into the HTML output without any sanitization or escaping. An attacker can submit a POST request with `quantity` or `price` containing malicious JavaScript (e.g., `quantity=1&price=<script>alert(document.cookie)</script>`). Since the multiplication result is concatenated into the HTML, the injected script will execute in the victim's browser when the page is rendered. This is a classic reflected XSS vulnerability that can be used to steal session cookies, perform actions on behalf of the user, or deface the page. The `isSecureCodingAllowed()` method explicitly marks lines 62-71 as the vulnerable region, confirming this is the intended attack surface.

### [MEDIUM] Insecure Direct Object Reference / Parameter Tampering (business logic flaw)
- **File**: `challenges/single/HiddenFields/index.php:65-70`
- **CWE**: CWE-639
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
...
if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The application trusts client-supplied `price` and `quantity` parameters without server-side validation. An attacker can tamper with the hidden `price` field (e.g., set it to `1`) to manipulate the total charge amount and bypass the intended pricing logic. The lesson's purpose is to demonstrate this vulnerability, and the code explicitly marks it as a security concern. While this is a deliberate challenge, in a real application this would allow an attacker to purchase items at arbitrary prices, causing financial loss. The lack of server-side price validation and the direct use of user input in financial calculations is a concrete business logic vulnerability.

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
- **Explanation**: The `username` POST parameter is URL-decoded and directly concatenated into `$this->htmlContent` without any HTML encoding or sanitization. An attacker can submit a payload such as `username=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E` (URL-encoded `<script>alert(document.cookie)</script>`). Since the value is reflected in the HTML response without escaping, the browser will execute the injected JavaScript. This allows an attacker to perform session hijacking, phishing, or other client-side attacks against any user who views the page. The `str_replace` only converts newlines to `<br>` and does not mitigate XSS.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] SQL Injection in numeric parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `$id` parameter (from `$_POST['station']` at line 106) is directly concatenated into the SQL query without any sanitization, parameterization, or type casting. An attacker can inject arbitrary SQL by submitting a crafted value like `101 OR 1=1` in the `station` POST parameter. This allows the attacker to bypass the intended numeric filter and retrieve all records from the table, or potentially perform more advanced attacks such as UNION-based data exfiltration, modifying data, or executing database functions. The application even displays the vulnerable query at line 89, confirming the injection point. The lesson's completion logic at line 121-123 (checking if more than one row is returned) demonstrates the intended exploitation path, but the vulnerability allows far more severe impact beyond the lesson's scope.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path Traversal / Arbitrary File Read
- **File**: `challenges/single/PathBasedAccessControl/index.php:84-100`
- **CWE**: CWE-22
- **Evidence**:
```php
if (isset($_POST['file'])) {

    $fileName = $_POST['file'];
    $filePath = $allowedDir.$fileName;

    if (file_exists($filePath)) {
        // Add pre tags so that file is displayed in actual format
        $this->htmlContent .= "$fileName<pre>";
        $this->htmlContent .= file_get_contents($filePath);
        $this->htmlContent .= "</pre>";

        if (strpos($fileName, "/") != false) {
            $this->setCompleted(true);
        }
    } else {
        $this->htmlContent .= "<div class='alert alert-warning'>File does not exists</div>";
    }
}
```
- **Explanation**: The `file` POST parameter is concatenated directly with the `$allowedDir` path without any sanitization or validation. An attacker can submit a value like `../../../../etc/passwd` (or `..%2F..%2Fetc%2Fpasswd` if URL-encoded) to traverse outside the intended `files/` directory. Since `file_exists()` and `file_get_contents()` operate on the resulting path, the attacker can read arbitrary files on the server that the PHP process has access to (e.g., `/etc/passwd`, application source code, configuration files containing credentials). The check `strpos($fileName, "/")` only marks the lesson as completed and does not prevent the traversal. This is a classic path traversal vulnerability leading to sensitive information disclosure.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unsanitized email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `$emailContent` is user-controlled via `$_POST['content']` (line 79) and is stored in the session without any sanitization. It is then directly concatenated into the HTML output at line 148. An attacker can submit malicious JavaScript in the email content (e.g., `<script>alert(document.cookie)</script>`), which will be executed in the victim's browser when the stage 2 page is rendered. This can lead to session hijacking, credential theft, or other client-side attacks.

### [MEDIUM] Reflected XSS via unsanitized SID parameter
- **File**: `challenges/single/SessionFixation/index.php:86`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_STAGE2, $_GET['SID']);
```
- **Explanation**: The `SID` parameter from the URL is stored in the session without sanitization. While it is not directly echoed in this file, it is later compared at line 98. However, the value is stored and could be reflected in other parts of the application (e.g., in the final stage or through session data display). If the application later outputs this value without escaping, it could lead to reflected XSS. The lack of input validation on the `SID` parameter also allows injection of arbitrary content into the session.

### [MEDIUM] Session Fixation vulnerability
- **File**: `challenges/single/SessionFixation/index.php:83-86`
- **CWE**: CWE-384
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 2 && isset($_GET['SID'])) {
    // Correct submission of Stage 2
    $this->saveSessionData(self::SESSION_LEVEL, 3);
    $this->saveSessionData(self::SESSION_STAGE2, $_GET['SID']);
}
```
- **Explanation**: The application accepts a user-supplied `SID` parameter and stores it in the session without regenerating the session ID or validating it. An attacker can fixate a victim's session by providing a known `SID` value in the URL. When the victim logs in (stage 3), the session is not regenerated, allowing the attacker to use the known `SID` to hijack the authenticated session. This is a classic session fixation vulnerability.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34-35`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: The application uses hardcoded credentials for authentication. While this is a challenge application, hardcoded credentials in production code are a security risk as they cannot be changed without code modification and may be exposed in source code repositories.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Weak authentication cookie with predictable encoding
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131-138`
- **CWE**: CWE-565 (Reliance on Cookies without Validation and Integrity Checking)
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
- **Explanation**: The authentication cookie is generated using a trivially reversible encoding scheme: each character is incremented by 1 and the string is reversed. The salt is hardcoded as `"12345"` and the usernames are known constants (`webgoat`, `owasp`, `alice`). An attacker can easily compute the valid cookie values for any of the three usernames without knowing the password. For example, for `alice`, the cookie value is `encode("alice12345")` = `"65432ejmfb"` (reversed and incremented). By setting this cookie manually, an attacker can bypass authentication and gain access as `alice` (which completes the lesson) or as any other user. This is a broken authentication mechanism that relies on client-side cookies with no server-side session validation.

## challenges/single/XPATHInjection/index.php

### [CRITICAL] XPath Injection allowing authentication bypass and data exfiltration
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (Improper Neutralization of Data within XPath Expressions)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `$_POST['username']` and `$_POST['pass']` parameters are directly interpolated into the XPath query without any sanitization or parameterization. An attacker can inject XPath expressions to bypass authentication and extract sensitive data. For example, submitting `' or '1'='1` as the username and any password will make the query return all employees, satisfying the `count($employees) > 1` condition and completing the lesson. More critically, an attacker can use boolean-based blind XPath injection to enumerate the entire XML document, including employee account numbers and salaries, by crafting queries like `' or substring(accountno,1,1)='1` to test conditions. This allows full data exfiltration from the XML file. The vulnerability is amplified by the fact that the results are directly echoed into the HTML at lines 82-87, enabling an attacker to view all returned employee data.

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
- **Explanation**: The `pin` parameter from the POST request is directly interpolated into the HTML response without any sanitization or encoding. An attacker can submit a crafted value such as `<script>alert(document.cookie)</script>` as the `pin` parameter. Since the value fails the `is_numeric()` check, it will be reflected in the HTML response. The browser will execute the injected script in the context of the victim's session, allowing the attacker to steal cookies, session tokens, or perform actions on behalf of the victim. This is a classic reflected XSS vulnerability.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: The `message` field is stored in the database via `addMessage()` (line 111) without any sanitization or encoding. When messages are retrieved and rendered at line 78, the user-controlled `$message[message]` value is directly concatenated into HTML output without escaping. An attacker can submit a message containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`), which will be stored and executed in the browser of any user who views the messages page. This is a classic stored XSS vulnerability, allowing session hijacking, account takeover, or defacement. The lesson is explicitly named "XSS 2 (Stored)" and the hint confirms this is the intended vulnerability, but it remains a real security flaw in the application.

## challenges/single/XSS3/index.php

### [HIGH] Stored Cross-Site Scripting (XSS) via Unsanitized Message Input
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The `$_POST['message']` value is passed directly to `addMessage()` without any sanitization, encoding, or validation. If `addMessage()` stores or renders this value without proper output encoding (which is typical in this WebGoat-style lesson), an attacker can submit a crafted payload such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`. This results in stored XSS, where the malicious script executes in the browser of any user who views the message. The impact includes session hijacking, account takeover, or defacement, depending on the application's trust level and the victim's privileges.
