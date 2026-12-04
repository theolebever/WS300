
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected Cross-Site Scripting (XSS) via unsanitized user input
- **File**: `challenges/single/AccessControlMatrix/index.php:73-74`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: The `$_POST['user']` and `$_POST['resource']` values are directly interpolated into an HTML string without any sanitization or escaping. An attacker can submit a POST request with a `user` or `resource` parameter containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>`). This will be reflected in the HTML response and executed in the victim's browser, enabling session hijacking, phishing, or other client-side attacks. The `$userRoleTitle` is also included but comes from the database, so the primary injection vectors are the two POST parameters.

### [MEDIUM] Insecure Direct Object Reference (IDOR) / Broken Access Control
- **File**: `challenges/single/AccessControlMatrix/index.php:79`
- **CWE**: CWE-639
- **Evidence**:
```php
if ($resource == "account_manager" && $userId != ($this->getUserId("Mark"))) {
    $this->setCompleted(true);
}
```
- **Explanation**: The lesson completion logic only checks that the resource is `account_manager` and that the user is not Mark. However, the `$userId` is derived from the `$_POST['user']` parameter, which is fully attacker-controlled. An attacker can submit any username (e.g., "John") and the resource "account_manager" to complete the lesson, even though John (user 100) does not have the `account_manager` permission. This bypasses the intended access control matrix and allows unauthorized completion of the lesson, demonstrating a broken access control flaw.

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
- **Explanation**: The "Delete" action does not verify that the logged-in user has the `admin` role before allowing deletion. The code only checks that the user is not deleting themselves. Any authenticated user (including `employee` or `manager` roles) can submit a POST request with `action=Delete` and a `user` parameter to delete any other user from the system. This is a business-layer access control bypass where the authorization check is missing entirely. An attacker with a low-privileged account (e.g., employee) can delete admin or manager accounts, causing denial of service and data loss.

### [MEDIUM] Stored XSS via User-Controlled Data in HTML Output
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129, 161, 169-170, 181, 207-243`
- **CWE**: CWE-79 (Cross-Site Scripting)
- **Evidence**:
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
// ...
$this->htmlContent .= '<h4 style="display:inline">Welcome '.$currentUserDetails["first_name"].'</h4>';
// ...
$this->htmlContent .= "<td>$userDetails[first_name]</td>";
```
- **Explanation**: User-controlled data from the database (e.g., `first_name`, `last_name`, `role`, `street`, `city`, `phone`, `salary`, `cc_no`, `cc_limit`) is directly concatenated into HTML output without any escaping or sanitization. If an attacker can inject malicious HTML/JavaScript into these fields (e.g., via SQL injection in another part of the application or through a compromised database), it would result in stored XSS. When an admin or other user views the user list or details, the malicious script would execute in their browser, potentially stealing session cookies or performing actions on their behalf. The `showScreen3()` method outputs all user details including credit card numbers without escaping, making this a significant risk.

### [LOW] Hardcoded Credentials in Source Code
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:305-322`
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
- **Explanation**: The `reset()` method inserts users with hardcoded passwords (e.g., 'larry', 'curly', 'moe', 'john') directly into the database. These credentials are visible in the source code and can be used by anyone who has access to the source code to log in as any user, including the admin account. This is a security weakness as it provides a known set of credentials that can be used to bypass authentication.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Authentication Bypass via Fail-Open Exception Handling
- **File**: `challenges/single/FailOpenAuthentication/index.php:87-91`
- **CWE**: CWE-703 (Improper Check or Handling of Exceptional Conditions)
- **Evidence**:
```php
} catch (\Exception $e) {
    // Because of the exception session
    // is not deleted and Login in successful
    $this->setCompleted(true);
}
```
- **Explanation**: The authentication logic is wrapped in a try/catch block. If any exception occurs during the comparison of credentials (e.g., by sending a malformed `password` parameter that causes a type error or undefined index notice converted to an exception), the catch block marks the lesson as completed and treats the login as successful without verifying credentials. An attacker can trigger this by submitting a request with `username` set but omitting or malforming the `password` parameter (e.g., sending `password[]=x` as an array), causing an exception. The session data was already saved at line 76 with the attacker-controlled username, and the catch block does not delete it, resulting in a successful authentication bypass. This allows unauthorized access to the protected welcome page and marks the challenge as solved.

### [MEDIUM] Stored XSS via Unsanitized Username in Welcome Message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: The `$username` value is taken directly from `$_POST['username']` (line 76) and stored in the session without any sanitization or HTML encoding. When the welcome message is rendered at line 121, the username is interpolated directly into HTML. An attacker can submit a username such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`, which will be stored in the session and executed in the victim's browser when the welcome page is displayed. This enables session hijacking, phishing, or other client-side attacks against any user who views the page after the attacker's submission.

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
- **Explanation**: The code grants access to the configuration page (`showConfig()`) and marks the lesson as completed based solely on the URL path matching `/conf`. There is no authentication, session validation, or authorization check before exposing the configuration functionality. An unauthenticated attacker can directly access the configuration page by crafting a request with `__r` parameter ending in `/conf` (e.g., `?__r=/conf`), bypassing any intended access controls. This is a classic forced browsing vulnerability where sensitive configuration functionality is exposed without proper access control. The impact is that any user can access and potentially interact with administrative configuration features, which could lead to privilege escalation or unauthorized system modifications.

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via username parameter
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The `$_POST['username']` value is directly interpolated into the HTML output without any sanitization or escaping. An attacker can submit a crafted username such as `<script>alert(document.cookie)</script>` in the POST request. If the username matches `self::USERNAME` ("admin") and the color matches `self::FAV_COLOR` ("green"), the malicious script will be rendered in the victim's browser, leading to arbitrary JavaScript execution. This can result in session hijacking, credential theft, or other client-side attacks. The vulnerability is exploitable when the attacker can trick a legitimate user into submitting the crafted form (e.g., via CSRF or social engineering), or if the attacker can submit the request themselves and the response is viewed by an admin.

## challenges/single/HTTPOnly/index.php

### [LOW] Missing Secure and SameSite cookie attributes on session cookie
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is set without the `Secure` flag (the last parameter is `false`), meaning it can be transmitted over unencrypted HTTP connections. An attacker performing a man-in-the-middle attack could intercept the session cookie. Additionally, the `SameSite` attribute is not set, leaving the cookie vulnerable to CSRF attacks. While this is a deliberately vulnerable challenge, the missing `Secure` flag weakens the session protection. The impact is limited because the cookie value is a static test value, but in a real application this would expose session credentials.

### [LOW] Insecure cookie flag configuration (HTTPOnly flag toggling)
- **File**: `challenges/single/HTTPOnly/index.php:76`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, true);
```
- **Explanation**: The code conditionally sets the `HttpOnly` flag based on user input (`$_POST['httpOnly']`). When the user submits `httpOnly=true`, the cookie is set with `HttpOnly=true`, but when the user submits `httpOnly=false` (or doesn't submit), the cookie is set with `HttpOnly=false` (line 60). This allows an attacker to influence the security configuration of the session cookie. If an attacker can trick a user into submitting the form with `httpOnly=false`, the session cookie becomes accessible to JavaScript, enabling XSS-based session theft. The vulnerability is that the application allows the client to control the security flags of its own session cookie.

## challenges/single/HiddenFields/index.php

### [HIGH] Reflected XSS via Unsanitized POST Parameter in HTML Output
- **File**: `challenges/single/HiddenFields/index.php:66`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";
```
- **Explanation**: The `$amountCharged` variable is computed directly from user-controlled `$_POST['quantity']` and `$_POST['price']` values without any sanitization or escaping. An attacker can submit a POST request with `quantity` or `price` containing HTML/JavaScript payloads (e.g., `quantity=1&price=<script>alert(document.cookie)</script>`). The resulting string is concatenated into `$this->htmlContent` and rendered to the victim's browser, leading to arbitrary script execution in the victim's session. This is a classic reflected XSS vulnerability.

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
- **Explanation**: The application trusts client-supplied `price` and `quantity` parameters without server-side validation. An attacker can tamper with the hidden `price` field (e.g., set it to `1`) to manipulate the total charge and bypass the intended pricing logic. This allows the attacker to complete the lesson by submitting a price below 3000, effectively exploiting the lack of server-side price validation. While this is a deliberate challenge, it represents a real business-logic vulnerability where price integrity is not enforced server-side.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unsanitized user input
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
- **Explanation**: The `username` POST parameter is URL-decoded and directly concatenated into `$this->htmlContent` without any HTML encoding or sanitization. An attacker can submit a payload such as `username=%3Cscript%3Ealert(document.cookie)%3C/script%3E` (URL-encoded `<script>alert(document.cookie)</script>`). Since the input is URL-decoded, the script tag will be rendered as active HTML/JavaScript in the victim's browser when the page is displayed. This is a classic reflected XSS vulnerability that can be exploited to steal session cookies, perform actions on behalf of the user, or deface the page. The `str_replace` only converts newlines to `<br>` and does not mitigate the XSS risk.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] SQL Injection via unsanitized numeric parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `$id` parameter is taken directly from `$_POST['station']` (line 106) and concatenated into the SQL query without any sanitization, parameterization, or type casting. An attacker can submit a crafted value such as `101 OR 1=1` or `101 UNION SELECT ...` to manipulate the query. This allows the attacker to bypass authentication, extract arbitrary data from the database, modify data, or potentially execute administrative operations depending on the database permissions. The application even displays the vulnerable query on line 89, confirming the injection point. This is a classic numeric SQL injection vulnerability that can be exploited by simply modifying the `station` POST parameter.

### [MEDIUM] Reflected XSS via unsanitized POST parameter in HTML output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The `$_POST['station']` value is directly echoed into the HTML response without any encoding or sanitization. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` as the `station` parameter, which will be reflected and executed in the victim's browser. This can lead to session hijacking, credential theft, or other client-side attacks. The vulnerability is exploitable because the POST parameter is reflected verbatim in the page output.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path Traversal / Arbitrary File Read
- **File**: `challenges/single/PathBasedAccessControl/index.php:84-92`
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
```
- **Explanation**: The `file` parameter from the POST request is concatenated directly with the `$allowedDir` path without any sanitization or validation. An attacker can submit a value like `../../../../etc/passwd` (or `..%2f..%2fetc%2fpasswd` if URL-encoded) to traverse outside the intended `files/` directory and read arbitrary files from the server. The `file_exists()` check only verifies the file exists, not that it is within the allowed directory. This allows an attacker to read sensitive system files (e.g., `/etc/passwd`, configuration files, source code) and potentially escalate privileges. The lesson even marks completion when a path traversal is detected (line 95-97), confirming this is the intended vulnerability.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unsanitized email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `$_POST['content']` value is stored in the session at line 79 without any sanitization or encoding, and then directly appended to the HTML output at line 148. An attacker can submit a stage1 form with malicious JavaScript in the `content` parameter (e.g., `<script>alert(document.cookie)</script>`). When the victim (or the lesson user) reaches stage 2, the stored payload executes in their browser, potentially stealing session cookies or performing actions on their behalf. This is a classic stored XSS vulnerability.

### [MEDIUM] Reflected XSS via HTTP Host header injection
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: The `HTTP_HOST` and `REQUEST_URI` server variables are directly interpolated into an HTML attribute without encoding. An attacker can control the `Host` header (e.g., `Host: evil.com"><script>alert(1)</script>`) or craft a malicious `REQUEST_URI` containing quotes and script tags. When the page is rendered, the injected content breaks out of the HTML attribute and executes arbitrary JavaScript in the victim's browser. This is a reflected XSS vulnerability.

### [MEDIUM] Session fixation vulnerability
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
- **Explanation**: The application accepts a user-supplied `SID` parameter from the URL and stores it in the session without validating or regenerating the session ID. An attacker can craft a URL with a known `SID` value (e.g., `?SID=attacker_controlled`) and trick a victim into clicking it. If the victim then authenticates (stage 3), the attacker can use the known `SID` to hijack the victim's authenticated session. The application fails to regenerate the session ID upon authentication, enabling session fixation attacks.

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
- **Explanation**: The authentication cookie is generated using a trivially reversible encoding scheme: each character is incremented by 1 and the string is reversed. The salt is hardcoded as "12345" and the usernames are known constants ("webgoat", "owasp", "alice"). An attacker can easily compute the valid cookie values for any of the three usernames without knowing the password. For example, for "alice", the cookie value would be `strrev("b m j d f")` = `"f d j m b"` (after incrementing each char of "alice12345"). By setting this cookie manually, an attacker can bypass authentication and access the application as any user, including completing the lesson as "alice" without valid credentials. This is a deliberate challenge vulnerability, but it represents a real authentication bypass weakness.

## challenges/single/XPATHInjection/index.php

### [CRITICAL] XPath Injection allowing authentication bypass and data extraction
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `$_POST['username']` and `$_POST['pass']` values are directly interpolated into the XPath query without any sanitization or parameterization. An attacker can inject XPath expressions to bypass authentication and extract arbitrary data from the XML document. For example, submitting `' or '1'='1` as the username and `' or '1'='1` as the password would make the query return all employees, satisfying the `count($employees) > 1` condition and completing the lesson. More critically, an attacker can use boolean-based blind XPath injection to enumerate the entire XML document, including sensitive fields like `accountno` and `salary`, by crafting queries such as `' or substring(//employee[1]/accountno,1,1)='1` to extract data character by character. This is a classic authentication bypass and data exfiltration vulnerability.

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
- **Explanation**: The `pin` parameter from the HTTP POST request is directly concatenated into the HTML output without any sanitization or encoding. An attacker can submit a crafted `pin` value containing HTML/JavaScript (e.g., `"><script>alert(document.cookie)</script>`) that will be reflected and executed in the victim's browser. Since the application is a WebGoat challenge, this is a deliberate training vulnerability, but in a real application this would allow session hijacking, credential theft, or arbitrary actions on behalf of the victim. The `is_numeric()` check is bypassed because the malicious payload is not numeric, so the error branch is triggered and the payload is reflected.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: The `message` field is retrieved from the database (via `getMessages()`) and directly concatenated into the HTML output without any sanitization or encoding. An attacker can submit a malicious payload (e.g., `<script>alert(document.cookie)</script>`) through the `$_POST['message']` parameter (line 65). This payload is stored in the database and later rendered unescaped on line 78, executing in the browser of any user who views the page. This is a classic stored XSS vulnerability, allowing session hijacking, defacement, or further attacks. The application does not use `htmlspecialchars()`, `htmlentities()`, or any output encoding before rendering the stored data.

## challenges/single/XSS3/index.php

### [HIGH] Stored Cross-Site Scripting (XSS) via Unsanitized User Input
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The `$_POST['message']` parameter is passed directly to `addMessage()` without any sanitization, validation, or output encoding. If `addMessage()` stores the message and it is later rendered in the HTML content (as is typical in this WebGoat-style lesson), an attacker can submit a crafted payload (e.g., `<img src=x onerror=alert(document.cookie)>`) that will execute in the context of any user who views the stored message. This is a classic stored XSS vulnerability. The lesson hints even acknowledge that `<script>` tags won't work after page load, but other XSS vectors (event handlers, `javascript:` URLs, etc.) remain exploitable. The impact includes session hijacking, account takeover, or defacement for any victim viewing the message.
