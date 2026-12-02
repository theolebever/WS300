
## challenges/single/AccessControlMatrix/index.php



### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
            $resource = $_POST['resource'];
            $userRole = \jf::$RBAC->Users->AllRoles($userId);
            $userRoleTitle = $userRole[0]['Title'];

            $string = "<h4>User $_POST[user] [".
                $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: User-controlled values from `$_POST['resource']` and `$_POST['user']` are interpolated directly into an HTML string without output encoding. The resulting string is appended to `$this->htmlContent` and rendered in the browser. An attacker can submit a crafted `resource` or `user` value containing JavaScript, causing arbitrary script execution in the victim's session, enabling session theft, CSRF token theft, or unauthorized actions.

### [HIGH] Broken Access Control via RBAC Privilege Escalation
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-284
- **Evidence**:
```
        \jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: `$permId5` corresponds to the sensitive `account_manager` permission, while `$roleId2` corresponds to the low-privilege `user` role. Assigning `account_manager` to the `user` role allows a user assigned to that role, such as `Shivam` (`user_id = 101`), to access the `account_manager` resource even though they are not an administrator. An attacker can exploit this by submitting `user=Shivam` and `resource=account_manager`, bypassing intended RBAC restrictions and gaining unauthorized access to account-management functionality.

## challenges/single/BusinessLayerAccessControl/index.php



### [CRITICAL] Missing Authorization Allows Arbitrary User Deletion
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91`
- **CWE**: CWE-862
- **Evidence**:
```
            } elseif ($_POST['action'] == "Delete") {
                $loggedUser = $this->getSessionData(self::SESSION_NAME);

                if ($_POST['user'] == $loggedUser) {
                    //User trying to delete itself. Error!!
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
- **Explanation**: The `Delete` action does not enforce server-side authentication or authorization. An attacker can send a POST request with `action=Delete` and `user=<target_id>` without a valid session; `$loggedUser` is `null`, the self-delete check fails, and `deleteUser()` is still executed. Even if logged in, the role check only marks the lesson completed and never blocks low-privilege users from deleting other users. This allows arbitrary account deletion.

### [HIGH] Insecure Direct Object Reference Exposes User Details
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-639
- **Evidence**:
```
            } elseif ($_POST['action'] == "View") {
                $this->showScreen3();
                return true;
```
- **Explanation**: The `View` action calls `showScreen3()`, which retrieves user data directly from `$_POST['user']` and renders it without any authentication or authorization check. Any request with `action=View` and `user=<id>` can disclose sensitive information for arbitrary users, including salary and credit card details, even though the UI only presents the option to certain roles.

## challenges/single/FailOpenAuthentication/index.php



### [CRITICAL] Fail-Open Authentication Bypass
- **File**: `challenges/single/FailOpenAuthentication/index.php:76`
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
- **Explanation**: The application establishes a logged-in session before validating credentials. If an exception occurs during credential validation, the `catch` block does not remove the session and explicitly marks the lesson as completed. The subsequent check on line 99 then treats the request as authenticated. An attacker can trigger this fail-open path by sending a malformed or missing authentication parameter, such as omitting `password`, and gain authenticated access without valid credentials.

### [HIGH] XSS via Unescaped Username
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79
- **Evidence**:
```
        $this->htmlContent .= "<h4>Welcome $username.</h4><br>
        <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
```
- **Explanation**: The `username` value is taken from the session and directly interpolated into HTML without escaping. Because the fail-open authentication path can leave an attacker-controlled username in the session, an attacker can submit a malicious username such as `<svg onload=alert(1)>` while triggering the authentication error. When the welcome message is rendered, the payload executes in the victim's browser, enabling session-based attacks such as CSRF token theft, credential submission, or actions performed as the victim.

## challenges/single/ForcedBrowsing/index.php



No vulnerabilities found.

## challenges/single/ForgotPassword/index.php



### [CRITICAL] Weak Password Recovery Mechanism
- **File**: `challenges/single/ForgotPassword/index.php`:73
- **CWE**: CWE-640
- **Evidence**:
```
        if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
            // If the submission is correct
            $this->setCompleted(true);

            //Remove the form
            $this->htmlContent = substr($this->htmlContent, 0, strpos($this->htmlContent, "<!--BeginForm-->"));

            //Show the password
            $message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
            $this->htmlContent .= $message;
```
- **Explanation**: The password recovery flow trusts only the submitted username and a static “favorite color” answer. There is no identity verification token, no lockout/rate limiting, and the response directly discloses the account password. An attacker can submit `username=admin` and `color=green` (or brute force these low-entropy values) to recover the password and take over the account.

### [HIGH] Use of Hard-coded Credentials
- **File**: `challenges/single/ForgotPassword/index.php`:34
- **CWE**: CWE-798
- **Evidence**:
```
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The application stores a valid password directly in source code. If the source code is exposed through version control, backups, misconfigured web servers, or disclosure bugs, an attacker obtains the credential directly. The same hardcoded value is also used in the password recovery response, making credential theft easier.

## challenges/single/HTTPOnly/index.php



### [LOW] Sensitive Cookie Without HttpOnly Flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```
    setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The application sets a cookie whose value appears to be a session-like identifier with the `HttpOnly` flag disabled. This allows client-side JavaScript to read the cookie. If any XSS vulnerability exists in the application or lesson content, an attacker can steal the cookie value and potentially hijack the associated session.

## challenges/single/HiddenFields/index.php



### [HIGH] Trusting Client-Supplied Hidden Field Price (Parameter Tampering)
- **File**: `challenges/single/HiddenFields/index.php`:65
- **CWE**: CWE-602
- **Evidence**:
```
        if (isset($_POST['submit'])) {

            $amountCharged = $_POST['quantity'] * $_POST['price'];
            $this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

            if ($_POST['price'] < 3000) {
                $this->setCompleted(true);
            }
        }
```
- **Explanation**: The server trusts the `price` value submitted in the hidden field. Because hidden fields are client-controlled, an attacker can intercept the POST request and change `price` to any value, such as `1`, causing the calculated charge to be manipulated and bypassing the `price < 3000` check. In a real payment flow, this enables arbitrary underpayment or price tampering; in this lesson, it allows trivial completion of the challenge by modifying the hidden field.

## challenges/single/LogSpoofing/index.php



### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/LogSpoofing/index.php`:73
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
- **Explanation**: The `username` POST parameter is URL-decoded and appended directly into `htmlContent` without HTML escaping. The code only replaces line feeds with `<br>`, leaving all other HTML and JavaScript intact. An attacker can submit a value such as `%3Cscript%3Ealert(document.cookie)%3C/script%3E`, which decodes to `<script>alert(document.cookie)</script>` and is rendered in the page. This allows reflected XSS, enabling session hijacking, credential theft, or malicious actions performed in the victim’s browser.

## challenges/single/NumericSQLInjection/index.php



### [CRITICAL] SQL Injection via User-Controlled Station Parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
            return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: The `station` POST value is passed directly to `getWeatherInfo()` and concatenated into a SQL string without validation or parameterization. An attacker can submit a value such as `101 OR 1=1` to bypass the intended single-station lookup and retrieve all rows, or use `UNION SELECT` and database-specific syntax to extract arbitrary data or modify the database depending on DB privileges.

### [HIGH] Reflected Cross-Site Scripting in Query Display
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
            $this->htmlContent .= "<div class='alert alert-warning'>
                SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw `$_POST['station']` value is inserted into HTML output without HTML entity encoding. An attacker can craft a request where `station` contains HTML/JavaScript, for example a SQL-valid payload such as `1 OR 1=1 -- "><script>alert(1)</script>`, causing the script to execute in the victim's browser and enabling session theft, phishing, or other client-side attacks.

## challenges/single/PathBasedAccessControl/index.php



### [CRITICAL] Path Traversal Leading to Arbitrary File Read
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
                $this->htmlContent .= "</pre>";
```
- **Explanation**: The `file` POST parameter is concatenated directly onto `$allowedDir` without sanitization, normalization, or validation that the resolved path remains inside the intended `files/` directory. An attacker can submit a value such as `../../../../etc/passwd` or URL-encoded `..%2f..%2f..%2f..%2fetc%2fpasswd`, causing `$filePath` to resolve outside the allowed directory. Because the application then calls `file_exists()` and `file_get_contents()` on that path, it can read and return arbitrary files accessible to the web server, exposing source code, configuration files, credentials, and other sensitive data.

## challenges/single/SessionFixation/index.php



## challenges/single/WeakAuthenticationCookie/index.php



### [CRITICAL] Predictable Authentication Cookie Allows Authentication Bypass
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:91`
- **CWE**: CWE-287
- **Evidence**:
```
            if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME1.self::SALT)) {
                $this->showWelcomeMessage(self::USERNAME1);
            } elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME2.self::SALT)) {
                $this->showWelcomeMessage(self::USERNAME2);
            } elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
                // If the cookie is correctly guessed
                $this->showWelcomeMessage(self::USERNAME3);
                $this->setCompleted(true);
            }
```
- **Explanation**: The authentication cookie is generated using a deterministic, reversible transformation (`encode()`) over a hardcoded username and salt (`SALT = "12345"`). Because the algorithm and constants are visible in the source, an attacker can compute a valid `AuthCookie` value for `alice` without knowing any password. For example, `encode("alice12345")` yields `65432fdjmb`. Setting `AuthCookie=65432fdjmb` authenticates the attacker as `alice`, bypassing login entirely.

### [HIGH] Hardcoded Credentials
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
    const SALT = "12345";
```
- **Explanation**: Valid usernames and passwords are embedded directly in the source code (`webgoat/webgoat`, `owasp/owasp`). Anyone with access to the source can authenticate as these accounts. The hardcoded salt also makes the authentication cookie fully predictable.

## challenges/single/XPATHInjection/index.php



### [HIGH] XPath Injection Leading to Authentication Bypass and Data Disclosure
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: User-supplied `$_POST['username']` and `$_POST['pass']` are directly interpolated into an XPath query without sanitization or parameterization. An attacker can inject XPath syntax to make the predicate always true, bypassing the login check and causing `count($employees) > 1`, which sets the lesson as completed. The same injection can also return arbitrary employee records, exposing sensitive fields such as `loginID`, `accountno`, and `salary`.

## challenges/single/XSS1/index.php



### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS1/index.php:72`
- **CWE**: CWE-79
- **Evidence**:
```
            $pin = $_POST['pin'];

            if (!is_numeric($pin) || (strlen($pin) != 3)) {
                $message = "Sorry, the pin '$pin' is Invalid";
                $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
```
- **Explanation**: The user-supplied `$_POST['pin']` value is interpolated directly into an HTML message without output encoding. The `is_numeric()` and `strlen()` checks only decide whether the input is treated as invalid; the invalid value is still echoed back to the browser. An attacker can submit a POST request with a crafted `pin` value containing HTML/JavaScript, causing the payload to execute in the victim's browser. This can be used to steal session cookies, tokens, or other sensitive data visible to the application.

## challenges/single/XSS2/index.php



### [HIGH] Stored Cross-Site Scripting (XSS)
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: User-supplied message content is stored in the database via `addMessage()` and later rendered directly into HTML without output encoding. An attacker can submit a message containing malicious JavaScript, which will be stored and executed in the browser of any user viewing the message list. This can lead to session hijacking, credential theft, defacement, or other client-side attacks.

## challenges/single/XSS3/index.php



### [HIGH] Cross-Site Scripting via Unescaped User Input
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```
        if (isset($_POST['submit'])) {
            $this->addMessage($_POST['message']);
        }
```
- **Explanation**: The attacker-controlled `$_POST['message']` value is passed directly to `addMessage()` without sanitization or output encoding. In this lesson flow, the stored message is later rendered into the page HTML, allowing an attacker to inject arbitrary JavaScript. If a victim views the stored message, the injected script executes in the victim’s browser within the application origin, enabling session theft, defacement, phishing, or actions performed as the victim.
