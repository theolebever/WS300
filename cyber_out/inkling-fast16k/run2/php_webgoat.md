
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a crafted `user` or `resource` value (e.g. `<script>alert(document.cookie)</script>`) and the payload is reflected into the page, executing in the victim's browser. Since the value is also echoed inside the lesson's HTML content, this enables arbitrary script execution in the context of the application (session theft, phishing, etc.).

### [MEDIUM] Access-control completion logic trusts client-supplied identity
- **File**: `challenges/single/AccessControlMatrix/index.php:79`
- **CWE**: CWE-639
- **Evidence**:
```
if ($resource == "account_manager" && $userId != ($this->getUserId("Mark"))) {
    $this->setCompleted(true);
}
```
- **Explanation**: The "lesson completed" state is granted whenever a non-Mark user obtains access to the `account_manager` resource, with the user identity taken entirely from the client-supplied `$_POST['user']` field (resolved via `getUserId()`). Because the identity is attacker-controlled and the check is not tied to the authenticated session, an attacker can submit any non-Mark username and any resource value to satisfy the condition and mark the lesson complete / bypass the intended access-control gate.

_Note: This file is part of a deliberately vulnerable training application (WebGoat), so the access-control weakness is intentional lesson content; the reflected XSS is the concrete, exploitable defect in the code as written._

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Broken access control: any authenticated user can delete arbitrary users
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
- **Explanation**: The Delete branch only checks that the target user is not the logged-in user; it never verifies that the caller is an admin. An employee (or manager) can submit `action=Delete&user=<any other id>` and delete any user, including admins. The role check only gates the lesson-completion flag, not the destructive operation.

### [HIGH] Broken access control: any authenticated user can view arbitrary users' PII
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
- **Explanation**: The View action trusts `$_POST['user']` directly and renders that user's street, city, phone, salary, credit card number and limit with no role or ownership check. An employee can tamper the `user` parameter to read any other user's sensitive data (salary, credit card).

### [MEDIUM] Stored/reflected XSS via unescaped user data
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:129`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<option value='$user[id]'>$user[first_name] $user[last_name] ($user[role])</option>";
```
```php
$this->htmlContent .= "<div class='row'>
    ...
        <td>$userDetails[first_name]</td>
    ...
        <td>$userDetails[cc_no]</td>
```
- **Explanation**: User-controlled fields (`first_name`, `last_name`, `street`, `city`, `phone`, `salary`, `cc_no`, `cc_limit`) are concatenated into HTML without escaping. A user with a crafted name (or via the View action on a victim's record) can inject arbitrary script/HTML into the page, executing in the victim's browser session.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
```php
('employee', 'Larry', 'Stooge', 'larry', ...),
```
- **Explanation**: Passwords are stored and compared in cleartext (see also the seed data in `reset()`). Anyone with read access to the table (or who can query it) obtains all credentials, and the comparison is vulnerable to offline brute-force.

Note: the SQL queries themselves use parameterized placeholders (`?`), so no SQL injection is present; the issues above are the exploitable weaknesses.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication: exception path marks login successful
- **File**: `challenges/single/FailOpenAuthentication/index.php:78`
- **CWE**: CWE-636 (Not Failing Securely)
- **Evidence**:
```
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
- **Explanation**: The session is saved (line 76) before validation, and the `catch` block swallows any exception thrown during the credential check (e.g., a missing/malformed `password` parameter) without deleting the session or rejecting the login. The exception path instead calls `setCompleted(true)`, and the session data persists, so the user is treated as authenticated. An attacker can submit a login form with a username but omit/corrupt the password parameter to bypass authentication entirely.

### [HIGH] Reflected/stored XSS via unescaped username in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: `$username` comes from `$_POST['username']` (saved to session at line 76) and is concatenated directly into the HTML output without escaping. An attacker can submit a username containing HTML/JavaScript (e.g., `<script>...</script>`) and have it rendered in the page, executing arbitrary script in the victim's browser (and persisting via the session).

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The authentication credentials are hardcoded in the source file, making them trivially discoverable to anyone with access to the repository or deployed source, defeating the purpose of the credential check.

### [LOW] Loose (`==`) credential comparison
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-697 (Incorrect Comparison)
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: Using loose equality allows type juggling (e.g., string/number comparisons), which can cause unexpected authentication outcomes and bypasses in some contexts. A strict comparison (`===`) should be used.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Missing access control on configuration page (forced browsing)
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The configuration page is gated only by a guessable URL suffix (`/conf`) with no authentication, authorization, or session check. Any unauthenticated client that requests the matching route is granted access to the config page (and the lesson is marked complete). In a real deployment this would expose administrative/configuration functionality to anyone who guesses the path. Note: this file is part of an intentionally vulnerable training application (WebGoat), so the weakness is by design; it is still a concrete missing-access-control flaw in the code as written.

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
- **Explanation**: When the form is submitted with the correct username/color, the attacker-controlled `username` value is concatenated directly into the HTML response without any output encoding. An attacker can inject arbitrary markup/script (e.g. `<script>...</script>` or an `<img onerror=...>` payload) into the `username` field, which executes in the victim's browser in the application's origin, enabling session theft, phishing, or further actions against the app.

### [MEDIUM] Hardcoded credentials in source code
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username and password are stored as plaintext constants in the source tree and are also rendered to the page on successful submission. Anyone with access to the repository or the deployed source can read the credentials and reuse them. Secrets should be stored in environment variables or a secrets manager, not in source code.

Note: the loose `==` comparison on `username`/`color` (line 73) is a weakness but is not independently exploitable beyond the intended lesson behavior, so it is not reported as a separate finding.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie is set with the `$httponly` parameter explicitly `false`, so any JavaScript running on the page (e.g., via an XSS payload) can read the cookie value via `document.cookie`. In a real application this would expose the session identifier to client-side attackers; here it is the deliberate subject of the lesson, but as written the cookie is readable by script.

### [LOW] Hardcoded, predictable session value
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a static, hardcoded string (`SESSION-123456678`) rather than a randomly generated session identifier. Any client can guess or replay it, so the cookie provides no real session uniqueness or unpredictability.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the missing HttpOnly flag is the intended lesson behavior rather than an accidental flaw. The hardcoded value is likewise part of the lesson design.

## challenges/single/HiddenFields/index.php

### [MEDIUM] Client-side price/quantity trusted for payment calculation
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from client-supplied POST data (hidden fields) with no server-side validation or re-computation against a trusted price source. An attacker can intercept and modify the hidden `price`/`quantity` fields (e.g., set `price` to 0 or below 3000) to undercharge or bypass the completion check. Note this is the intentionally vulnerable lesson in WebGoat ("Exploiting Hidden Fields"), so the flaw is by design for training; in a real application this would allow price manipulation and unauthorized completion/purchase.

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
- **Explanation**: The submitted `username` is decoded and concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an `<img onerror=...>` tag) as the username and have it rendered in the page, executing arbitrary script in the victim's browser session. Note this is a deliberately vulnerable training lesson (WebGoat), so the flaw is intentional for the exercise, but as written the output is unescaped and exploitable.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is taken directly from `$_POST['station']` (line 106) and concatenated into the SQL string without validation or parameterization. An attacker can submit e.g. `101 OR 1=1` to alter the query and read arbitrary rows (or, depending on the DB driver/stacked-query support, exfiltrate data). This is the intended lesson flaw, but it is a genuine, exploitable injection in the code as written.

### [MEDIUM] Reflected XSS via unescaped POST parameter echoed into HTML
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw `$_POST['station']` value is written into the response without output encoding. An attacker can inject HTML/JavaScript (e.g. `<script>...</script>`) that executes in the victim's browser in the application's origin, enabling session theft or phishing.

### [LOW] Unescaped database output rendered into HTML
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
- **Explanation**: Query result fields are interpolated into the page without escaping. Any attacker-controlled data stored in the table (or returned via the injected query) is rendered as raw HTML, allowing stored/reflected XSS.

Note: this file is part of WebGoat, a deliberately vulnerable training application, so the injection is intentional by design; the findings above describe the code as written.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unsanitized file parameter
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
- **Explanation**: The POST `file` value is concatenated directly onto the allowed directory with no normalization or validation. An attacker can submit `../../etc/passwd` (or any path readable by the web server) and `file_get_contents()` will read and render the file contents in the response. This bypasses the intended "allowed directory" access control and exposes arbitrary files readable by the process.

### [MEDIUM] Reflected XSS via unescaped file name echo
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
```
- **Explanation**: The attacker-controlled `$fileName` is concatenated into the HTML response without output encoding. A crafted POST value such as `<script>alert(1)</script>` (or an HTML payload) is reflected into the page, allowing script execution in the victim's browser. Note the file must exist for this branch to run, but any existing file path can be combined with an injected payload in the name portion, and the same unescaped-echo pattern also appears in the `<option>` rendering at line 77.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unescaped user-controlled email content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```
$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']); //Save the email contents
...
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `content` POST parameter is stored in the session and later concatenated directly into the page HTML without any output encoding. An attacker who submits a crafted `content` (e.g., `<script>...</script>`) causes arbitrary script execution in the browser of anyone viewing the stage 2 page.

### [MEDIUM] XSS via unescaped `$_SERVER` values in generated link
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `HTTP_HOST` and `REQUEST_URI` are attacker-influenced request data inserted into an HTML attribute without escaping. A crafted request URI containing quote characters can break out of the `href` attribute and inject markup/script.

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in source and compared with `==` (loose comparison) at line 89. Anyone with source access can log in as the lesson user; loose comparison also permits type-juggling bypasses. (Note: this is intentional lesson content in WebGoat, but it is still a hardcoded-secret weakness in the code as written.)

### [LOW] Loose comparison for credential check
- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-697
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: `==` performs type juggling; non-string inputs (e.g., arrays/objects) can produce unexpected truthy comparisons, weakening the authentication check.

Note: the session-fixation behavior itself (not regenerating the session ID on login) is the intentional subject of this WebGoat lesson, so it is not reported as an independent defect.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, unauthenticated authentication cookie
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-345 (Insufficient Verification of Data Authenticity)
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
- **Explanation**: The "encoding" is a trivially reversible transformation (increment each byte by 1, then reverse) with a hardcoded, publicly known salt (`const SALT = "12345"`, line 35). Anyone who knows the username can compute the valid cookie value for the privileged account (`alice`, line 95) by reversing the transform, and present it in the `AuthCookie` header to be authenticated as that user without valid credentials. The cookie carries no integrity/signature, so it is forgeable and tamperable. (Note: this is the intended lesson in WebGoat, but it is a genuine, exploitable weakness in the code as written.)

### [LOW] Session cookie set without HttpOnly/Secure flags
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```php
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The authentication cookie is set with no `httponly`, `secure`, or `samesite` options (and no expiry). It is readable from JavaScript and sent over plain HTTP, increasing exposure of the forgeable credential to client-side theft and downgrade.

_No other exploitable issues found. The reflected-output path is not exploitable: `showWelcomeMessage()` is only reached with fixed, server-side usernames (`webgoat`/`owasp`/`alice`), never with raw attacker input, so no XSS is present._

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized user input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath expression without any escaping or parameterization. An attacker can break out of the string literals (e.g., by injecting `' or '1'='1` or a crafted predicate) to alter the query logic, bypass the login check, and enumerate/extract employee records (loginID, accountno, salary) from `employees.xml`. In this lesson the "completed" flag is set when more than one employee matches, so a crafted payload can also trivially satisfy the authentication logic.

### [LOW] Unescaped XML element values rendered into HTML
- **File**: `challenges/single/XPATHInjection/index.php:84-86`
- **CWE**: CWE-79 (XSS)
- **Evidence**:
```php
<td>$employee->loginID</td>
<td>$employee->accountno</td>
<td>$employee->salary</td>
```
- **Explanation**: The values returned by the XPath query are concatenated into the HTML response without output encoding. If the XML data (or attacker-influenced content) contains markup, it is rendered as HTML. Impact is limited because the data originates from a local XML file rather than direct user input, but it is still an unencoded output sink.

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
- **Explanation**: Lesson completion is granted purely by the presence of a `success` POST parameter, which the client controls. Anyone can mark the lesson complete by submitting `success=1`, bypassing the intended validation logic. (This is inherent to the training-app design, but it is a concrete logic weakness.)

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
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is stored in the database via a parameterized insert (line 111), but when rendering the message list it is concatenated directly into the HTML without any output encoding (e.g., `htmlspecialchars()`). An attacker who submits a message containing a script payload (e.g., `<script>...</script>` or an event-handler payload) causes that payload to execute in the browser of any user who views the lesson page, enabling session theft, DOM manipulation, or further actions in the victim's context. Note this is the intended behavior of the WebGoat "XSS 2 (Stored)" training lesson; in a production context it must be fixed by escaping output or using a templating engine with auto-escaping.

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
- **Explanation**: The raw `$_POST['message']` value is stored/displayed without any sanitization or output encoding. If the lesson renders the stored message into the page (as the XSS 3 lesson is designed to demonstrate), an attacker can submit a payload such as `<script>...</script>` or an event-handler payload and have it execute in the victim's browser in the context of the application. Note this is the intentionally vulnerable lesson behavior of the WebGoat training app; the actual DOM-based sink lives in `content.html`, which is not shown here. No output encoding is applied in this file, so any rendering of the message is unsafe.

_Note: This file is part of an intentionally vulnerable training application (WebGoat); the weakness is the lesson's designed behavior rather than an accidental flaw._
