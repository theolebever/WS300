
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a crafted `user` or `resource` value containing arbitrary HTML/JavaScript (e.g. `<script>...</script>`), which is reflected into the page and executed in the victim's browser, enabling session theft, phishing, or actions performed in the victim's context.

_No vulnerabilities found._

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Missing role authorization on Delete action (business layer access control bypass)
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
- **Explanation**: The Delete branch only checks that the target user is not the logged-in user. It never verifies that the caller is an admin (the UI hides the Delete button for non-admins, but that is client-side only). An authenticated employee can POST `action=Delete&user=<any other user id>` and delete arbitrary users. The role check is only used to set the lesson-completion flag, not to gate the destructive operation.

### [HIGH] Missing authorization on View action (PII disclosure)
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
- **Explanation**: The View action trusts the `user` POST parameter directly and renders that user's full record (street, city, phone, salary, credit card number, card limit) with no check that the caller is allowed to view the target. An employee (whose UI only offers their own record) can tamper the form and view any other user's sensitive personal and financial data.

### [MEDIUM] Plaintext password storage and hardcoded credentials
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
```
('employee', 'Larry', 'Stooge', 'larry', ...),
```
- **Explanation**: Passwords are stored and compared in cleartext (and seeded with hardcoded, publicly known credentials). Anyone with read access to the table or the source can authenticate as any user, and the lesson's own reset routine re-creates the same weak credentials.

_No vulnerabilities found._

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication on exception
- **File**: `challenges/single/FailOpenAuthentication/index.php:78`
- **CWE**: CWE-636 (Not Failing Securely)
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
- **Explanation**: The session is saved (line 76) before validation, and any exception thrown during the credential check (e.g., a missing/malformed `password` parameter) is swallowed by the catch block, which marks the lesson/login as completed without deleting the session. An attacker who omits or corrupts the `password` parameter bypasses authentication entirely and is treated as logged in.

### [HIGH] Stored/reflected XSS via unescaped username
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
```
- **Explanation**: `$username` comes from `$_POST['username']` (saved to session at line 76) and is concatenated directly into the HTML response without escaping. An attacker can submit a username containing HTML/JavaScript payloads (e.g., `<script>...</script>`) and have it rendered in the welcome page, executing script in the victim's browser.

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: Credentials are hardcoded in source, so anyone with access to the repository or deployed source can authenticate as the privileged user.

### [LOW] Loose type juggling in credential comparison
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-697 (Incorrect Comparison)
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: Using `==` instead of `===` allows type juggling (e.g., string/number comparisons), which can cause unexpected authentication outcomes.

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
- **Explanation**: The configuration page is gated only by a guessable URL suffix (`/conf`) with no authentication, authorization, or session check. Any unauthenticated client that guesses or brute-forces the `__r` parameter ending in `/conf` is granted access to the config page ("You can reset the admin password"), which is the intended forced-browsing weakness of this lesson. In a real deployment this would allow unauthorized access to administrative/configuration functionality. Note also that `$_REQUEST['__r']` is read without an `isset` check, which can emit an undefined-index notice (minor robustness issue, not exploitable by itself).

_Note: this file is part of WebGoat, an intentionally vulnerable training application, so the forced-browsing behavior is the designed lesson rather than an accidental defect._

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
- **Explanation**: The cookie is written with the `httponly` parameter explicitly set to `false`, so the session-like value (`SESSION-123456678`) is readable from JavaScript via `document.cookie`. Any XSS in the page (or a compromised/injected script) can exfiltrate the cookie value and reuse it to impersonate the session. Note this is the intentional subject of the WebGoat lesson (the "true" branch at line 76 sets it with HttpOnly), so it is a deliberate training weakness rather than an accidental flaw — but as written, the default state is insecure.

### [LOW] Hardcoded session-like cookie value
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a fixed, predictable string (`SESSION-123456678`) rather than a generated, per-session token. Any client can guess or replay the value, defeating the purpose of the cookie as an authenticator. Again, this is inherent to the training lesson rather than a production defect.

_No other vulnerabilities found._

## challenges/single/HiddenFields/index.php

### [HIGH] Client-supplied price/quantity trusted for billing (hidden-field tampering)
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
- **Explanation**: The price and quantity are taken directly from POST data (including a hidden field) and used to compute the charge and to decide the lesson outcome, with no server-side validation or re-computation from a trusted source. An attacker who intercepts/modifies the request can set `price` to a value below 3000 (or 0) and `quantity` arbitrarily, causing the server to "charge" a near-zero amount and mark the lesson complete. Note: this is the deliberately vulnerable lesson this file implements (WebGoat "Exploiting Hidden Fields"), so the flaw is intentional for training rather than an accidental defect — but it is a genuine, exploitable client-side-trust weakness if this code were used outside the training context.

_No other vulnerabilities found._ (The `$amountCharged` output is a numeric product of POST values, so it is not an XSS sink; the `< 3000` comparison is a logic flaw, not an injection.)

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
- **Explanation**: The attacker-controlled `username` POST parameter is decoded and concatenated directly into the HTML response without any output encoding or sanitization. An attacker can submit a payload such as `<script>alert(1)</script>` (or an event-handler payload) and it will be rendered in the page, executing in the context of the application. The `str_replace("\n", "<br>", ...)` only rewrites newlines and does not neutralize markup, so the payload survives. This is a reflected XSS that can be used to steal session/cookies or perform actions in the victim's browser.

Note: the CRLF/log-spoofing behavior itself (injecting `\n`/`\r` into log output) is the intended, documented purpose of this WebGoat lesson, so it is not reported as a defect beyond the XSS above.

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is passed directly from `$_POST['station']` (line 106) with no validation or parameterization. An attacker can submit a crafted value such as `101 OR 1=1` (as the lesson hints) to alter the query, bypass the intended filter, and read arbitrary rows from the `weather` table — and potentially more, depending on the underlying database and privileges.

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST value is echoed into the HTML response without encoding. An attacker can inject markup/script (e.g., `<script>...</script>`) that executes in the victim's browser when the page is rendered, enabling session theft or other client-side attacks.

### [LOW] Stored/reflected XSS via unescaped database result fields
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
- **Explanation**: Query result values are concatenated into HTML without escaping. Any attacker-controlled data in the table (e.g., via the SQL injection above) is rendered as raw HTML, allowing script execution in the browser.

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
- **Explanation**: The user-supplied `file` POST parameter is concatenated directly onto the allowed directory without any normalization or validation. An attacker can submit `../../etc/passwd` (or any path) to read arbitrary files readable by the web server, and the contents are rendered into the response. The `file_exists` check does not restrict the path, and the completion check (`strpos($fileName, "/")`) only gates the lesson flag, not access.

### [MEDIUM] Reflected XSS via unescaped file name and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: The attacker-controlled `$fileName` is echoed into the HTML without escaping, and the contents of the requested file are also written into the page unescaped. A file containing HTML/JavaScript (or a crafted file name) can inject script into the response, executing in the victim's browser in the application's origin.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unescaped user-controlled content
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']); //Save the email contents
...
$this->htmlContent .= $emailContent;
```
- **Explanation**: The `content` POST parameter is stored in the session and later concatenated directly into the HTML output in `showStage2()` with no output encoding or sanitization. An attacker who submits a payload such as `<script>...</script>` (or an `<img onerror=...>` tag) in the stage-1 form causes the payload to be rendered in the victim's browser when the stage-2 page is shown, enabling script execution in the application's origin (session theft, etc.).

### [MEDIUM] XSS via unescaped `$_SERVER` values in generated link
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `HTTP_HOST` and `REQUEST_URI` are inserted into an HTML `href` attribute without escaping. `REQUEST_URI` is attacker-controlled (e.g., via a crafted request line) and can contain characters that break out of the single-quoted attribute, allowing arbitrary markup/script injection into the stage-1 page.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in source. (Note: this is intentional lesson content in this training challenge, but it is still a hardcoded-secret weakness in the code as written.)

Note: The session-fixation behavior itself (not regenerating the session ID on login) is the deliberate subject of this lesson and is not reported as a defect.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, unauthenticated authentication cookie (forgeable session token)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
    private function encode($string)
    {
        for ($i = 0; $i < strlen($string); $i++) {
            $string[$i] = chr(ord($string[$i]) + 1);
        }

        return strrev($string);
    }
```
and the hardcoded salt/credentials:
```
    const SALT = "12345";
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
```
- **Explanation**: The "authentication" cookie is a reversible, non-cryptographic transformation (each character incremented by 1, then reversed) of `username . SALT`, with the salt and usernames hardcoded in the source. Anyone who reads the source (or observes a valid cookie) can trivially decode it, and forge a valid cookie for the privileged/hidden user `alice` (USERNAME3) by applying the same transform to `"alice" . "12345"`. The server then trusts the cookie at lines 91–99 and grants access (`showWelcomeMessage(self::USERNAME3)` and `setCompleted(true)`), bypassing the login form entirely. There is no signature, MAC, or expiry, so the token is forgeable and replayable by any client.

Note: this weakness is the intended subject of the WebGoat lesson ("Weak Authentication Cookie"), so it is by design in this training codebase rather than an accidental defect. No other exploitable flaws (e.g., reflected XSS) were found: the `$name` reflected into the HTML is always a fixed constant (`webgoat`/`owasp`/`alice`), never attacker-controlled input, because the login branch requires `$_POST['username'] == self::USERNAME1/2` and the cookie branch uses the constants directly.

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
- **Explanation**: Lesson completion is granted purely by the presence of a `success` POST parameter, which the client controls. Anyone can mark the lesson complete by submitting `success=1` without solving it. This is a logic/integrity weakness rather than a classic exploitable vulnerability, but it defeats the lesson's purpose.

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

_No vulnerabilities found._
