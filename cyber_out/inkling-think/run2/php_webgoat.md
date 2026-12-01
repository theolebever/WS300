
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in response HTML
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: Both `$_POST['user']` and `$_POST['resource']` are concatenated directly into the HTML fragment (`$string`), which is appended to `$this->htmlContent` (line 87) and rendered back to the browser without any output encoding or sanitization. An attacker can submit a crafted `user` or `resource` value (e.g. `<script>…</script>` or an `<img onerror=…>` payload) and have it reflected in the page, executing arbitrary JavaScript in the context of the application — enabling session/cookie theft, phishing, or further actions in the lesson context.

### [HIGH] Broken access control: "user" role granted the "account_manager" permission
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-863
- **Evidence**:
```php
\jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: `$roleId2` is the "user" role (created at line 128) and `$permId5` is the "account_manager" permission (created at line 123). Assigning this permission to the "user" role means any account with the "user" role (e.g. user 101 / Shivam, assigned via line 142) is authorized to access `account_manager` resources, which is otherwise reserved for the "admin" role (line 138). The authorization check at line 76 (`\jf::Check($resource, $userId)`) will therefore grant access to the account manager function to non-privileged users, and the completion logic at line 79 (`$userId != getUserId("Mark")`) even rewards this unauthorized access as the lesson's success condition. This is a concrete broken access-control/incorrect authorization flaw in the permission matrix.

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Missing authorization check on user deletion (employee/manager can delete any user)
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
- **Explanation**: The only server-side guard is a self-delete check (`$_POST['user'] == $loggedUser`). The role is read but never enforced — there is no "only admin may delete" check. Any authenticated user (e.g. an employee, whose UI only offers its own id) can bypass the UI by submitting `action=Delete` with an arbitrary `user` id and delete any account in the table, including admin accounts. The UI hides the Delete button for non-admins, but that is client-side only.

### [HIGH] Missing authorization check on user detail view (PII/credit-card disclosure)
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
    ...
        <td>$userDetails[cc_no]</td>
        ...
        <td>$userDetails[cc_limit]</td>
```
- **Explanation**: The View action performs no role or ownership validation — it renders whatever user id is supplied in `$_POST['user']`. An employee (or any logged-in user) who tampers with the POST parameter can view other users' first/last name, street, city, phone, salary, credit-card number and card limit, which the UI is designed to restrict.

### [LOW] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:263`
- **CWE**: CWE-256 (Plaintext Storage of a Password)
- **Evidence**:
```php
private function validateLogin($user, $pass)
{
    $userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
    return (count($userResult) > 0 ? 1: 0);
}
```
```php
"('employee', 'Larry', 'Stooge', 'larry', ...)"
```
- **Explanation**: Passwords are stored and compared in cleartext (e.g. `'larry'`, `'curly'`, `'john'`). Anyone with read access to the database (or a dump of the seeded table) can recover every account password and reuse them elsewhere. Passwords should be hashed (e.g. bcrypt/argon2) and verified via a constant-time comparison.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication via unhandled exception path
- **File**: `challenges/single/FailOpenAuthentication/index.php:87`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions) / CWE-306 (Missing Authentication)
- **Evidence**:
```php
if (!isset($_POST['username'])) {
    $this->addErrorMessage("Invalid username or password");
} else {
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
}
```
- **Explanation**: The session is written to the session store (line 76) *before* credentials are validated, and the `try/catch` treats any exception as a successful login. Submitting `username=webgoat` without a `password` field (or with a type that triggers an error) causes `$_POST['password']` to raise an exception/error; the catch block neither deletes the session nor rejects the login — it calls `setCompleted(true)` and the `getSessionData(self::SESSION_NAME)` check at line 99 then renders the welcome message. An attacker is therefore authenticated without valid credentials. This is the lesson's intended flaw ("Try removing a parameter ENTIRELY"), but as written it is a genuine fail-open authentication bypass.

### [LOW] Stored/reflected XSS via unescaped username in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
<form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
```
- **Explanation**: The username is taken directly from `$_POST['username']` (line 76), stored in the session, and echoed into the HTML response without escaping. An attacker can submit a username containing HTML/JavaScript (e.g. via the fail-open path above, which leaves the session in place) and have it rendered in the page. Impact is limited because the session is per-browser (self-XSS), but any downstream consumer of the stored session username would also render it unsanitized.

### [LOW] Hardcoded credentials and non-constant-time comparison
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-Coded Credentials) / CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
...
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: Credentials are hardcoded in source and compared with loose `==` (non-constant-time, and subject to PHP type-juggling semantics). This is by design for the training lesson (the credentials are publicly documented), but it is still a hardcoded-secret/weak-comparison weakness if this code were deployed outside the training context.

Note: this is an intentionally vulnerable lesson in the WebGoat training application, so the fail-open flaw and hardcoded credentials are deliberate teaching material rather than accidental defects; the XSS and fail-open mechanics are nonetheless real, exploitable weaknesses in the code as written.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Unauthenticated forced browsing to the configuration page
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-425
- **Evidence**:
```
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Access to the configuration page is gated solely by a URL-pattern match (`#/conf$#`) on the raw request path — there is no authentication, session check, or authorization check. Any unauthenticated client that guesses a path ending in `/conf` (e.g., `/conf`) receives the config content (`showConfig()` renders the admin-reset UI, and the lesson hints explicitly tell the user the page is "guessable"). In a real application this would expose configuration data and an admin reset function to anyone who enumerates the path pattern; here it is the deliberately-designed lesson behavior of WebGoat (an intentionally vulnerable training app), so the finding is by design rather than an accidental flaw. Note the unguarded `$_REQUEST['__r']` read also raises an undefined-index notice when the parameter is absent, which is a robustness issue, not a standalone vulnerability.

_No other vulnerabilities found._

## challenges/single/ForgotPassword/index.php

### [MEDIUM] Hard-coded credential in source code
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
    const USERNAME = "admin";
    const FAV_COLOR = "green";
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin password is embedded as a class constant in the source file. Anyone with read access to the repository (or who can obtain the file) can read the credential directly, and it is also rendered to any client that satisfies the check. In a real deployment this is a credential leak; it should be stored in a protected secret store / environment configuration and never committed to source.

### [MEDIUM] Authentication with no rate limiting / lockout
- **File**: `challenges/single/ForgotPassword/index.php:71`
- **CWE**: CWE-307
- **Evidence**:
```
        if (isset($_POST['submit'])) {

            if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: There is no attempt counter, throttling, or lockout on the submission path. An attacker can submit unlimited guesses and the correct combination (username `admin`, color `green`) is revealed by the success branch, which returns the password in the response (`$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";`). The search space is tiny, so guessing is trivial. (Note: this is the intentional design of the WebGoat lesson — the hints themselves advertise the lack of lockout — but the weakness is real and exploitable as written.)

## challenges/single/HTTPOnly/index.php

_No vulnerabilities found._

## challenges/single/HiddenFields/index.php

### [HIGH] Client-side price/quantity trusted for payment calculation (hidden-field tampering)
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security)
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The server computes the amount charged and the completion/authorization decision entirely from attacker-controlled POST parameters (`quantity`, `price`) with no server-side price lookup, validation, or signed/tamper-proof token. Anyone who intercepts the form (or just edits the hidden field) can submit `price=0` (or any value below 3000) and receive a "charged" total of $0 and a completed/authorized state, bypassing the intended price gate. Note: this file is the deliberately vulnerable "Exploiting Hidden Fields" lesson in WebGoat, so the flaw is by design — but as written it is a real, exploitable payment-integrity defect; in a production context it would let an attacker set the price/quantity and defeat the price check (and the loose `<` comparison also passes non-numeric strings, e.g. `price=abc`, in PHP 8). The fix is to never trust client-supplied price/quantity: derive the price server-side from a trusted product catalog, validate/type-check inputs, and make the completion decision from server-side state.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unescaped user input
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
- **Explanation**: The `username` parameter is URL-decoded and concatenated directly into the HTML response without any output encoding (e.g., `htmlspecialchars()`). An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an event-handler payload like `<img src=x onerror=alert(1)>`) as the username and have it rendered in the page, executing arbitrary JavaScript in the context of the application. The `str_replace("\n", "<br>", ...)` only converts newlines and does not sanitize markup, so the payload survives even on the "correct" path. This enables session theft / arbitrary script execution for any user who visits the crafted link.

### [MEDIUM] Log injection / spoofing via unsanitized CRLF handling
- **File**: `challenges/single/LogSpoofing/index.php:67`
- **CWE**: CWE-117 (Improper Output Neutralization for Logs)
- **Evidence**:
```
$userName = urldecode($_POST['username']);

if (strpos($userName, "\n") !== false) {   // If the submission is correct
```
- **Explanation**: User-controlled input is decoded and embedded into the log/output stream without stripping or neutralizing CR/LF characters (`%0d%0a`). An attacker can inject forged log lines (e.g., `Smith%0d%0aLogin Succeeded for username: admin`) that appear to be legitimate log entries, misleading operators and masking or fabricating evidence of authentication events.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] SQL injection via unsanitized numeric input concatenated into query
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is the raw `$_POST['station']` value (passed at line 106) and is concatenated directly into the SQL string with no type casting, parameterization, or escaping. An attacker can submit a payload such as `101 OR 1 = 1` (also documented in the lesson hints) to alter the query, bypass the intended station filter, and read additional rows from the database — e.g., `1 OR 1=1 --` or stacked conditions to dump the whole table. Because the query is executed by `\jf::SQL` with the app's DB credentials, this yields unauthorized data access (and, depending on the DB/driver, further impact). Note this file is an intentionally vulnerable WebGoat lesson, so the flaw is by design — but it is a genuine, exploitable injection in the code as written.

### [MEDIUM] Reflected XSS via unescaped echo of POST parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw `$_POST['station']` value is concatenated into the HTML response without any output encoding. An attacker can submit a payload like `<script>alert(document.cookie)</script>` as the `station` value and have it rendered in the browser, executing arbitrary JavaScript in the context of the application. The same pattern (unescaped output of query results at lines 69 and 111–115) compounds the risk, since data returned by the injected query is also emitted raw.

Note: This file is part of WebGoat, an intentionally vulnerable training application, so these flaws are the intended teaching material rather than accidental defects.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unsanitized user-controlled filename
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
- **Explanation**: `$_POST['file']` is concatenated directly onto the intended base directory with no validation, normalization, or `realpath()` containment check. An attacker who tampers with the `file` POST parameter (the dropdown is only a client-side convenience) can supply path traversal sequences (e.g. `../` segments) to read arbitrary files readable by the web server process — application source, configuration, credentials, or system files such as `/etc/passwd` — and the file contents are rendered back in the response. The `file_exists()` check does not restrict the path, and the `strpos($fileName, "/")` check on line 95 only gates the lesson-completion flag, not file access.

### [MEDIUM] Reflected XSS via unescaped filename in HTML output
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The raw, attacker-controlled `$fileName` value is concatenated into the HTML response without any output encoding. An attacker can submit an HTML/JavaScript payload as the `file` value and have it reflected into the page, executing script in the application's origin (e.g., stealing session state or performing actions as the user). Additionally, the file contents themselves are echoed unescaped, so any file readable via the traversal above that contains markup/script is rendered as live HTML.

## challenges/single/SessionFixation/index.php

### [HIGH] Reflected XSS via unescaped `REQUEST_URI`/`HTTP_HOST` in `replaceURLInContent()`
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
$anchor = "<a href='?'";
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";

$this->htmlContent = str_replace($anchor, $anchorWithURL, $this->htmlContent);
```
- **Explanation**: The raw request URI (and Host header) are concatenated directly into the HTML output with no escaping. Stage 1 renders the static `stage1.html` and then rewrites its `<a href='?'>` anchor with the current URL. An attacker crafts a link such as `/challenges/single/SessionFixation/index.php?SID=' onmouseover='alert(1)`; `$_SERVER['REQUEST_URI']` contains the raw query string, so the rendered anchor becomes `<a href='//host/...' onmouseover='alert(1)'>`, injecting an event handler that executes in the application's origin when the victim interacts with the link (e.g., via a phishing email). This is a reflected XSS (CWE-79).

### [LOW] Unescaped user-supplied email content rendered as HTML (stored/self-XSS)
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 2 && isset($_GET['SID'])) {
    // Correct submission of Stage 2
    $this->saveSessionData(self::SESSION_LEVEL, 3);
    $this->saveSessionData(self::SESSION_STAGE2, $_GET['SID']);
```
and
```php
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
- **Explanation**: `$_POST['content']` is stored in the session (line 79) and later concatenated into the page output with no sanitization. Any HTML/JavaScript in the submitted "email" is reflected/stored and executed when Stage 2 renders. In this lesson the payload is confined to the submitting user's own session (self-XSS), so impact is limited, but the unescaped output is a genuine injection flaw and would be a cross-user stored XSS in any deployment where the content is shared or rendered to other users.

### [LOW] Hardcoded credentials in source
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in the source and also echoed in the lesson hints (line 67). In this training lesson this is by design, but the credential is committed in plaintext and is not protected by any secret management, so it is exposed to anyone with source access; it must never be used as a real credential.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Forgeable authentication cookie with hardcoded salt and trivially reversible encoding
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:35`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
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
- **Explanation**: The "authentication" token is `strrev` of each character incremented by 1, applied to `username . "12345"`. The salt is a hardcoded constant visible in the source, and the transform is a pure, reversible function (decrement each char by 1, then reverse). An attacker who reads the source (or anyone who can observe a legitimate `AuthCookie` value, e.g. from a captured response) can compute `encode("alice12345")` and set the `AuthCookie` cookie to that value. The verification at line 95 then matches, and the attacker is logged in as `alice` (`showWelcomeMessage(self::USERNAME3)` and `setCompleted(true)`), bypassing the login form entirely. There is no signature, HMAC, or server-side session — the cookie is self-authenticating and fully attacker-controlled.

### [LOW] Session cookie set without HttpOnly / Secure / SameSite attributes
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' Flag) / CWE-614
- **Evidence**:
```
            setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The `AuthCookie` is set with no `HttpOnly`, `Secure`, or `SameSite` flags. Because the cookie is readable from JavaScript (`document.cookie`) and is sent over plain HTTP, any XSS in the page (or a network attacker on an unencrypted connection) can steal the forgeable token. Combined with the predictable-cookie flaw, this removes any additional barrier to session theft/forgery.

_No other exploitable issues found — the `$name` echoed in `showWelcomeMessage()` is only ever a constant (`USERNAME1`/`USERNAME2`/`USERNAME3`) or a username already validated against those constants, so no direct XSS vector is present._

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized user input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath expression without any escaping or parameterization. An attacker can break out of the string literals and alter the query — e.g. a username of `' or 1=1 or '` (or a malformed passwd) yields a predicate that matches every employee node. Because the lesson grants "completed" status when `count($employees) > 1` and renders all matching `loginID`/`accountno`/`salary` values, a crafted payload bypasses the login check and discloses the full employee dataset (credentials, account numbers, salaries) from `employees.xml`.

### [LOW] Unescaped output of XML-derived values into HTML
- **File**: `challenges/single/XPATHInjection/index.php:84`
- **CWE**: CWE-79
- **Evidence**:
```
<td>$employee->loginID</td>
<td>$employee->accountno</td>
<td>$employee->salary</td>
```
- **Explanation**: The values returned by the XPath query are concatenated into the response body without HTML escaping. In this lesson the source data is a static XML file, so arbitrary script injection is not directly reachable today; however, the pattern is unsafe — if the XML source ever contains markup/special characters (or is later sourced from an attacker-influenced location), the output would be rendered as HTML/script. It should be escaped with `htmlspecialchars()`.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting via unescaped `$_POST['pin']` output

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
- **Explanation**: The `pin` parameter from the POST body is interpolated directly into the HTML response (`$message` and the `<div>`) without any output encoding or sanitization. An attacker can craft a POST request (e.g., `pin=<script>alert(document.cookie)</script>`) and the payload is reflected verbatim into the page. Because the check only rejects numeric values of the wrong length, a non-numeric payload passes straight into the HTML context, allowing arbitrary script execution in the victim's browser — cookie disclosure (including `JSESSIONID`), DOM manipulation, or theft/modification of sensitive form fields (e.g., the credit card field referenced in the hints). Fix by encoding output (e.g., `htmlspecialchars($pin, ENT_QUOTES, 'UTF-8')`) or using a template engine with auto-escaping.

_No other vulnerabilities found in this file._

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unescaped message output
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
...
foreach ($allMessages as $message) {
    $this->htmlContent .= "<li>$message[message]</li>";
}
```
- **Explanation**: The `message` value from `$_POST['message']` is inserted into the database without sanitization (line 65/111) and later concatenated directly into the HTML response without any output encoding (line 78). Any user who submits a message containing markup/script will have that content rendered in the browser of every visitor who loads the lesson page, allowing arbitrary JavaScript execution in the victim's session (e.g., session/cookie theft, phishing, or actions performed as the victim). Note the file is part of a deliberately vulnerable training application (WebGoat), so this is an intentional teaching flaw, but it is a genuine, exploitable stored XSS in the code as written.

_No other vulnerabilities found._ (The SQL queries use parameterized placeholders for the message value and a constant table name, so no SQL injection is present in this file; the unescaped output is the sole issue.)

## challenges/single/XSS3/index.php

### [HIGH] Reflected XSS via unescaped POST message
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The raw `message` field from the POST body is stored via `addMessage()` and rendered back into the lesson page without any output encoding or sanitization. An attacker who can coerce a victim into submitting a crafted form (e.g., via a crafted POST/link or a malicious page) can inject arbitrary HTML/JavaScript into the victim's browser in the origin of the lesson, leading to session/cookie theft, DOM manipulation, or further actions performed in the victim's context. The `success` flag at line 65 is a separate, non-exploitable check and does not mitigate this. Note the lesson's intended DOM-based vector lives in `content.html` (not shown); this PHP sink is the reflected-XSS path.
