
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST parameters in output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
...
$this->htmlContent .= $string;
```
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are interpolated directly into the HTML response without any output encoding (e.g., `htmlspecialchars`). A user can submit values such as `<script>alert(1)</script>` as `user` or `resource`, and the payload is rendered verbatim in the lesson page, executing in the browser of anyone who loads the reflected response/link. This allows arbitrary script execution in the context of the application.

_Note: `$userRoleTitle` is derived from server-side RBAC role data (not directly attacker-controlled), so the exploitable injection vectors are the `user` and `resource` parameters._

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
- **Explanation**: The server never verifies that the actor has an admin role before deleting. The role check (`$loggedInUserRole == "employee"`) only sets the lesson completion flag; the deletion proceeds for any authenticated role (employee, manager) and for any `user` value supplied in the POST body, including the admin account. An attacker simply submits `action=Delete` with another user's id and deletes any record.

### [HIGH] Broken access control: any logged-in user can view other users' PII (salary, credit card)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-639 / CWE-862 (Improper Authorization)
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
- **Explanation**: The View action reads `$_POST['user']` and renders that user's salary, credit card number, limit, and contact details with no authorization check. An employee (or manager) can tamper the form/POST and view any other user's sensitive PII even though the UI only offers their own record.

### [MEDIUM] Plaintext password storage and comparison
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 / CWE-312 (Cleartext Storage of Credentials)
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Passwords are stored and compared in plaintext in the database (see also the hardcoded plaintext values in `reset()`, e.g. `'larry'`, `'john'`). Anyone with database access can read all credentials; also enables trivial credential recovery/reuse.

### [LOW] Unvalidated/unsanitized output of user-controlled/DB fields into HTML
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:161`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```php
<h4 style="display:inline">Welcome '.$currentUserDetails["first_name"].'</h4>
```
- **Explanation**: DB-sourced fields (e.g. `first_name`, and in `showScreen3` `street`, `city`, `phone`, `cc_no`) are concatenated directly into the response without output encoding. If any stored value contains HTML/JS, it is rendered unescaped. In the shipped lesson data the values are benign, but the sink is unsanitized.

_Note: the file is an intentionally vulnerable WebGoat lesson; the above is a faithful report of its flaws, per the review request._

## challenges/single/FailOpenAuthentication/index.php

Note: this is WebGoat's intentionally-vulnerable lesson code (a security training target). The issues below are the designed lesson flaws, reported as requested.

### [HIGH] Fail-open authentication via exception-triggered login success
- **File**: `challenges/single/FailOpenAuthentication/index.php:78`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions) / CWE-287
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
- **Explanation**: The session is saved (line 76) before credentials are validated. If the `password` parameter is omitted, `$_POST['password']` is uninitialized; under error-to-exception conversion this throws an exception, which is caught by the generic `catch` block. The catch neither deletes the session nor marks login as failed — it only calls `setCompleted(true)`. The attacker therefore gains a logged-in session (and completion) without valid credentials by simply submitting the form with `username` present and `password` absent.

### [HIGH] Stored/reflected XSS in welcome message
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79
- **Evidence**:
```
private function showWelcomeMessage($username)
{
    $this->removeHTMLForm();
    $this->htmlContent .= "<h4>Welcome $username.</h4><br>
    <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
}
```
- **Explanation**: `$username` comes from `$_POST['username']` (saved in the session at line 76) and is concatenated directly into HTML output without escaping or sanitization. A username containing markup (e.g. `<script>...</script>` or `<img onerror=...>`) is reflected into the page, executing attacker-controlled script in the victim's session.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: Credentials are baked into source and shipped to everyone who can read the file, providing no real authentication value; any deployment of this code shares a universally known username/password pair. (Expected/intentional in the training context.)

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Forced browsing / unauthenticated access control bypass via request-path regex
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Authorization is determined solely by matching the literal suffix `/conf` in the `__r` request parameter. Any unauthenticated user who guesses or crafts the URL (e.g. `?__r=/conf`) is treated as authorized: the lesson is marked completed and the configuration page content is exposed without any authentication, authorization, or capability check. The path-based check provides no real access control — there is no server-side identity or role verification — so the intended protected configuration surface is reachable by anyone who knows the pattern. (Note: this file is an intentionally vulnerable WebGoat training challenge; the weakness is the lesson's designed exercise rather than a production defect. Also, `$_REQUEST['__r']` is read without checking it is set, which can emit warnings and is sloppy input handling.)

## challenges/single/ForgotPassword/index.php

### [MEDIUM] Hardcoded plaintext credentials in source
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: A real-looking password is stored in plaintext in version-controlled source code (and echoed to the browser once the gate passes). Anyone with access to the repository or the deployed codebase can read the credential directly, bypassing the intended challenge entirely.

### [MEDIUM] Unrestricted brute force — no lockout, throttling, or attempt limiting
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-307
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: The username/color check is evaluated on every POST with no rate limiting, lockout, or delay. An attacker can script unlimited attempts against the single-guess secret (`admin` / `green`) offline of any throttling, which is the lesson's stated weakness; in any real deployment this would allow online guessing of the password-reset gate and eventual disclosure of the password.

### [LOW] Loose type-juggling comparison of secret inputs
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-697
- **Evidence**:
```
if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: `==` is used on secret-bearing inputs instead of `===`. Under PHP 7-style comparison semantics, non-numeric strings are cast to numbers for comparison (e.g., numeric-ish/falsy strings such as `"0"` can compare equal to non-numeric strings like `"green"`), so a different submitted value may match the expected secret and trip the gate without knowing the literal value. The strict `===` operator should be used; the code also interpolates `$_POST['username']` into HTML output without escaping, which would be an injection vector if the gate could be bypassed with attacker-controlled data.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without HttpOnly flag (readable via JavaScript)
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Attribute)
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `unique2u` cookie is written with the HttpOnly flag explicitly set to `false` (no `Secure` flag either), so any script executing in the page's origin — e.g., via an XSS payload or a compromised third-party script — can read the cookie value with `document.cookie`. In a real deployment this would let an attacker exfiltrate the session token and hijack the session; here it is the lesson's intentional teaching mechanism, but the missing protection is a genuine weakness of the code as written. (Note the same value is later re-written with `true` at line 76, so the insecure path is the default first-set cookie.)

_Note: No other exploitable flaws (injection, XSS, insecure deserialization, hardcoded credentials beyond the lesson's own demo value) are present in this file._

## challenges/single/HiddenFields/index.php

### [MEDIUM] Client-supplied hidden field `price` trusted for payment calculation
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-639 (Authorization Bypass Through Client-Side Data / CWE-602)
- **Evidence**:
```
$amountCharged = $_POST['quantity'] * $_POST['price'];
...
if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price (and quantity) are taken from client-controlled POST data with no server-side validation, so a user can tamper with the hidden field to set an arbitrary low price/amount and bypass the intended check. In the context of this challenge this is the intentional lesson (parameter tampering), but as real code it is a broken trust boundary: the server must derive price from a trusted source, never from client input.

_No other exploitable vulnerabilities found._

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unsanitized username echoed into HTML content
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
- **Explanation**: The submitted username is decoded and concatenated directly into the page's HTML content without any HTML escaping (and with only `\n` replaced by `<br>`, which still leaves all other markup intact). An attacker who submits a username containing attacker-controlled tags/script (e.g., `<img src=x onerror=alert(1)>`) gets arbitrary HTML/JavaScript rendered in the context of the lesson page. This allows reflected XSS — cookie/session theft, phishing, or actions performed as the user viewing the page — and also defeats the lesson's intent of demonstrating safe log handling.

Note: the lesson's purpose is to demonstrate log spoofing (the CR/LF injection), but the output sink itself is unsafe and is reported here as an XSS flaw independent of that pedagogical intent.

_No additional vulnerabilities found beyond this sink._

## challenges/single/NumericSQLInjection/index.php

### [HIGH] Unsanitized numeric input concatenated into SQL query (SQL Injection)
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
and the caller:
```
$queryResults = $this->getWeatherInfo($_POST['station']);
```
- **Explanation**: `$_POST['station']` is interpolated directly into the SQL string without any validation or parameterization. An attacker can submit an arbitrary payload (e.g. `101 OR 1=1`) to execute attacker-controlled SQL, bypassing the intended station filter and reading additional rows (or, depending on DB privileges, influencing writes/errors). This is the lesson's intended flaw and is directly exploitable by any unauthenticated user.

### [MEDIUM] Reflected XSS via unescaped output of request input and query results
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
and:
```
$this->htmlContent .= "
<tr>
    <td>$result[station]</td>
    ...
```
- **Explanation**: The raw `$_POST['station']` value and database-returned fields are concatenated into HTML without escaping. An attacker can inject script/HTML via the `station` parameter (and via any stored data), leading to reflected/stored XSS when the page is rendered.

## challenges/single/PathBasedAccessControl/index.php

### [SEVERITY] HIGH Path traversal via unvalidated file parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:86-92`
- **CWE**: CWE-22
- **Evidence**:
```php
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: The POST-supplied `file` value is concatenated directly onto `$allowedDir` with no normalization or allowlist check. An attacker can submit values such as `../../etc/passwd` (or the absolute path on platforms allowing it) to read arbitrary files readable by the web process and have their contents rendered into the page. The hint even advertises "outside allowed directory" access.

### [SEVERITY] MEDIUM Reflected XSS via unescaped output of filename and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91-93`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: Both the attacker-controlled `$fileName` and the contents of the file (which are arbitrary attacker-influenced data via traversal, or any HTML/JS in an included file) are concatenated into HTML without encoding. Payload like `<script>...</script>` in the submitted filename or file contents executes in the page context, allowing session/cookie theft or actions performed under the victim's identity.

### [SEVERITY] LOW Questionable completion/control logic
- **File**: `challenges/single/PathBasedAccessControl/index.php:95-97`
- **CWE**: CWE-863
- **Evidence**:
```php
if (strpos($fileName, "/") != false) {
    $this->setCompleted(true);
}
```
- **Explanation**: The "access control" success criterion is a naive substring check for `/`, not an actual authorization decision. This confirms the check is a UI/lesson gate, not a security control — it neither restricts file access nor performs any meaningful authorization (contrast with any real deployment where this pattern would fail open).

## challenges/single/SessionFixation/index.php

### [HIGH] Unauthenticated-to-authenticated flow without session regeneration / client-chosen SID
- **File**: `challenges/single/SessionFixation/index.php:83`
- **CWE**: CWE-384
- **Evidence**:
```
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 2 && isset($_GET['SID'])) {
    // Correct submission of Stage 2
    $this->saveSessionData(self::SESSION_LEVEL, 3);
    $this->saveSessionData(self::SESSION_STAGE2, $_GET['SID']);
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 3 && isset($_POST['stage3'])) {
    // Submission of Stage 3
    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
        // Valid Login
        $this->saveSessionData(self::SESSION_LEVEL, 4);
    } else {
        $this->addErrorMessage("Invalid Login credentials");
    }
}
```
- **Explanation**: A client-supplied `SID` is accepted and retained, and the credential-check path advances to the authenticated/stage-4 state without regenerating/invalidating any session identifier. This is the session-fixation pattern: an attacker who controls the pre-login session/SID can use that same identifier after the victim authenticates, giving the attacker a usable authenticated session.

### [HIGH] Stored/reflected HTML injection in stage 2 output
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
- **Explanation**: `$emailContent` originates from `$_POST['content']` in stage 1/2 handling and is concatenated into the response HTML without escaping or sanitization. A user/attacker can submit markup/script and have it rendered back to the browser, enabling XSS in the lesson/browser context.

### [MEDIUM] Hard-coded authentication credentials in source
- **File**: `challenges/single/SessionFixation/index.php:35`
- **CWE**: CWE-798
- **Evidence**:
```
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: The credential pair used to grant the authenticated state is committed directly in source and also appears in the lesson hints. Anyone with source/repository access can reuse those credentials; in a non-training context this is directly exploitable authentication bypass/credential reuse.

### [LOW] Untrusted server variables reflected into HTML
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `HTTP_HOST` and `REQUEST_URI` are inserted into an HTML attribute string without escaping. Those values are attacker-influenced through the request, so malformed/quote-bearing values can break out of the attribute or inject markup into the generated link.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, forgeable authentication cookie (no integrity protection)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:31-35`
- **CWE**: CWE-345
- **Evidence**:
```
const SALT = "12345";
...
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
...
private function encode($string)
{
    for ($i = 0; $i < strlen($string); $i++) {
        $string[$i] = chr(ord($string[$i]) + 1);
    }
    return strrev($string);
}
```
- **Explanation**: The auth cookie is a reversible, trivially forgeable token: the username and a hardcoded salt ("12345", shipped in source) are each incremented by one and reversed. Any attacker can read `encode()`, compute `$this->encode("alice"."12345")` (or even just decode an existing valid cookie), and submit the `AuthCookie` value directly. The server then trusts it at lines 91-97 and grants authenticated/completed-lesson access as `alice` — a privilege/identity bypass with no secret or signature.

### [MEDIUM] Reflected XSS via unsanitized username in welcome message
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:119`
- **CWE**: CWE-79
- **Evidence**:
```
public function showWelcomeMessage($name)
{
    $this->removeHTMLForm();
    $this->htmlContent .= "<h4>Welcome $name! You have been logged in.</h4><br>
```
- **Explanation**: `$_POST['username']` is reflected into the response without any HTML escaping or Content-Security-Policy defense. A crafted form submission (e.g. `username=<script>...</script>` for an account whose username matches) causes arbitrary script execution in the victim's browser, enabling session theft/CSRF-style actions against the lesson context. Note the POST-path check requires `username == USERNAME1/2` (and matching password) to reach this branch, so exploitation is easiest via the cookie-forgery path, where the attacker controls the displayed identity.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized POST input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `$_POST['username']` and `$_POST['pass']` values are interpolated directly into the XPath expression without any sanitization or parameterization. An attacker can break out of the string literal (e.g., `' or '1'='1` or a crafted predicate) to alter the query logic, enumerate arbitrary employee records from `employees.xml`, and bypass the intended login check — which is the lesson's intended bypass and a genuine injection flaw in the code as written. Impact: unauthorized disclosure of employee data (loginID, account numbers, salaries) and defeat of the authentication check.

## challenges/single/XSS1/index.php

### [HIGH] Reflected XSS via unescaped `pin` output
- **File**: `challenges/single/XSS1/index.php:68`
- **CWE**: CWE-79
- **Evidence**:
```php
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The submitted `pin` is concatenated into HTML/JavaScript context without output encoding or sanitization. An attacker can submit a non-numeric payload such as `'<script>alert(1)</script>'`, which will be reflected unescaped in the response and executed in the victim's browser, enabling cookie/session disclosure or access to page data depending on context.

## challenges/single/XSS2/index.php

### [HIGH] Stored Cross-Site Scripting via unsanitized message rendering
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
...
$allMessages = $this->getMessages();
if ($allMessages) {
    foreach ($allMessages as $message) {
        $this->htmlContent .= "<li>$message[message]</li>";
    }
}
```
- **Explanation**: User-supplied `message` is inserted into the database (via parameterized query, so SQL injection is avoided) but later concatenated directly into the HTML response without output encoding or escaping. An attacker who submits e.g. `<script>alert(document.cookie)</script>` will have it stored and rendered in the page for any visitor viewing the message list, achieving stored XSS (session theft, script execution in the victim's browser). Note: this appears to be an intentional, deliberately vulnerable WebGoat lesson designed to teach stored XSS (the lesson title itself is "XSS 2 (Stored)"); the "vulnerability" is the intended teaching artifact rather than an accidental flaw in a production application.

## challenges/single/XSS3/index.php

_No vulnerabilities found._
