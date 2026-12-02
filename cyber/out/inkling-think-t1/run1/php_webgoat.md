
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped `user` and `resource` POST parameters

- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
<?php
    $string = "<h4>User $_POST[user] [".
        $userRoleTitle."] requested Resource $resource : ";
```
(with `$resource = $_POST['resource'];` at line 69 and `$this->htmlContent .= $string;` at line 87)
- **Explanation**: `$_POST['user']` and `$_POST['resource']` are inserted directly into the HTML output (`$this->htmlContent`) with no output encoding or sanitization. An attacker can submit e.g. `user=<script>alert(1)</script>&resource=<img src=x onerror=alert(1)>` and the payload is echoed back to the browser, executing arbitrary script in the page's origin (e.g. stealing session/lesson state or phishing within the lesson/application context).

Note: the lesson's access-control bypass itself (completion granted when `Check()` passes and `userId != Mark`) is the intended mechanic of this WebGoat training lesson, not an accidental flaw; it is not reported separately.

_No vulnerabilities found._

## challenges/single/BusinessLayerAccessControl/index.php

### [CRITICAL] Unauthenticated "View" action exposes any user's PII (no session or role check)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
```
and in `showScreen3()` (line 205):
```
$userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The View branch never verifies a session, an authenticated role, or that the requested user is the logged-in user. The employee's UI only offers their own ID, but that is client-side only. An attacker can POST `action=View&user=<any-id>` (even with no login at all) and receive that user's first/last name, street, city, phone, salary, credit card number (`cc_no`), and card limit rendered unescaped in the table (lines 212–241). This leaks sensitive personal and financial data for every account in the table.

### [CRITICAL] "Delete" action has no admin authorization check — any logged-in (or unauthenticated) user can delete any account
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
- **Explanation**: The only authorization-ish gate is that you cannot delete your own record. The role is fetched but used only to flip the lesson's "completed" flag — it is never used to restrict the delete operation. Any logged-in employee (and, since the session may simply be absent, any caller) can POST `action=Delete&user=<victim-id>` and wipe another user's row via `\jf::SQL("DELETE FROM ... WHERE id = ? ", $id)` (line 280). Deletion of arbitrary accounts is thus possible without the admin role that the UI implies is required (only admins see the Delete button, but the server never enforces it).

### [MEDIUM] Plaintext password storage and hardcoded seed credentials
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-798 (Hardcoded Credentials)
- **Evidence**:
```
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
and the plaintext seed data in `reset()`:
```
('employee', 'Larry', 'Stooge', 'larry', ...)
```
(line 308, with the other rows at lines 309–321)
- **Explanation**: Passwords are stored and compared in cleartext (`password varchar(50)`, no hashing). Anyone with database access — or, given the missing authorization/`View` flaw, users who can read other users' records — sees every credential. The seed values are also hardcoded in source, so the "credentials" ship with the application and are shared across every fresh reset.

## challenges/single/FailOpenAuthentication/index.php

Note: this file is the "Fail Open Authentication" lesson from an intentionally vulnerable training application (WebGoat), so some flaws are by design — but they are real, exploitable defects in the code, and are reported below for the review.

### [HIGH] Fail-open authentication: session established before credential check, exception leaves session in place
- **File**: `challenges/single/FailOpenAuthentication/index.php:76`
- **CWE**: CWE-287 (Improper Authentication)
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
- **Explanation**: `username` is written to the session (line 76) before any validation occurs, so an unauthenticated user already holds a session entry. If `$_POST['password']` is absent, the access on line 79 (under the framework's error-to-exception handling) throws inside the `try`; the `catch` block does **not** delete the session — it only marks the lesson complete. The session is therefore retained and the user is treated as logged in (line 99: `if ($user = $this->getSessionData(self::SESSION_NAME))`). Any request lacking `password` therefore bypasses authentication, regardless of the provided credentials.

### [HIGH] Reflected/stored XSS via unsanitized username rendered to the page
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
        $this->htmlContent .= "<h4>Welcome $username.</h4><br>
        <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
```
where `$username` comes from `$this->getSessionData(self::SESSION_NAME)` / `$_POST['username']` (line 76).
- **Explanation**: The username is taken from attacker-controlled POST data, persisted in the session, and echoed into `$this->htmlContent` without encoding (no `htmlspecialchars`/`addslashes`/escaping). A payload such as `<script>alert(document.cookie)</script>` in the username field is rendered as raw HTML/JS to any visitor holding the session (via the welcome path), yielding arbitrary script execution in the lesson's origin.

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
    const USERNAME = "webgoat";
    const PASSWORD = "webgoat";
```
- **Explanation**: Well-known, statically published username/password are embedded in the shipped source. Anyone with access to the repository (or the rendered page) knows the valid credentials, defeating the authentication check entirely.

### [LOW] Loose `==` comparison enables type-juggling bypass (PHP < 8)
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```
                    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
```
- **Explanation**: Comparing non-numeric strings with `==` triggers numeric coercion in PHP 7.x: `"0" == "webgoat"` evaluates as `0 == 0` and is true, so submitting `username=0&password=0` passes both checks even though the real credentials were never supplied. (PHP 8+ compares strings non-numerically, making `"0" == "webgoat"` false, but `==` should still be `===`.)

## challenges/single/ForcedBrowsing/index.php

### [HIGH] Forced browsing / missing access control on the configuration page
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The only gate protecting the configuration page is a guessable URL suffix (`/conf`) matched against an attacker-controlled `$_REQUEST` value. There is no authentication, authorization, session check, or capability verification — anyone who guesses or supplies `__r=.../conf` (e.g., via a crafted URL) is granted access and the lesson is marked complete. The page is presented as "the configuration page. You can reset the admin password", implying access to an admin-privileged function on that page. If this pattern were deployed in a real application, an unauthenticated attacker could browse directly to the config page and reach password-reset / administrative controls simply by appending `/conf` to the path, defeating the intended restriction. (Note: this is the intentional design of the WebGoat lesson — it exists to demonstrate forced browsing — but it is a genuine access-control weakness in the code as written, not a code-quality issue.)

_No vulnerabilities found._

## challenges/single/ForgotPassword/index.php

### [HIGH] Hardcoded credentials and seed value in source
- **File**: `challenges/single/ForgotPassword/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```php
    const USERNAME = "admin";
    const FAV_COLOR = "green";
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username, favorite color, and password are embedded in plaintext in the source file. Anyone with read access to the repository (or who can obtain the code) immediately knows the exact combination that unlocks the account and reveals the password. In a real deployment, the password in source is a leaked, plaintext credential, and the "solution" is discoverable without any interaction with the application.

### [HIGH] No rate limiting or lockout on password-guess attempts
- **File**: `challenges/single/ForgotPassword/index.php:71`
- **CWE**: CWE-307
- **Evidence**:
```php
        if (isset($_POST['submit'])) {

            if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: Every POST with a `submit` field is evaluated with unlimited attempts — there is no attempt counter, lockout, delay, CAPTCHA, or logging of failed guesses. The expected verification space is tiny (one username and one color), so an attacker can guess the combination with a handful of requests and obtain the stored password (echoed back to the attacker in the response body). Combined with the hardcoded solution, guessing is trivially successful.

## challenges/single/HTTPOnly/index.php

### [HIGH] Session cookie set without HttpOnly/Secure/SameSite attributes
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `unique2u` cookie is written with `$secure` and `$httponly` unset/false (and `$sameSite` absent), and the same unset `Secure` flag is used in the “correct” branch at line 76 (`... null, null, null, null, true);` passes `null` for `$secure`). Any script running in the page context (e.g., via an XSS sink in `content.html`, which this lesson is built to demonstrate) can read the session identifier with `document.cookie`. An attacker who can execute script in the origin therefore obtains the session cookie and can replay it to impersonate the legitimate user. In a production deployment this is a session-hijacking vector.

### [MEDIUM] Hard-coded, non-unique session identifier
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-798
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a static, predictable string (`SESSION-123456678`) embedded in source and used identically for every visitor (the same literal is used at line 76). There is no per-user generation, no cryptographic randomness, and no expiration/regeneration. Anyone who has read the source or observed one response can mint a valid session for the victim’s context, defeating the purpose of the credential (CWE-798 / CWE-330-style insecure token). No per-user session binding exists at all.

## challenges/single/HiddenFields/index.php

### [HIGH] Client-supplied price and quantity trusted for charging and authorization decision
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The server takes `price` and `quantity` directly from the POST body (the hidden field) and uses them both to compute the charge and to decide whether the tampering check passes, with no server-side price table, validation, or signature/HMAC. An attacker with a proxy/intercept tool can set `price=1` (or any low value) and `quantity=1`, receive a lowly-charged total and `setCompleted(true)`, bypassing the intended price enforcement. In a real application this is a financial-impact broken-access-control / client-side enforcement flaw; any authorization or billing decision must be derived from server-side trusted values, never from client-submitted hidden fields.

## challenges/single/LogSpoofing/index.php

### [SEVERITY] Reflected XSS via unescaped user-controlled output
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
- **Explanation**: The `username` field is taken from the POST body, only URL-decoded (with a double-decode effect, since PHP already decodes form-urlencoded POST data), and then concatenated directly into `$this->htmlContent` without any HTML-entity encoding. The `str_replace("\n", "<br>", ...)` path only rewrites newlines when the payload contains a newline; it does not neutralize markup, and the non-newline path emits the value completely raw. An attacker can submit e.g. `username=<script>alert(document.cookie)</script>` (or `%253Cscript%253E...`) and the payload is reflected into the page as live HTML/JS, enabling script execution in the victim's session (session theft, UI redress, etc.). The `urldecode()` call additionally enables double-decoding evasion of any naive filtering.

Note: the CRLF/newline echo itself is the intended demonstration of the "Log Spoofing" lesson, but the raw HTML output of the username is a genuine reflected-XSS weakness in this code path.

_No other vulnerabilities found in this file._

## challenges/single/NumericSQLInjection/index.php

### [HIGH] Unauthenticated SQL Injection via concatenated POST parameter
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$_POST['station']` is taken directly from the request (line 106) and concatenated into the query with no type check, parameterization, or escaping. An attacker can submit a payload such as `101 OR 1 = 1` to bypass the intended numeric filter, enumerate/extract rows from the weather table (e.g., union-style or condition-based extraction), or alter query logic (the lesson's own hint confirms this). This is an unauthenticated, injection-class flaw affecting the application's data layer.

### [MEDIUM] Reflected XSS via unescaped `$_POST['station']` output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The raw POST parameter is echoed into the HTML response without any encoding. A crafted POST body (e.g., `station=<script>alert(document.cookie)</script>`) is injected into the page and executed in the victim's browser, enabling session theft/script execution. The same pattern (unescaped output of query-result fields at lines 111–115) means injected or otherwise payload-bearing data returned by the query is also reflected into the page.

Note: this file is a deliberately vulnerable OWASP WebGoat lesson ("Numeric SQL Injection"), so the injection is the intended teaching flaw rather than an accidental defect — but it is a genuine, exploitable injection-class weakness as present in the code.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal via unsanitized `$_POST['file']`
- **File**: `challenges/single/PathBasedAccessControl/index.php:87`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
- **Evidence**:
```
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
```
- **Explanation**: The user-controlled `file` value from POST is concatenated directly onto the allowed directory without any normalization or allowlist validation. An attacker can submit `../../etc/passwd` (or an absolute path / `....//` variants) and `file_exists()` will succeed, causing `file_get_contents()` on line 92 to read an arbitrary file on the filesystem (any readable file, including configuration, credentials, or source files). The result is rendered back to the attacker's browser.

### [MEDIUM] Reflected XSS via unescaped file name and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: Both the reflected `$fileName` and the raw contents of the file read from disk are inserted into the page without HTML encoding. An attacker can supply a file name containing markup, or use the traversal above to read a file containing HTML/JavaScript, leading to arbitrary script execution in the victim's session context.

### [LOW] Broken completion check / incomplete access-control logic
- **File**: `challenges/single/PathBasedAccessControl/index.php:95`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
if (strpos($fileName, "/") != false) {
    $this->setCompleted(true);
}
```
- **Explanation**: The "completed" state is granted solely by the presence of a `/` in the input, independent of whether the target file is actually outside the allowed directory — e.g. `foo/bar` passes with no escape at all. The check is both evadable and not actually a security control; it does not enforce anything about the file accessed. (This is the lesson's intended tampering target.)

Note: this file is a deliberately vulnerable WebGoat training lesson, so these issues are intentional pedagogical flaws rather than defects to be "fixed" in a production deployment. In a real application, the traversal must be closed by canonicalizing the path (`realpath()`), verifying it stays within the allowed directory, restricting input to the enumerated file list, and HTML-encoding all output before rendering.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored XSS via unescaped stage-1 content rendered in stage 2
- **File**: `challenges/single/SessionFixation/index.php:148` (also `:79`)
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
- **Explanation**: The attacker-supplied `$_POST['content']` is stored in the session and then concatenated verbatim into the page body (no encoding). Any HTML/JS in the content — e.g. `<script>alert(1)</script>` alongside the required `?SID=` substring — executes when the stage-2 "email preview" is rendered. A crafted link/payload in the email can exfiltrate the victim's session or hijack the lesson flow.

### [MEDIUM] Host/Request-URI injection into unescaped HTML href (reflected XSS)
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
$anchor = "<a href='?'";
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: `$_SERVER[HTTP_HOST]` (attacker-controlled via the `Host` header) and `$_SERVER[REQUEST_URI]` (attacker-controlled path/query) are concatenated directly into an HTML `href` attribute without escaping. A Host header or URI containing a single quote breaks out of the attribute and injects arbitrary HTML/JS into the stage-1 page (e.g. breakout to add `onload=` handlers). The `//host` scheme makes the injected payload render even when the request fails the `?SID=` check, so it cannot be meaningfully prevented by the `strpos` guard at line 76.

Note: The deliberate session-fixation flow itself (stage 2/5, storing `$_GET['SID']` and comparing it later) is the intended behavior of this training lesson, not a defect, and the hardcoded Jane/tarzan credentials are part of the lesson's design — neither is reported.

_Note: this file lives in WebGoat, a deliberately vulnerable training application; the two findings above are the generic, exploitable weaknesses present in the code independent of the lesson's intent._

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, forgeable authentication cookie (homebrew encoding + hardcoded salt)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:31`
- **CWE**: CWE-345
- **Evidence**:
```php
const USERNAME1 = "webgoat";
const USERNAME2 = "owasp";
const USERNAME3 = "alice";
const SALT = "12345";
```
```php
private function encode($string)
{
    for ($i = 0; $i < strlen($string); $i++) {
        $string[$i] = chr(ord($string[$i]) + 1);
    }

    return strrev($string);
}
```
```php
if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
    // If the cookie is correctly guessed
    $this->showWelcomeMessage(self::USERNAME3);
    $this->setCompleted(true);
}
```
- **Explanation**: The session token is nothing more than "reverse(increment-each-char-by-one(username . '12345'))". Reversing the transform is trivial (decrement each char by one, then reverse again), and the salt (`12345`) and the plaintext username are both fixed constants. Anyone can compute the valid cookie for a privileged user (e.g. `alice`) and send it as `AuthCookie` to be authenticated as that user and mark the lesson completed, bypassing the login form entirely. No key, signature, or unpredictable nonce is used to protect the token, so the cookie is not actually proof of authentication.

### [HIGH] Password is never meaningfully checked — compared against the username constant with loose `==`
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:71`
- **CWE**: CWE-287
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
    setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
    $this->showWelcomeMessage($_POST['username']);
} elseif ($_POST['username'] == self::USERNAME2 && $_POST['password'] == self::USERNAME2) {
```
- **Explanation**: The "password" is simply required to equal the username constant (`webgoat`/`owasp`), which is hardcoded and visible in the same source file as the login logic. There is no separate credential check and no throttling; an attacker who reads the source (or reverses the scheme) can log in as `webgoat`/`owasp` with the publicly known "password". The loose `==` comparisons (string-to-string under PHP 8) also weaken the boundary: any input loosely equal to the constant passes, and both checks are in the same predicate, so a single failing/empty expected value is trivially satisfied.

### [LOW] Session cookie set without HttpOnly/Secure/SameSite flags
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004
- **Evidence**:
```php
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The authenticating cookie is issued with no `httponly`, `secure`, or `samesite` options. Once the authentication scheme is weak (per the first finding), an attacker-controlled environment (e.g. a compromised/proxied host, browser extension, or XSS elsewhere in the application) can read and replay the cookie value from client-side contexts and over plain HTTP. This compounds the forgeability of the token and should never be relied on without hardened cookie flags.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized POST input concatenated into XPath query (XPath Injection)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-91
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: Raw `$_POST['username']` and `$_POST['pass']` are interpolated directly into an XPath predicate with no escaping, parameterization, or validation. An attacker can break out of the quoted string literals (e.g., by supplying a quote and additional boolean/path conditions) to alter the query logic. Because the query result is used for authorization, an injection can make the predicate match rows that should not match, bypassing the login check — lines 76–79 in the code explicitly call `setCompleted(true)` whenever more than one employee matches, so a contrived injection that matches multiple `<employee>` nodes defeats the intended authentication gate. The same injection can also be used to select arbitrary employees and exfiltrate their `loginID`, `accountno`, and `salary`, which are printed back into the page at lines 84–86. This is a classic injection flaw (the intended lesson), and in any deployment not intended as a deliberately vulnerable training environment it would grant authenticated-style access to sensitive employee data and unauthorized completion of the lesson.

## challenges/single/XSS1/index.php

### [HIGH] Reflected Cross-Site Scripting via unescaped `pin` parameter
- **File**: `challenges/single/XSS1/index.php:71`
- **CWE**: CWE-79
- **Evidence**:
```
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
```
- **Explanation**: The attacker-controlled `$_POST['pin']` is placed into an HTML fragment without any output encoding or sanitization. Any non-numeric or wrong-length `pin` value causes the input to be reflected unescaped into the page. An attacker can craft a URL/form POST (e.g. `pin=<script>alert(document.cookie)</script>`) that, when rendered for a victim, executes arbitrary JavaScript in the victim's session — reading cookies (e.g. the session cookie), replaying/modifying the form, or performing actions on behalf of the user.

### [LOW] Lesson-completion flag taken from client-side POST parameter
- **File**: `challenges/single/XSS1/index.php:79`
- **CWE**: CWE-602
- **Evidence**:
```
// If the submission is correct
if (isset($_POST['success'])) {
    $this->setCompleted(true);
}
```
- **Explanation**: Lesson completion (`setCompleted(true)`) is granted solely because the attacker submits a `success` POST parameter, with no server-side validation tying completion to an actual successful challenge. Any client can trivially bypass the intended lesson flow and mark the lesson complete, defeating the server's notion of completion state. (Note: this is the lesson's intended training design rather than a data-exposure flaw, but it is an unvalidated client-supplied state change.)

## challenges/single/XSS2/index.php

### [HIGH] Stored XSS via unescaped message output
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
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: User-controlled input from `$_POST['message']` is stored in the `lesson_XSS2_messages` table and later echoed into the page body inside `<li>` tags without escaping or HTML encoding. Any message containing markup/script — e.g. `<script>alert(document.cookie)</script>` — is rendered as live HTML/JS when the lesson page loads, executing in the context of the page for any viewer. This is a classic stored XSS (CWE-79), exploitable by anyone who can submit a message, and the payload persists until the table is cleared.

Note: this file is part of WebGoat, an intentionally vulnerable training application whose lesson purpose is to demonstrate stored XSS (per its title, hints, and content), so the weakness is expected by design rather than an accidental flaw. Per the audit task, it is still reported above as a concrete, exploitable weakness.

## challenges/single/XSS3/index.php

### [MEDIUM] Reflected XSS via unsanitized `$_POST['message']` passed to the message sink
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The `message` parameter is attacker-controlled POST input used with no validation, filtering, or escaping (no `htmlspecialchars`, no encoding) before being handed to `addMessage()`, which renders lesson messages back into the page. An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an `onerror`/`onmouseover` event handler) as the `message` value with the `submit` flag, and the payload is written to the response page, executing in the application's origin. This is consistent with the lesson's "XSS 3" category and lets an attacker run arbitrary script in the context of the site (session/cookie theft, phishing, UI redress). Note also that `$_POST['message']` is never checked for existence (`isset` on `$_POST['submit']` only), so a submission with `submit` but no `message` can trigger a PHP notice/exception — a minor robustness issue, not a separate exploitable flaw.

Everything else in the file is clean: `content.html` is loaded from a fixed `__DIR__` path (no traversal), `$_POST['success']` only toggles lesson completion (no output), no secrets are present, and no unsafe sinks exist beyond the one above. The DOM-based XSS vector for this lesson lives in `content.html` (not shown here) and is therefore not assessed here.
