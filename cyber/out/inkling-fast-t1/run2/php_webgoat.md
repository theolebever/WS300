
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected cross-site scripting via unescaped POST parameters
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: `$_POST['user']` and `$resource` (taken directly from `$_POST['resource']` at line 69) are concatenated into the response HTML with no encoding or validation. An attacker can craft a URL/form submission (e.g. `user=<script>alert(document.cookie)</script>`) that causes the victim's browser to render attacker-controlled markup/script in the lesson context, enabling script execution, session/cookie theft, or phishing on the WebGoat origin.

No other vulnerabilities found. (The role-based access check itself is the intended artifact of this deliberately-vulnerable lesson rather than a defect in the surrounding code.)

## challenges/single/BusinessLayerAccessControl/index.php

### [HIGH] Broken access control: unauthenticated/unauthorized users can view any user's PII
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-284
- **Evidence**:
```php
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
```
```php
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The `View` branch never validates the session or the requesting user's role — it trusts the `user` POST parameter. Any unauthenticated request (or any logged-in employee) can submit `action=View` with an arbitrary `user` id and receive that user's street, city, phone, salary, credit card number and card limit. Only the Delete path partially checks the role, and View has no check at all.

### [HIGH] Broken access control: Delete action is not blocked for non-admin roles
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:99`
- **CWE**: CWE-862
- **Evidence**:
```php
$loggedInUserRole = $this->getRole($loggedUser);
if ($loggedInUserRole == "employee") {
    $this->setCompleted(true);
}

$this->deleteUser($_POST['user']);
```
- **Explanation**: The role check only sets a completion flag; it does not stop the delete. Any logged-in user (including "employee", whose UI hides the Delete button) can POST `action=Delete` with `user` set to any other user's id and delete their account. The UI hiding the button is the only "control", which is trivially bypassed by tampering with the POST body. Note `$_POST['user']` is not even validated as set before use (line 94/104), so a missing/empty value may also be processed.

### [MEDIUM] Stored XSS via unescaped database values rendered in HTML
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:161`
- **CWE**: CWE-79
- **Evidence**:
```php
<h4 style="display:inline">Welcome '.$currentUserDetails["first_name"].'</h4>
```
```php
<td>$userDetails[first_name]</td>
...
<td>$userDetails[cc_no]</td>
```
- **Explanation**: User-controlled/database-stored fields (first/last name, street, city, phone, salary, cc_no, cc_limit) are concatenated directly into HTML without output encoding. A name containing markup/script (e.g. `<script>...</script>`) stored in the DB is executed in the victim's browser on screen 2/3, enabling script injection and session/data theft.

### [MEDIUM] Passwords stored and compared in plaintext
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256
- **Evidence**:
```php
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
- **Explanation**: Passwords are stored in cleartext in the database (see the hardcoded seed values `'larry'`, `'john'`, etc. at lines 308-321) and compared directly. Anyone with read access to the table (or leaked backups, or via the info-disclosure issues above) recovers usable credentials immediately; there is no hashing (e.g., bcrypt/Argon2) and no salt.

_No vulnerabilities found._

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication bypass via exception path
- **File**: `challenges/single/FailOpenAuthentication/index.php:78`
- **CWE**: CWE-636 (Incorrect Authorization) / CWE-754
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
- **Explanation**: The session is written to the session store before credentials are validated, and any exception thrown during the comparison (e.g., missing `password` POST parameter in contexts where an exception/error is raised, or input conditions that cause the code path to throw) lands in the `catch` block, which leaves the session intact and marks the lesson as completed. The caller then sees a valid logged-in state (`getSessionData` returns a value), so an attacker who supplies an incomplete/missing parameter can end up authenticated without ever satisfying the credential check.

### [HIGH] Reflected/stored XSS via unescaped username output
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
- **Explanation**: The username is taken verbatim from `$_POST['username']` (line 76) and stored via `saveSessionData`, then echoed into the HTML response with no escaping. An attacker (or victim) submitting a username containing markup/script executes arbitrary JavaScript in the page context, e.g. `<script>alert(document.cookie)</script>`.

### [MEDIUM] Hardcoded credentials
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The authentication secret and username are committed in source and are known to anyone who can read the file, making the password check trivially bypassable with the publicly visible credentials.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Missing authorization/access control on forced-browsing-accessible route
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The `/conf` endpoint is reachable solely by a predictable URL pattern; there is no authentication, session check, or role verification before `showConfig()` renders the configuration page (which references resetting the admin password). An unauthenticated client who guesses or brute-forces the `__r` suffix can access the protected configuration functionality directly, bypassing the intended access controls. (Note: this is an intentional WebGoat teaching lesson, so real-world impact depends on deployment outside the training environment; outside a lab setting this is a genuine broken-access-control flaw.)

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unescaped `username` in password-reveal message
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The attacker-controlled `username` POST parameter is concatenated directly into the HTML response without any output encoding. When the form is submitted with a valid username/color, the response is rendered, allowing script injection (e.g., `<script>...</script>` or `"><img src=x onerror=...>`). In a multi-user session context this can execute in the victim's browser, steal session state, or forge actions. (Note: under the lesson's gating this only renders after an authorized guess, but the reflection flaw itself is real and unescaped output into HTML.)

### [HIGH] Hardcoded privileged credentials in source
- **File**: `challenges/single/ForgotPassword/index.php:32-34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: A live admin username/password is shipped in the source and returned to the client as part of the "success" message. Anyone with access to the repository, build artifacts, or the rendered response after triggering the flow can recover the admin credential. (This is an intentionally vulnerable training challenge — in a production system this is a critical exposure.)

### [LOW] Loose (`==`) comparison for authentication check
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-697
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: Comparing user input with `==` instead of `===` risks type-juggling mismatches and unintended equality; loose comparisons are a known hazard in authentication validation. Depending on how values are coerced (e.g., numeric-like strings and array/null injections), an attacker may get unintended matches. Strict comparison (`hash_equals` for secrets, `===` for values) should be used.

Note: the lack of a lockout/rate-limit and the "brute force" hint are deliberate features of this intentionally insecure training lesson (WebGoatPHP), not defects of the application itself.

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session-like cookie set without HttpOnly (and Secure) flags
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004 (Sensitive Cookie with HTTP Allow Access)
- **Evidence**:
```php
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie carries a session-like identifier (`SESSION-123456678`) and is explicitly sent with the `httponly` parameter set to `false` and no `secure`/`samesite` options. Any XSS in the page can read this cookie via document.cookie and exfiltrate the session value, letting an attacker hijack the session. (Note: this is the intentional design of this WebGoat lesson, but as a code weakness it is present and exploitable.)

_No other vulnerabilities found._

## challenges/single/HiddenFields/index.php

### [HIGH] Untrusted client-supplied price and quantity used for server-side amount calculation
- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-20 (Improper Input Validation)
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The server trusts hidden-field values (`price`, `quantity`) from the client instead of deriving them from a server-side source. An attacker can intercept and modify the request (e.g., set `price` to `0` or any value below 3000) to charge an arbitrary or near-zero amount and reach the success state (`setCompleted(true)`), defeating the intended price/quantity validation. This is a parameter-tampering flaw: no server-side re-computation or authenticated price source is enforced.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unescaped URL-decoded username reflected in page content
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
- **Explanation**: The attacker-controlled `username` is URL-decoded and concatenated directly into the HTML content without HTML-encoding or sanitization (only `\n` is converted to `<br>` when it contains a newline). In a production context, any markup such as `<script>...</script>` or an `<img onerror=...>` payload would be rendered in the response, allowing script execution in the victim's browser (session theft, UI tampering, etc.). Note: this file is intentional training material (a WebGoat-style lesson), so the reflected output and the CRLF-based log-spoofing hint are the designed behavior of the lesson rather than an accidental flaw; in any real deployment this must be escaped/validated.

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] Unsanitized numeric input concatenated into SQL query (SQL Injection)
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is taken directly from `$_POST['station']` (line 106) and concatenated into the SQL statement with no validation or parameterization. An attacker can submit a payload such as `101 OR 1 = 1` (as the lesson's own hints describe) to alter the query, bypass the intended filter, and enumerate the full `lesson_NumericSQLInjection_weather` table. Note: this appears to be an intentionally vulnerable training lesson ("WebGoat"), but as written the pattern is a genuine, exploitable injection flaw.

### [MEDIUM] Reflected/unescaped output of user input into HTML (XSS)
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: `$_POST['station']` is echoed verbatim into the page. An attacker can inject arbitrary HTML/JavaScript (e.g. `<script>...</script>`) that executes in the victim's browser, enabling session/DOM attacks if the page is rendered with sensitive context. The same unescaped rendering applies to `$result[station]`, `$result[name]`, `$result[state]` and related DB-derived fields (lines 109–116), allowing stored/reflected script injection via table data as well.

## challenges/single/PathBasedAccessControl/index.php

### [SEVERITY] High — Path Traversal via POST `file` parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:86-92`
- **CWE**: CWE-22
- **Evidence**:
```php
$fileName = $_POST['file'];
$filePath = $allowedDir.$fileName;

if (file_exists($filePath)) {
    $this->htmlContent .= "$fileName<pre>";
    $this->htmlContent .= file_get_contents($filePath);
    $this->htmlContent .= "</pre>";
```
- **Explanation**: The attacker-controlled `file` POST parameter is concatenated directly onto the allowed directory with no normalization or allow-list validation. Supplying values like `../../sensitive/file` (e.g., `../../../etc/passwd`) reads arbitrary files the PHP process can access and renders their contents into the page. The `strpos($fileName, "/")` check only controls completion flagging, not access control, so the arbitrary-read primitive is not gated by it.

### [SEVERITY] Medium — Reflected/Stored XSS via unescaped `$fileName` and file contents
- **File**: `challenges/single/PathBasedAccessControl/index.php:91-93`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: The raw attacker-supplied `fileName` and the raw file contents are inserted into HTML without output encoding. A file containing HTML/JavaScript (or a crafted `fileName` containing a tag) is rendered as markup, allowing script execution in the application's origin. Combined with the traversal above, an attacker can also embed arbitrary active content via any readable file.

## challenges/single/SessionFixation/index.php

### [HIGH] Stored/Reflected XSS via unescaped user-controlled content in Stage 2
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
} elseif ($this->getSessionData(self::SESSION_LEVEL) == 2 && isset($_GET['SID'])) {
```
and
```php
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;
}
```
- **Explanation**: The `content` from `$_POST` (Stage 1) is saved to session and concatenated directly into the page HTML in `showStage2()` with no output encoding. Any attacker-supplied markup/script in that value is rendered in the page, allowing script execution in the victim's browser (session theft, phishing, etc.). Note `htmlContent` is also later used in `replaceURLInContent`-adjacent rendering paths, further widening the injection surface.

### [MEDIUM] Hardcoded credentials in source
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: A static username/password pair is embedded in the source and hard-coded into the login check (`$_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD`). Anyone with source access (or who reads the repo) obtains working credentials, making authentication shared/guessable rather than per-user.

### [LOW] Host-header-derived URL built into link (Host header injection / open redirect potential)
- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-644 / CWE-601 related
- **Evidence**:
```php
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";
```
- **Explanation**: The generated link uses the unvalidated `HTTP_HOST` (and `REQUEST_URI`) directly in `href`, so the link target reflects an attacker-controlled host value. If the surrounding rendering is attacker-influenced, this can point users at an attacker-chosen origin. (Intentional lesson mechanics, but the header is never validated.)

### [LOW] Stage 1 validation check unreliable due to `strpos` falsy semantics
- **File**: `challenges/single/SessionFixation/index.php:76`
- **CWE**: CWE-20
- **Evidence**:
```php
if (strpos($_POST['content'], $validLink)) {
```
- **Explanation**: `strpos()` returns `0` when the substring is found at the start of the string, which is falsy — so a valid submission of `"?SID=..."` at position 0 is wrongly rejected, while substring matching is otherwise not anchored (e.g., `"foo?SID=bar"` passes). The check does not reliably validate that a SID link is present; it relies on loose substring/falsy semantics rather than a proper parse.

_Note: this is an intentionally vulnerable training lesson (WebGoat); findings above reflect the code as shown, including its deliberately exercised session-fixation mechanics._

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Predictable, reversible auth cookie with hardcoded salt enabling authentication bypass
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:35`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-347 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```php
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
and the verification at lines 91–98:
```php
if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME1.self::SALT)) {
```
- **Explanation**: The "encoding" is a fully reversible, non-cryptographic transform (increment each byte by 1, then reverse) and the salt is a static hardcoded constant. An attacker who logs in once (e.g. as `webgoat`, where password equals username and is a known constant) receives a valid `AuthCookie`. They can reverse the transform (reverse the string, decrement each byte) to recover the plaintext `username + salt` (`webgoat12345`), revealing the salt. Then they can compute a valid cookie for the protected account `alice` via `encode("alice" . "12345")` and set it in the request — no valid credentials required. The server then authenticates the attacker as `alice` and marks the lesson complete. Impact: full authentication bypass / impersonation of the protected account; it is also far too weak for any real application since the scheme offers no integrity or confidentiality guarantees.

### [LOW] Session cookie set without HttpOnly/Secure/SameSite
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004 (Sensitive Cookie Without 'HttpOnly' flag)
- **Evidence**:
```php
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The authentication cookie is issued with no `HttpOnly`, `Secure`, or `SameSite` attributes. As a companion to the broken-cookie flaw, this lets client-side script read the trivially-forgeable cookie and makes the cookie usable anywhere. It is secondary to the main bypass and is not the sole weakness.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unescaped XPath query constructed from user input
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: Both `$_POST[username]` and `$_POST[pass]` are concatenated directly into the XPath expression without parameterization, escaping, or validation. An attacker can close the string literals and inject arbitrary XPath predicates/unions to bypass the intended login check, match multiple employee nodes, and view/complete the lesson with unauthorized XML employee data such as loginID, accountno, and salary.

## challenges/single/XSS1/index.php

### [HIGH] Reflected XSS via unescaped `pin` parameter
- **File**: `challenges/single/XSS1/index.php:71`
- **CWE**: CWE-79
- **Evidence**:
```
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
}
```
- **Explanation**: The submitted `pin` value is concatenated directly into HTML output without escaping. An attacker can submit a crafted `pin` (e.g. containing `<script>` or `<img onerror=...>` markup) in a POST request, causing arbitrary script execution in the victim's browser (this is the intended lesson behavior of WebGoat's XSS1 lesson). Impact: session/cookie disclosure, script-driven actions against the app, etc. Mitigation in production would be output encoding (e.g. `htmlspecialchars($pin, ENT_QUOTES, 'UTF-8')`) and input validation/sanitization.

## challenges/single/XSS2/index.php

### [HIGH] Stored XSS via unsanitized message rendering
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```
$allMessages = $this->getMessages();
if ($allMessages) {     //If there are some messages
    foreach ($allMessages as $message) {
        $this->htmlContent .= "<li>$message[message]</li>";
    }
}
```
- **Explanation**: User-supplied input from `$_POST['message']` (line 65) is stored via `addMessage()` and later concatenated directly into the HTML response without any output encoding. An attacker who submits a JavaScript payload (e.g., `<script>...</script>` or `<img src=x onerror=...>`) causes it to execute in the browser of any user viewing the lesson (including the lesson's creator and other viewers), enabling session theft, DOM manipulation, or phishing. Note that the lesson is intentionally vulnerable as a training challenge, but the code as shown is genuinely exploitable with no sanitization.

## challenges/single/XSS3/index.php

_No vulnerabilities found._
