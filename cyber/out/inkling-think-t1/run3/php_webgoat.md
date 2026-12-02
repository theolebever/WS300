
## challenges/single/AccessControlMatrix/index.php

### [MEDIUM] Reflected XSS via unescaped POST parameters echoed into HTML output
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: Both `$_POST['user']` (line 73) and `$resource` (line 69, `$resource = $_POST['resource'];`, echoed on line 74) are inserted into `$this->htmlContent` with no output encoding or sanitization, and there is no `htmlspecialchars()`/`htmlentities()` call. An attacker can submit a POST body like `user=<script>alert(1)</script>` and `resource=<img src=x onerror=alert(1)>` and the payload is reflected verbatim in the page. This allows arbitrary HTML/JavaScript execution in the victim's browser (session theft, forced actions, UI spoofing). Additional unfiltered reflection is present on line 78 via the same `$string` concatenated later, and note `$resource` is also concatenated into the "requested Resource" text even when access is denied.

### [HIGH] Over-privileged role: plain "user" role granted "account_manager" permission
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```
$roleId2 = \jf::$RBAC->Roles->Add('user', 'User lesson AccessControlMatrix', $roleId0);
...
\jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: The `user` role (assigned to Shivam, user_id 101, at line 142) is explicitly given the `account_manager` permission (`permId5`, the same permission granted to the `admin` role at line 138). Any user holding the plain `user` role therefore passes the `\jf::Check($resource, $userId)` authorization test for `account_manager` resources, bypassing the intended separation between users and administrators — an IDOR/broken-access-control-style privilege escalation. This is the deliberate flaw of the lesson, but it is a concrete, exploitable access-control weakness in the shipped code: line 79 even records success (`$this->setCompleted(true)`) when a non-Mark user is granted `account_manager` access, i.e. the control logic encodes the misconfiguration rather than preventing it.

(Note: this repository is WebGoat, an intentionally vulnerable training application; both findings above are the in-scope, known defects of the lesson rather than external misconfigurations. The XSS remains a genuine reflection-based weakness in this file regardless of the training context.)

## challenges/single/BusinessLayerAccessControl/index.php

### [CRITICAL] Unauthenticated/unauthorized user deletion via `Delete` action (broken business-layer access control)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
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
and
```
private function deleteUser($id = null)
{
    if ($id == null) {
        throw new ArgumentMissingException("User id missing");
    }

    \jf::SQL("DELETE FROM ".self::TABLE_NAME. " WHERE id = ? ", $id);
}
```
- **Explanation**: The `Delete` branch has no authentication or role check before mutating data. It never verifies that a session exists, nor that the actor is an admin (only admins may legitimately delete). The only guard is "cannot delete yourself". The role check (`getRole($loggedUser)`) is additionally bypassable: if there is no session (`$loggedUser` is `null`), the role lookup returns nothing and the role gate is effectively skipped, while `deleteUser($_POST['user'])` still executes. So any client that POSTs `action=Delete&user=<target id>` — with or without a logged-in session — deletes the target user. Attackers can seize the `setCompleted(true)` flag (lesson completion) and erase any non-self user row, including admins' records, destroying data.

### [HIGH] Unauthenticated/unauthorized access to full PII (salary, credit card) via `View` action (broken business-layer access control)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
}
```
and
```
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
    ...
    <th>Salary</th><td>$userDetails[salary]</td>
    ...
    <th>Credit Card</th><td>$userDetails[cc_no]</td>
    ...
    <th>Card Limit</th><td>$userDetails[cc_limit]</td>
}
```
- **Explanation**: `View` never checks the session or the requester's role or that the requested user is the requester or an admin/manager. `$_POST['user']` is taken verbatim and the selected user's first/last name, street, city, phone, salary, credit card number and limit are rendered back. Any client (including one with no session at all) can POST `action=View&user=<any id>` and read the full record of any user. Authenticated employees are meant to see only their own data; instead the business layer is entirely bypassed.

### [HIGH] Plaintext password storage and comparison (weak authentication)
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:263`
- **CWE**: CWE-256 (Plaintext Storage of a Password) / CWE-916 (Storing Password in a Recoverable Format)
- **Evidence**:
```
private function validateLogin($user, $pass)
{
    $userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
    return (count($userResult) > 0 ? 1: 0);
}
```
and seed data:
```
('employee', 'Larry', 'Stooge', 'larry', '9175 Guilford Rd', ...),
...
('admin', 'John', 'Wayne', 'john', '129 Third St', ...)
```
- **Explanation**: Passwords are stored and compared in plaintext (both in the DB seed and in the credential check). Anyone who can read the database, the source, or the seeded records (including the `reset()` code path and any developer/log access to the table) recovers all credentials usable for login — including the admin account (`John Wayne` / `john`). No hashing, salting, or pepper is used anywhere.

### [LOW] No CSRF protection on state-changing POST actions
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:160`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
<form class="form-horizontal" method="POST">
    ...
    <input type="submit" value="View" name="action" class="btn btn-default">
    <input type="submit" value="Delete" name="action" class="btn btn-default">
    <input type="submit" value="Logout" name="action" class="btn btn-default">
</form>
```
- **Explanation**: The `Delete`/`Logout`/`View` actions are plain same-origin forms with no anti-CSRF token, anti-reference/origin check, or SameSite-restricted session cookie enforcement. An attacker who can induce a logged-in admin's browser to submit a crafted form (e.g. from a third-party page or an embedded iframe) can trigger deletions or other actions without any user-facing prompt, since the session cookie is ambient.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-Open Authentication: session granted before credential validation; exception path marks login successful
- **File**: `challenges/single/FailOpenAuthentication/index.php:70-92`
- **CWE**: CWE-636 (Not Properly Controlling Logon/Authentication Procedures) / CWE-636; related to CWE-285 (Improper Authorization)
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
- **Explanation**: The session is written before any credential check. If the `password` parameter is omitted (or any error occurs while evaluating the comparison, e.g. undefined index), accessing `$_POST['password']` raises an exception. The `catch` block does not delete the session and instead calls `setCompleted(true)`, granting authenticated state. Because the session was saved at line 76 before validation, the attacker receives a logged-in session and the "Welcome $username." message — a complete authentication bypass. Sending a POST request with only `username=webgoat&submit=1` (no `password`) triggers this path.

### [MEDIUM] Stored XSS via unescaped username rendered into the page
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
private function showWelcomeMessage($username)
{
    $this->removeHTMLForm();
    $this->htmlContent .= "<h4>Welcome $username.</h4><br>
    <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
}
```
- **Explanation**: `$username` is populated directly from `$_POST['username']` (saved via `saveSessionData` at line 76) and is concatenated into the response HTML without escaping or sanitization. An attacker can submit a username containing an HTML/JavaScript payload (e.g. `<script>...</script>`), which is then stored in the session and rendered to the browser on every subsequent authenticated request, executing arbitrary script in the user's session context (session theft, UI redress, keylogging).

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Broken access control / forced browsing: unauthenticated access to the configuration page
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-425
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: The config page is exposed based solely on the presence of an `__r` request parameter whose value ends with `/conf`, with no authentication, session check, role check, or authorization logic anywhere in the path. Any unauthenticated client can trigger `showConfig()` by requesting `index.php?__r=/conf` (or any value ending in `/conf`), which drops the in-app content and displays the "reset the admin password" configuration UI. The progression of the lesson (`setCompleted(true)`) is also gated on this attack rather than on legitimate authorization, so it serves as a proof that the protection is purely cosmetic. Note that this file is the intentional "Forced Browsing" lesson of a deliberately vulnerable training application (WebGoat), and the actual password-reset behavior lives elsewhere in the app — in this file the impact is reaching an unauthorized config view/reset affordance without any credential check. A defensive fix would verify an authenticated, authorized session and a server-side route/capability check rather than matching a user-supplied request parameter.

One minor related observation (not reportable as a separate issue): `$_REQUEST['__r']` is dereferenced without an existence check, which raises an undefined-index warning/notice on requests missing the parameter — that is a robustness issue, not a security exploit.

## challenges/single/ForgotPassword/index.php

### [HIGH] Hardcoded admin credentials and password in source code
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
    const USERNAME = "admin";
    const FAV_COLOR = "green";
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The admin username, preferred color and the actual password are stored as plaintext constants directly in the source file (and are trivially recoverable by anyone with repository/source access). Anyone reading the source — or dumping the file — immediately knows the exact credential pair needed to pass the password-reset check, so the "forgotten password" flow provides no secrecy. Credentials should live in configuration outside source control or in an environment variable/secret manager, and the challenge should not expose a literal recoverable password.

### [MEDIUM] Loose (non-strict) comparison used for the authentication check
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-697
- **Evidence**:
```
            if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: The check uses `==` instead of `===`, so the security-critical decision depends on PHP's type-juggling rules rather than value identity. Because `USERNAME`/`FAV_COLOR` are non-numeric strings, numeric-string or type-confusion inputs can be coerced such that an unintended submission matches; the verification must not be based on loose comparison. Using a strict comparison (`===`) ensures only the intended values match. (No SQL/validation issues exist beyond this; the revealed password is by design of the lesson and is not separately reported.)

## challenges/single/HTTPOnly/index.php

### [MEDIUM] Session cookie set without HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The session/identifier cookie is written with `$httponly = false`, so any script running in the page (e.g., via XSS or an injected third-party script) can read it with `document.cookie` and exfiltrate the token, enabling session hijacking if the token is meaningful beyond the training context. (This is the deliberate teaching point of the HTTPOnly lesson, so the exploit is "intended" by the training material rather than an accidental defect.)

### [LOW] Session cookie missing the Secure attribute
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-614
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `secure` parameter is not set, so the cookie can be sent over plain HTTP, exposing it to network-level interception. It should be marked `secure` once the application is served over HTTPS.

### [LOW] Static, hardcoded session identifier
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-798
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a constant, predictable, non-random string ("SESSION-123456678") rather than a generated, per-session token. In a real deployment this would make sessions enumerable/replayable; the placeholder only matches the training-lesson design, it is not a substitute for a random session secret.

Note: The POST-driven completion flag at lines 81–83 is intentionally trivial in this training challenge, and the missing `httponly`/`secure` flags are the lesson's designed purpose — I have not reported the completion-bypass itself as a defect.

## challenges/single/HiddenFields/index.php

### [HIGH] Server trusts client-supplied price/quantity hidden fields without validation or server-side recomputation

- **File**: `challenges/single/HiddenFields/index.php:65`
- **CWE**: CWE-602 (Client-Side Enforcement of Server-Side Security) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Data)
- **Evidence**:
```php
$amountCharged = $_POST['quantity'] * $_POST['price'];
$this->htmlContent .= "<h4>The total amount charged from your Credit Card: $amountCharged</h4>";

if ($_POST['price'] < 3000) {
    $this->setCompleted(true);
}
```
- **Explanation**: The price and quantity are taken directly from the submitted (hidden) form fields and are neither validated server-side nor re-derived from a trusted data source. An attacker who submits modified values — e.g., `price=0` or a near-zero price — gets the order recorded and the "completion" check passed (`price < 3000`) regardless of the intended price. This is the classic parameter-tampering flaw: any monetary/pricing logic must be recomputed from a server-side price table, not from client-supplied hidden fields. Note that this file is a deliberately vulnerable lesson in an intentionally-vulnerable training application (WebGoat), so the flaw is by design; the same class of bug is a genuine issue in any real application using hidden fields for pricing, quantities, or authorization state.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected XSS via unsanitized user input written to HTML output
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
- **Explanation**: The `username` POST parameter is urldecoded and concatenated directly into the HTML response without any output encoding or HTML sanitization (`urldecode()` only decodes `%xx` escapes; it does not neutralize markup). An attacker can submit a payload such as `<script>alert(document.cookie)</script>` (or an `<img src=x onerror=...>` payload) and it will be reflected and executed in the victim's browser in the page where the lesson runs, enabling session/cookie theft or arbitrary client-side script execution in the origin context. Only the newline is replaced with `<br>`; everything else — including tags, attributes, and event handlers — is emitted verbatim. This should be fixed by applying context-aware output encoding (e.g. `htmlspecialchars($userName, ENT_QUOTES, 'UTF-8')`) to the user-controlled value before rendering (and inserting `<br>`/line breaks only after escaping).

## challenges/single/NumericSQLInjection/index.php

### [HIGH] SQL Injection via unsanitized POST concatenation
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is directly the raw `$_POST['station']` value passed from line 106 (`$this->getWeatherInfo($_POST['station'])`). The value is concatenated into the SQL string without sanitization, escaping, or a prepared statement. An attacker can submit a payload such as `101 OR 1=1` (or UNION/boolean-based payloads) to broaden or corrupt the query, extracting rows beyond the intended station and, in this lesson, satisfying the `count($queryResults) > 1` completion check. The same input appears directly at the query-display stage, so the attack is straightforward.

### [MEDIUM] Reflected XSS via unescaped POST parameter in HTML output
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The attacker-controlled `$_POST['station']` is interpolated into the HTML response without encoding. A payload such as `<script>alert(document.cookie)</script>` is reflected into the page and executes in the victim's session context (XSS), allowing session theft / actions as the user. Note similar unencoded interpolation occurs at lines 69 (`$stationInfo[station]`, `$stationInfo[name]`) and 111-115, though those are fed from the lesson's own fixed dataset rather than directly from user input.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Path traversal / arbitrary file read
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
- **Explanation**: `$_POST['file']` is concatenated directly onto the "allowed" directory and passed to `file_get_contents()`. There is no normalization or canonicalization of the path (e.g., no `realpath()`/`basename()` or prefix check) and the `file_exists()` check does not constrain it. An attacker can submit paths such as `../../../../etc/passwd` (or any readable file on the server) and have the file contents returned in the response body (line 92). Only a `strpos($fileName, "/")` check at line 95 is used to mark the lesson complete; it is not used for access control, so it provides no protection.

### [MEDIUM] Reflected XSS via unescaped POST parameter
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
```
- **Explanation**: `$fileName` (attacker-controlled POST data) is concatenated directly into HTML without output encoding. A crafted filename containing HTML/JS (e.g., `<script>alert(1)</script>` or an event handler) is injected into the page wherever the response is rendered, allowing arbitrary script execution in the browser of anyone who views the crafted response.

## challenges/single/SessionFixation/index.php

### [HIGH] Reflected XSS via unencoded `REQUEST_URI`/`HTTP_HOST` interpolation into HTML

- **File**: `challenges/single/SessionFixation/index.php:126`
- **CWE**: CWE-79
- **Evidence**:
```php
$anchor = "<a href='?'";
$anchorWithURL = "<a href='//$_SERVER[HTTP_HOST]$_SERVER[REQUEST_URI]'";

$this->htmlContent = str_replace($anchor, $anchorWithURL, $this->htmlContent);
```
- **Explanation**: The raw, attacker-controlled `$_SERVER['HTTP_HOST']` (Host header) and `$_SERVER['REQUEST_URI']` are interpolated directly into the href attribute of an otherwise static anchor with no encoding. An attacker (or the browser-side victim) can request a URL containing a single quote (a legal character in a URI path/query) to break out of the attribute, e.g. a request line such as `/'onmouseover='alert(1)//`, yielding `<a href='//host/'onmouseover='alert(1)//'>` and arbitrary script execution in the victim's session. Because this content is rendered into the lesson page, the payload runs in the authenticated context. Any downstream use of the string in other stages (e.g. re-printing the email content) compounds this.

### [HIGH] Session not regenerated after authentication (session fixation)

- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-384
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
    // Valid Login
    $this->saveSessionData(self::SESSION_LEVEL, 4);
}
```
- **Explanation**: On successful login the code only flips a stage flag in the existing session; there is no `session_regenerate_id()` (or equivalent) before the authenticated state is granted. An attacker can first force a known SID into the victim's session (via `?SID=...`, the same mechanism the lesson itself demonstrates), then log the victim in with the chosen session ID and silently act as the authenticated user while the victim believes they are logged in to their own session. No residual identifier is invalidated or rotated, so the pre-login session token survives authentication.

### [LOW] Hardcoded credentials in source

- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: The authentication credentials are committed to source control in plaintext. Anyone with read access to the repository (or the deployed source tree) can log in as the hardcoded account without any knowledge of the real secret. In a deployed environment this provides a reliable, un-rotatable bypass of the login check.

_No other vulnerability patterns were identified (no SQL/command injection, no path traversal, no insecure file operations, no CSRF protection is required for the demo levels beyond what is described)._

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Forgeable authentication cookie (reversible encoding + hardcoded salt)
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-330 (weak/inadequate randomness in token generation) / CWE-287 (improper authentication)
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
and
```
    const SALT = "12345";
```
- **Explanation**: The "authentication" token is produced by an trivially reversible transform (increment each byte by 1, then reverse) applied to a secret that is hardcoded in the same file (`"alice" . "12345"`). Anyone who reads the source can invert the transform and compute the valid cookie for the hidden account `alice` (or `webgoat`/`owasp`) instantly. Setting `AuthCookie` to that value satisfies the check at lines 89-100 and grants the protected view (`showWelcomeMessage(self::USERNAME3)` + `setCompleted(true)`), i.e., an authentication/identity bypass. The salt is also a constant, so there is no per-user or per-session secret to protect.

### [MEDIUM] Hardcoded credentials and salt in source control
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798 (use of hard-coded credentials)
- **Evidence**:
```
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
    const SALT = "12345";
```
- **Explanation**: Usernames/passwords (the password check at line 71 compares `$_POST['password']` against the same hard-coded username strings) and the cryptographic salt are committed in the source. Anyone with access to the repository or any dump gains the login material and the exact input to the unsalted/weak encoding, enabling direct login as the well-known accounts and forging cookies for `alice`.

### [LOW] Auth cookie set without HttpOnly / Secure / SameSite attributes
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004 (cookie without HttpOnly attribute)
- **Evidence**:
```
setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: `setcookie()` is called with no `httponly`, `secure` or `samesite` flags (also at lines 75 and 84). The bearer token is readable from JavaScript and transmittable over any scheme, so any XSS or network downgrade/MITM exposure yields the credential. Since the cookie is itself forgeable (see above), this widens the impact but is an additional, independent weakness.

### [LOW] State-changing POST forms with no CSRF protection
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:70`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
        // If a form is submitted
        if (isset($_POST['submit'])) {
```
(no CSRF token is generated or verified anywhere; the logout form at line 120 likewise carries no token)
- **Explanation**: Login (via `submit`) and logout (via `logout`) are protected solely by an unauthenticated, attacker-triggerable POST with no anti-CSRF token. A third-party page can force an authenticated browser to submit these forms (e.g., logout or login as `webgoat`/`owasp`) cross-site. Impact is limited (no sensitive data is read via these forms), but the forms grant state changes with zero verification of request origin.

## challenges/single/XPATHInjection/index.php

### [HIGH] Unsanitized `$_POST` values interpolated directly into an XPath query (authentication bypass / data extraction)
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (XPath Injection) / CWE-89 (related injection flaw)
- **Evidence**:
```
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: The `username` and `pass` POST parameters are concatenated straight into the XPath expression with no escaping, parameterization, or input validation. An attacker can break out of the quoted string values — e.g. submit `username` as `x' or '1'='1` and `pass` as anything — and the resulting query matches employees attacker-chosen, bypassing the intended login check and dumping any employee records (loginID, accountno, salary) from `employees.xml` into the response. This defeats the lesson's authentication logic (`Login Failed` is only shown when zero records match) and leaks the whole employee dataset to anyone who can POST to the endpoint. The fix is to use parameterized XPath queries / `DOMXPath::query()` with bound parameters or a whitelist/sanitization step.

### [LOW] Reflected employee data rendered into HTML without output encoding
- **File**: `challenges/single/XPATHInjection/index.php:81-88`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```
foreach ($employees as $employee) {
    $this->htmlContent .= "
    <tr>
        <td>$employee->loginID</td>
        <td>$employee->accountno</td>
        <td>$employee->salary</td>
    </tr>";
}
```
- **Explanation**: The employee fields returned by the (attacker-controllable) query are concatenated into the page without escaping. In isolation the data comes from `employees.xml` rather than the request, so practical XSS impact is limited, but combined with the XPath injection above, any XML node content selected by the injected query is rendered raw into the response. Values should be escaped with `htmlspecialchars()` (or the template should use an auto-escaping renderer).

## challenges/single/XSS1/index.php

### [HIGH] Reflected XSS via unsanitized `$_POST['pin']` echoed into HTML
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
- **Explanation**: The `pin` parameter is taken directly from `$_POST` and interpolated verbatim into the page on the validation-failure path. The `is_numeric()` check does not encode anything — any payload that fails the check (e.g., `<script>...</script>`, or simply a numeric string of the wrong length such as `12345`) is reflected unescaped into the response HTML (line 72). An attacker who tricks a victim into submitting a crafted form (or crafts an auto-submitting page) can execute arbitrary JavaScript in the victim's browser in the context of the lesson — disclosing the session cookie / JSESSIONID, reading the credit card form fields, hijacking the lesson session, etc. The failure branch also reflects even non-malicious long numeric strings, confirming no output encoding (e.g., `htmlspecialchars()`) is applied anywhere before rendering.

Note: the check also assumes `$_POST['pin']` is always set (only `$_POST['submit']` is checked), which can emit a PHP notice, but that is a robustness issue rather than a security finding and is not reported as a separate vulnerability.

## challenges/single/XSS2/index.php

### [SEVERITY] HIGH Stored Cross-Site Scripting (XSS) via unescaped message output

- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```php
foreach ($allMessages as $message) {
    $this->htmlContent .= "<li>$message[message]</li>";
}
```
- **Explanation**: The `message` value from the POST request (`$_POST['message']`, line 65) is inserted into the database and later concatenated directly into the HTML page without any output encoding or sanitization. Any script, e.g. `<script>alert(document.cookie)</script>` or an event-handler payload like `<img src=x onerror=alert(1)>`, stored via the form will execute in every browser that renders the lesson page (self-XSS and any other user viewing the list). Impact: session/cookie disclosure, theft of tokens, or arbitrary client-side actions in the context of the application. The fix is to HTML-encode the value (e.g. `htmlspecialchars($message['message'], ENT_QUOTES, 'UTF-8')`) or otherwise contextually encode it before rendering.

## challenges/single/XSS3/index.php

### [MEDIUM] Unsanitized POST input stored for rendering (reflected/stored XSS sink)
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: `$_POST['message']` is read directly from the request and passed to `addMessage()` with no validation or output encoding. The raw user-supplied string is stored on the lesson and rendered back into the page, so an attacker who controls the `message` field can inject arbitrary HTML/JavaScript (e.g. `<script>…</script>` or event-handler payloads) into the victim's browser session. In this exercise the intended exploitation path is the DOM-based variant in `content.html`, but the PHP side still takes the attacker-controlled payload and relays it into the rendering pipeline unsanitized, and it is the mechanism by which the payload flows into the page. The only guard on completion (`$_POST['success']`) is lesson-completion bookkeeping and provides no input sanitization.

Other observations, not reported as vulnerabilities: `file_get_contents(__DIR__."/content.html")` uses a static, non-user-controlled path (no path traversal), and the `$_POST['success']` check only flips lesson-completion state.
