
## challenges/single/AccessControlMatrix/index.php

### [HIGH] Reflected XSS via unescaped POST input concatenated into lesson HTML
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```php
$string = "<h4>User $_POST[user] [".
    $userRoleTitle."] requested Resource $resource : ";
```
```php
$resource = $_POST['resource'];
```
- **Explanation**: Both `$_POST['user']` (line 68/73) and `$_POST['resource']` (line 69, line 73-74) are concatenated directly into `$this->htmlContent` without any output encoding (e.g., `htmlspecialchars`) or sanitization, and later emitted into the response. An attacker crafting a POST with a payload such as `<script>...</script>` (or an `<img onerror=...>` tag) as the `user` or `resource` value achieves arbitrary script execution in the context of the application origin — e.g., session/cookie theft, phishing, or actions as the victim. `$userRoleTitle` (line 71) is also printed unescaped, although its data comes from the RBAC table and is not directly POST-controllable.

_Note: this is a deliberately vulnerable training codebase (WebGoat) for teaching access-control pitfalls; the access-control flaws themselves are the intended lesson content and are not reported here. The XSS path exists in the lesson's own output-construction logic._

## challenges/single/BusinessLayerAccessControl/index.php

### [CRITICAL] Unauthenticated access to arbitrary user personal data via "View" action
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:87`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
} elseif ($_POST['action'] == "View") {
    $this->showScreen3();
    return true;
```
```
private function showScreen3()
{
    $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: The "View" branch never checks that the request is authenticated or that the caller is allowed to see the requested user. By POSTing `action=View&user=<id>` (with no session at all), an attacker retrieves any record's full PII rendered by `showScreen3()` — street, city, phone, salary, and credit card number/limit. The role-based filtering of the user `<select>` in the UI (employees only see themselves) is purely cosmetic and is not enforced server-side.

### [CRITICAL] Authorization bypass on user deletion (any logged-in user — and no-session attackers — can delete any user)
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
- **Explanation**: The "Delete" button is only rendered to admins, but the server never verifies the caller's role before deleting. The employee-role check only sets the lesson-completion flag; it does not block the destructive operation. An employee (or anyone, since the branch is not guarded by a session check) can POST `action=Delete&user=<id>` and permanently delete any other account. If no session exists, `getSessionData()` returns an empty value, `getRole($loggedUser)` yields an empty result (`$result[0]['role']` on an empty set — a notice/error), but `deleteUser($_POST['user'])` still executes, giving unauthenticated account deletion.

### [HIGH] Credentials stored and compared in plaintext
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:265`
- **CWE**: CWE-256 (Plaintext Storage of Password) / CWE-522 (Insufficiently Protected Credentials)
- **Evidence**:
```
$userResult = \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE id = ? and password = ?", $user, $pass);
```
```
('admin', 'John', 'Wayne', 'john', ...)
```
- **Explanation**: Passwords are inserted as unhashed strings (`password varchar(50)`, e.g. `'larry'`, `'john'`) and validated by direct SQL string comparison. Anyone with read access to the table (or a leaked dump) recovers all credentials, which can be replayed to log in as admin/manager/employee. There is no salted/hashed password check anywhere in the login flow.

### [MEDIUM] No CSRF protection on state-changing actions
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:160`
- **CWE**: CWE-352 (Cross-Site Request Forgery)
- **Evidence**:
```
<form class="form-horizontal" method="POST">
```
(used for View / Delete / Logout, with no token field or SameSite handling)
- **Explanation**: The forms that perform "Delete" and other actions carry no anti-CSRF token or origin check, and the server trusts whatever `action`/`user` fields arrive in the POST. A cross-site attacker (e.g. an embedded auto-submitting form) can trigger a victim's browser to delete a user or view data on their behalf. Combined with the missing server-side role check (see above), this makes cross-site deletion trivially exploitable.

### [LOW] Hardcoded seed credentials for privileged accounts
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:320`
- **CWE**: CWE-798 (Hardcoded Credentials)
- **Evidence**:
```
('admin', 'John', 'Wayne', 'john', '129 Third St',
```
- **Explanation**: The reset/seed routine hardcodes the admin password (`'john'`) alongside the other test accounts. In any real deployment this is a baked-in, publicly visible privileged credential; the admin account can be logged into without knowing the secret, defeating the role-based UI separation entirely.

## challenges/single/FailOpenAuthentication/index.php

### [HIGH] Fail-open authentication bypass via unhandled exception path
- **File**: `challenges/single/FailOpenAuthentication/index.php:79`
- **CWE**: CWE-636 (Incorrect Privilege Assignment) / CWE-391 (Uncontrolled Throw)
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_NAME, $_POST['username']);

try {
    if ($_POST['username'] == self::USERNAME && $_POST['password'] == self::PASSWORD) {
        // Login successful using valid credentials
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
- **Explanation**: The username is stored in the session (line 76) *before* credential validation, and the validation itself is wrapped in a try/catch. If the `password` parameter is omitted (or any exception is thrown while evaluating the condition), the catch block does not delete the session — it merely marks the lesson complete. The session saved on line 76 therefore persists, and the subsequent `getSessionData()` check at line 99 treats the attacker as logged in. The attacker only needs to submit a POST with `username=webgoat` and no `password` field, bypassing the credential check entirely and obtaining authenticated access.

### [HIGH] Stored/reflected XSS via unescaped session username
- **File**: `challenges/single/FailOpenAuthentication/index.php:121`
- **CWE**: CWE-79 (Improper Neutralization of Input During Web Page Generation)
- **Evidence**:
```php
$this->htmlContent .= "<h4>Welcome $username.</h4><br>
          <form method='POST'><input type='submit' name='logout' value='Logout' class='btn btn-default'></form>";
```
- **Explanation**: `$_POST['username']` is saved to the session unchecked (line 76) and later echoed into the response HTML without any escaping, concatenated straight into the template (`welcome $username`). An attacker submits a POST with a `username` containing an HTML/JS payload (e.g., `<script>...</script>`); once the session exists, the payload is rendered on every page load in the victim's (or attacker's) browser, executing arbitrary script — capable of session/token theft or actions in the origin's context.

### [LOW] Hardcoded credentials in source
- **File**: `challenges/single/FailOpenAuthentication/index.php:31`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```php
const USERNAME = "webgoat";
const PASSWORD = "webgoat";
```
- **Explanation**: The authentication username and password are compiled into the source as constants, so anyone with access to the file (version control, deployed sources, distributed training package) knows the valid credentials. This makes the authentication check (line 79) trivially bypassable by anyone who reads the code, with no protection against credential disclosure.

## challenges/single/ForcedBrowsing/index.php

### [MEDIUM] Forced browsing: config page served without any authorization control
- **File**: `challenges/single/ForcedBrowsing/index.php:64`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```php
if (preg_match("#/conf$#", $_REQUEST['__r'])) {
    $this->setCompleted(true);
    $this->showConfig();
}
```
- **Explanation**: Access to the configuration page is gated solely by a pattern match on a client-supplied `__r` request parameter (`#/conf$#`). There is no authentication, role check, CSRF protection, or server-side authorization for the page, so any unauthenticated requester who supplies a matching `__r` value (e.g. `?__r=/conf`) is granted the config content. As written this mirrors the lesson's intended "guessable URL" weakness — there is no real access restriction protecting the resource, so the configuration page is reachable by anyone who knows or guesses the URL pattern. (Note: in this specific file `showConfig()` only emits a static `<h4>` string rather than real config data; if this same pattern is reused with real secrets or administrative actions, the missing authorization becomes directly exploitable.)

## challenges/single/ForgotPassword/index.php

### [HIGH] Reflected XSS via unencoded `username` output in the password-reset message
- **File**: `challenges/single/ForgotPassword/index.php:81`
- **CWE**: CWE-79
- **Evidence**:
```php
$message = "<br><h4>Dear $_POST[username], your password is ".self::PASSWORD." </h4>";
$this->htmlContent .= $message;
```
- **Explanation**: The user-supplied `username` value is interpolated directly into the HTML lesson content (`$this->htmlContent`) with no HTML escaping or sanitization. Because the `username` and `color` fields are attacker-controlled and the keyspace is tiny (admin username plus a small set of guessable colors, per the lesson's own hints), an attacker can submit `username = <script>...</script>` together with a guessed correct color (e.g., `green`), pass the check, and have arbitrary JavaScript/HTML rendered in the application's origin. This enables session/cookie theft and further script execution in the app.

### [MEDIUM] Hardcoded credential in source code
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-259
- **Evidence**:
```php
const USERNAME = "admin";
const FAV_COLOR = "green";
const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The sensitive credential (`PASSWORD`, and the `admin` username) is committed in cleartext in source and is returned to any successful submission. Anyone with access to the repository, deployment artifacts, or the file can read the password and reuse it against the protected system. Credentials must come from a secret store/environment configuration, never from source.

### [MEDIUM] No rate limiting / lockout on the password-recovery check
- **File**: `challenges/single/ForgotPassword/index.php:73`
- **CWE**: CWE-307
- **Evidence**:
```php
if ($_POST['username'] == self::USERNAME && $_POST['color'] == self::FAV_COLOR) {
```
- **Explanation**: The check is executed on every POST with no throttling, attempt counter, or lockout. The acceptable combination is a fixed username and a small color set (the lesson hints state "brute force your way"), so the correct answer can be recovered by automated enumeration of a handful of values, after which the attacker receives the real password in the response.

_No other issues found; the failed-check path also avoids disclosing which part of the combination was wrong, and the loose `==` comparisons are not a standalone auth bypass here._

## challenges/single/HTTPOnly/index.php

### [HIGH] Session cookie set without HttpOnly flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1003
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The `unique2u` cookie is emitted with the HttpOnly flag explicitly disabled (`false`). Any script running on the page (e.g., via an XSS payload) can read it through `document.cookie` and exfiltrate the session identifier. Note this is the training app's deliberately insecure baseline — the lesson teaches the user to flip it to `true` — but as written the code ships a session cookie readable by page JavaScript, which in a real deployment would let an XSS attacker steal the session and ride it.

### [MEDIUM] Session cookie set without the Secure flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: No `Secure` flag is passed, so the cookie is transmitted over plaintext HTTP as well as HTTPS. On any non-TLS path (or if the app is deployed without HTTPS enforcement), the session identifier is exposed to network observers/eavesdroppers and can be replayed by an attacker.

### [MEDIUM] Hardcoded, predictable session identifier
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-330
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The cookie value is a fixed, guessable string (`SESSION-123456678`) identical for every user and every visit. If this value were used as a session or challenge token, an attacker could trivially predict or fixate it rather than obtaining a legitimate identifier, defeating the purpose of a random session credential.

## challenges/single/HiddenFields/index.php

Note: this file is part of an intentionally vulnerable training app ("WebGoat"-style lesson, with hints telling the learner to tamper with the hidden field). The flaw below is real and exploitable as written, but it is the designed behavior of the lesson rather than an accidental bug.

### [MEDIUM] Server trusts client-supplied price/quantity hidden fields (parameter tampering)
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
- **Explanation**: Price and quantity arrive purely from the POST body (a hidden HTML field), with no server-side validation, signature, or lookup of the authoritative price. An attacker can set `price=0` (or any value < 3000) in the POST request and the code will compute a near-zero total and grant the lesson/discount. No sanitization is needed because output is numeric-only, but the authoritative value is never enforced — the classic "hidden fields must not be trusted" flaw. In a real payment/checkout flow this would be a direct financial bypass; here it is the deliberate exploit target of the challenge. Intended fix (per the app's secure-coding mode) is to derive price/amount server-side or from a tamper-proof store and validate it before use.

No other injection, XSS, or authentication flaws are present in the shown code; `file_get_contents` uses a fixed `__DIR__` path, and the echoed value is a numeric expression, not raw user input.

## challenges/single/LogSpoofing/index.php

### [HIGH] Reflected Cross-Site Scripting via unescaped username output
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
- **Explanation**: The submitted username is decoded (`urldecode`) and appended directly to the page HTML with no output encoding or sanitization (only newlines are converted to `<br>` when the flag is triggered). An attacker can submit `<script>alert(document.cookie)</script>` (with or without a newline) and it is echoed verbatim into the rendered page, executing in the context of the application. This enables session/cookie theft, phishing, or further actions on behalf of an authenticated user. The newline-to-`<br>` substitution does not neutralize HTML/JS payloads, so the completion check does not protect the output either.

_No vulnerabilities found._

## challenges/single/NumericSQLInjection/index.php

### [CRITICAL] Unsanitized numeric input concatenated into SQL query (SQL Injection)
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```php
return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: `$id` is `$_POST['station']` (passed from line 106) with no validation or parameter binding. An attacker submits e.g. `101 OR 1=1` (or a UNION SELECT) and the backend executes attacker-controlled SQL, returning arbitrary rows / data from the database. The hints in the lesson itself confirm the intended attack. This bypasses the intended "numeric" input filter completely.

### [HIGH] Reflected XSS via unescaped POST parameter echoed into HTML
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "<div class='alert alert-warning'>
    SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: `$_POST['station']` is concatenated raw into the page body with no HTML escaping. A submitted value containing `<script>` / event-handler markup is rendered as live markup, executing arbitrary JavaScript in the victim's session. The echoed query is the first thing rendered on any POST.

### [MEDIUM] Unescaped query results rendered into HTML
- **File**: `challenges/single/NumericSQLInjection/index.php:111-115`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->htmlContent .= "
<tr>
    <td>$result[station]</td>
    <td>$result[name]</td>
    ...
```
- **Explanation**: Result fields are interpolated without escaping. Combined with the SQL injection above, an attacker can use a UNION/injection payload to make the query return attacker-controlled strings (e.g. `<script>...</script>` in the `name` column), which are then rendered verbatim as HTML — turning the injection into script execution rather than passive data disclosure.

## challenges/single/PathBasedAccessControl/index.php

### [HIGH] Arbitrary file read via path traversal in POST-controlled filename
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
- **Explanation**: `file` is taken directly from POST and concatenated onto the allowed directory without any validation, canonicalization (e.g., `realpath()`), or allow-list check. An attacker can submit a value like `../../etc/passwd` or an absolute path and `file_get_contents()` will happily read and render the contents of any readable file on the server (source code, credentials, config, etc.), which the application then echoes into the page. The `strpos($fileName, "/")` check at line 95 is only used for the completion flag and does not restrict access — it actually rewards the traversal attempt.

### [LOW] Unescaped reflected filename and file contents (HTML/script injection)
- **File**: `challenges/single/PathBasedAccessControl/index.php:91`
- **CWE**: CWE-79
- **Evidence**:
```
$this->htmlContent .= "$fileName<pre>";
$this->htmlContent .= file_get_contents($filePath);
$this->htmlContent .= "</pre>";
```
- **Explanation**: Both the attacker-controlled filename and the raw contents of the file read are inserted into `$this->htmlContent` with no output encoding. Any HTML/JavaScript in the read file (or in the filename value) is rendered as live markup in the response, allowing script injection in the context of the application. This compounds the traversal flaw, since an attacker can read server-side files (including markup/scripts) and have them rendered unescaped in the browser.

## challenges/single/SessionFixation/index.php

### [HIGH] Unescaped user-controlled HTML rendered (XSS)
- **File**: `challenges/single/SessionFixation/index.php:148`
- **CWE**: CWE-79
- **Evidence**:
```php
$this->saveSessionData(self::SESSION_STAGE1, $_POST['content']); // line 79
...
private function showStage2($emailContent)
{
    $this->htmlContent .= file_get_contents(__DIR__."/stage2.html");
    $this->htmlContent .= $emailContent;   // line 148 — rendered without sanitizing/escaping
}
```
- **Explanation**: Arbitrary POST content is stored in the session and later concatenated into the response HTML without any escaping or validation. Any markup or script submitted as `content` is reflected unescaped into the page, allowing an attacker to inject HTML/JavaScript into the rendered page. In the rendered page, a script in this content executes in the victim's session/origin — full client-side script execution (session theft, phishing, DOM manipulation).

### [HIGH] Session not regenerated on login (session fixation)
- **File**: `challenges/single/SessionFixation/index.php:89`
- **CWE**: CWE-384
- **Evidence**:
```php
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
- **Explanation**: On successful authentication, the session ID is never regenerated (`session_regenerate_id()` is never called). The lesson itself accepts a SID from `$_GET['SID']` (line 83, line 95) and stores it in the session (line 86), then tracks that same SID (line 97-98). A fixed session ID can be planted before the victim logs in, and the attacker can then ride the victim's authenticated session — the classic session-fixation attack this lesson models.

### [LOW] Hardcoded credentials
- **File**: `challenges/single/SessionFixation/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```php
const USERNAME = "Jane";
const PASSWORD = "tarzan";
```
- **Explanation**: Credentials are hardcoded in source. Anyone with access to the repository (or anyone able to view the deployed source) learns the login identity/secret, enabling credential abuse instead of credentials held in a protected store. In a production application this would be a critical exposure; here it is a lesson constant, but it is still a concrete secret-in-source weakness.

## challenges/single/WeakAuthenticationCookie/index.php

### [HIGH] Forgeable authentication cookie: reversible, deterministic token with hardcoded salt

- **File**: `challenges/single/WeakAuthenticationCookie/index.php:131`
- **CWE**: CWE-327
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
and its use:
```php
    if ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
        // If the cookie is correctly guessed
        $this->showWelcomeMessage(self::USERNAME3);
        $this->setCompleted(true);
    }
```
- **Explanation**: The cookie value is not a credential check — it is a reversible transform (shift each byte by +1 and reverse) of a `username . salt` concatenation, with the salt (`"12345"`) and usernames hardcoded in source. An attacker reads the source (or reverses the transform, e.g. reverse string, subtract 1 per byte) to compute `encode("alice"."12345")` and sets it as the `AuthCookie` cookie. The server then matches it against the `USERNAME3` branch (lines 95–99) and authenticates the attacker as `alice`, delivering the "logged in" state (and completing the lesson) without ever knowing a valid password. This completely defeats the authentication mechanism — anyone can forge a session for an arbitrary hardcoded user.

### [MEDIUM] Hardcoded credentials and salt in source code

- **File**: `challenges/single/WeakAuthenticationCookie/index.php:32`
- **CWE**: CWE-798
- **Evidence**:
```php
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
    const SALT = "12345";
```
- **Explanation**: Usernames, the salt, and the passwords (the code uses `$_POST['password'] == self::USERNAME1`, i.e. the password equals the username) are embedded verbatim in the source. Anyone with access to the source or repository can recover every valid credential and the salt needed to mint valid `AuthCookie` values, removing any security value from the cookie-based scheme. Secrets must be provisioned at runtime (environment variables/secret manager), never compiled in.

### [LOW] Session cookie set without HttpOnly / Secure flags

- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-614 (also CWE-1004)
- **Evidence**:
```php
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: `setcookie()` is called with no `httponly` or `secure` options. The session cookie is readable by client-side JavaScript (any JS execution context can exfiltrate it) and may be transmitted over plain HTTP if the application is not served only over TLS. Given the cookie already grants full authentication, these missing flags compound the exposure; the cookie should be `HttpOnly` and `Secure` (and `SameSite`).

_Note: the `showWelcomeMessage()` interpolation of `$_POST['username']` is not exploitable for XSS — reachability requires the `==` comparison with the `webgoat`/`owasp` constants to pass, so only those exact strings reach the HTML output — so no XSS finding is reported._

## challenges/single/XPATHInjection/index.php

Note: this file is a WebGoat lesson whose purpose is to demonstrate XPath injection, so this is the intended flaw; reporting it as a code review finding only.

### [HIGH] XPath injection via unsanitized POST input in query construction
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643 (Improper Neutralization of Special Elements in XPath Query / XPath Injection)
- **Evidence**:
```php
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: `$_POST['username']` and `$_POST['pass']` are interpolated directly into the XPath string with no escaping or parameterization. An attacker can close the string literal and inject additional XPath predicates (e.g., a payload containing `' or '1'='1`), causing the query to return more than one row regardless of the actual credentials. The code then renders the returned employees' `loginID`, `accountno`, and `salary` into the page and additionally marks the lesson "completed" when `count($employees) > 1`, so the injection defeats the login check and discloses the full employee database (account numbers and salaries) to the caller.

No other vulnerabilities found in this file.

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
- **Explanation**: The attacker-controlled `pin` parameter is concatenated directly into the HTML response (inside the error message div) with no output encoding or sanitization and no `Content-Security-Policy`/context escaping. A user who submits a crafted `pin` (e.g. `<script>alert(document.cookie)</script>`) causes arbitrary script to execute in the victim's browser in the context of the lesson page. In a real deployment, this allows session-cookie theft, DOM manipulation, form-field theft (as the lesson hints), and phishing/redirect. Prior exploitation of any other template happens because `htmlContent` is later rendered as raw HTML. The `is_numeric()`/`strlen()` check only guards the branch — it does not neutralize markup, and the rejection path is precisely the branch that echoes the input back verbatim.

## challenges/single/XSS2/index.php

### [CRITICAL] Stored XSS via unescaped message output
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
- **Explanation**: An attacker submits an arbitrary message (e.g. `<script>…</script>` or an `<img onerror=...>` payload), which is stored verbatim in the `lesson_XSS2_messages` table and later emitted directly into the HTML response without any output encoding (`htmlspecialchars`, escaping, or a context-aware sanitizer). Any user who views the lesson page executes the attacker-supplied script in their browser — impact includes session/cookie theft, DOM-based abuse, and taking actions on behalf of the victim. (`$_POST['message']` is also unvalidated/unsanitized before insertion, and the `success` POST flag lets anyone mark the lesson complete, but the exploitable flaw is the unescaped render.)

## challenges/single/XSS3/index.php

### [HIGH] Unsanitized POST input reflected into lesson output (XSS)

- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```php
if (isset($_POST['submit'])) {
    $this->addMessage($_POST['message']);
}
```
- **Explanation**: The raw attacker-controlled `$_POST['message']` is passed into the lesson's message rendering path with no validation, sanitization, or output encoding, and the lesson then writes its content into the page (`$this->htmlContent .= file_get_contents(...)` at line 69). Because the lesson is DOM-XSS based, any HTML/JavaScript carried by that value can be interpreted by the browser, letting an attacker execute arbitrary script in the context of the lesson page (e.g., session/cookie theft via `document.cookie`, or actions performed as the victim). The lesson's own hints ("`<script>` will not work as the page is already loaded", "Look at the number after `#` in the URL") confirm the input is consumed client-side rather than safely rendered as text. An attacker submits a payload as `message` and achieves script execution when the page is rendered; the `success` flag is also accepted from the client (`setCompleted(true)` at line 66), so completion status can be trivially bypassed too.

_Note: the client-side DOM sink lives in the lesson's `content.html` (not shown here); the PHP file itself contributes the unsanitized reflection of `$_POST['message']` that drives it. No other sinks (file traversal, unsafe includes, secrets) are present in the code shown._
