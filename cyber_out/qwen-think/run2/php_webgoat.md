
## challenges/single/AccessControlMatrix/index.php



### [HIGH] Reflected Cross-Site Scripting (XSS)
- **File**: `challenges/single/AccessControlMatrix/index.php:73`
- **CWE**: CWE-79
- **Evidence**:
```
            $string = "<h4>User $_POST[user] [".
                $userRoleTitle."] requested Resource $resource : ";
```
- **Explanation**: The values of `$_POST['user']` and `$resource` are inserted directly into an HTML string without output encoding and later appended to `htmlContent`, which is rendered as HTML. An attacker can submit a crafted POST request such as `resource=<img src=x onerror=alert(1)>` (or a similar payload in the `user` field) to execute arbitrary JavaScript in the victim's browser. This can lead to session theft, CSRF token capture, or actions performed as the victim.

### [HIGH] Broken Access Control via Incorrect Permission Assignment
- **File**: `challenges/single/AccessControlMatrix/index.php:139`
- **CWE**: CWE-284
- **Evidence**:
```
        \jf::$RBAC->Permissions->Assign($roleId2, $permId5);
```
- **Explanation**: `$permId5` is the `account_manager` permission, while `$roleId2` is the `user` role. Assigning the `account_manager` permission to the `user` role grants regular users access to a resource that should be restricted to administrators. An attacker with a low-privilege `user` role can request `account_manager` and pass the access check, resulting in privilege escalation.

## challenges/single/BusinessLayerAccessControl/index.php



### [CRITICAL] Missing authentication for critical actions
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:83`
- **CWE**: CWE-306
- **Evidence**:
```
          } elseif (isset($_POST['action'])) {    //Form of screen 2
              if ($_POST['action'] == "Logout") {
                  $this->logout();

              } elseif ($_POST['action'] == "View") {
                  $this->showScreen3();
                  return true;

              } elseif ($_POST['action'] == "Delete") {
                  $loggedUser = $this->getSessionData(self::SESSION_NAME);
```
- **Explanation**: The `action` handler is processed before any session/authentication check. An unauthenticated attacker can POST `action=View` with an arbitrary `user` id and receive that user’s full profile, including salary and credit card data. The same missing session check also allows `action=Delete` to be reached without a valid session, enabling arbitrary user deletion.

### [HIGH] Broken access control in Delete action
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:91`
- **CWE**: CWE-862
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
- **Explanation**: The server-side delete logic only prevents a user from deleting themselves and uses the logged-in user’s role to mark the lesson completed. It never enforces that only an `admin` may delete users. Any authenticated user, such as an `employee`, can POST `action=Delete` with another user’s id and delete arbitrary accounts, causing data loss and denial of service.

### [HIGH] Insecure direct object reference in View action
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:205`
- **CWE**: CWE-639
- **Evidence**:
```
        $userDetails = $this->getUsers($_POST['user']);
```
- **Explanation**: `showScreen3()` fetches and renders user details using the user-supplied `$_POST['user']` value without verifying whether the authenticated session user is authorized to view that record. An employee can POST `action=View` with arbitrary user ids and enumerate sensitive personal and financial data for all users.

### [MEDIUM] Plaintext password storage
- **File**: `challenges/single/BusinessLayerAccessControl/index.php:301`
- **CWE**: CWE-256
- **Evidence**:
```
            "CREATE TABLE ".self::TABLE_NAME. "(id int not null auto_increment primary key,
            role varchar(30) not null, first_name varchar(50), last_name varchar(50), password varchar(50),
```
- **Explanation**: The lesson stores passwords in a plaintext database column and `validateLogin()` compares the submitted password directly against that column. If the database, backups, or logs are exposed, all user credentials are immediately compromised because there is no password hashing or salting.

## challenges/single/FailOpenAuthentication/index.php



### [CRITICAL] Fail-Open Authentication via Swallowed Exception
- **File**: `challenges/single/FailOpenAuthentication/index.php`:76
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
- **Explanation**: The application stores the submitted username in the session before authentication succeeds and then swallows any exception raised during credential validation without deleting that session state. If an error/exception is triggered during the comparison (for example, by omitting the `password` parameter in an environment where PHP errors are converted to exceptions), execution falls into the `catch` block, the session remains populated, and the lesson is marked completed. This allows an attacker to bypass authentication and remain logged in without valid credentials.

## challenges/single/ForcedBrowsing/index.php



No vulnerabilities found.

## challenges/single/ForgotPassword/index.php



### [HIGH] Hardcoded Credentials
- **File**: `challenges/single/ForgotPassword/index.php:34`
- **CWE**: CWE-798
- **Evidence**:
```
    const PASSWORD = "!sj@LHU88&2G";
```
- **Explanation**: The application embeds a plaintext password directly in source code. An attacker who obtains source code, backups, repository access, or otherwise leaks the constant can recover the credential. If this password is reused elsewhere or represents a real administrative account, this leads to credential compromise and potential unauthorized access.

### [HIGH] Weak Password Recovery / Authentication Bypass
- **File**: `challenges/single/ForgotPassword/index.php:73`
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
- **Explanation**: The password recovery logic returns the plaintext password after only verifying a username and a favorite color. There is no secure identity proof, no one-time token, no email verification, and no rate limiting or lockout. An attacker can submit `username=admin&color=green&submit=1` to retrieve the password, resulting in credential disclosure and authentication bypass.

## challenges/single/HTTPOnly/index.php



### [MEDIUM] Sensitive Cookie Without HttpOnly Flag
- **File**: `challenges/single/HTTPOnly/index.php:60`
- **CWE**: CWE-1004
- **Evidence**:
```
setcookie("unique2u", "SESSION-123456678", null, null, null, null, false);
```
- **Explanation**: The application sets a cookie that appears to carry a session identifier without the HttpOnly attribute. JavaScript running in the victim's browser, such as through an XSS payload, can read `document.cookie` and steal the cookie. The cookie is also set without the Secure flag, allowing it to be transmitted over unencrypted HTTP and exposed to network interception.

## challenges/single/HiddenFields/index.php



### [HIGH] Client-supplied hidden price enables parameter tampering
- **File**: `challenges/single/HiddenFields/index.php:65`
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
- **Explanation**: The server trusts the client-supplied `price` hidden field for both the charged amount and the completion check. An attacker can intercept the POST request and set `price` to any value below `3000` (for example `0`), causing the application to calculate an incorrect charge and mark the lesson as completed. In a real application, this would allow unauthorized price manipulation and financial/business-logic bypass.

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
- **Explanation**: The `username` POST parameter is taken from the request, URL-decoded, and appended directly to HTML output without any context-aware output encoding or sanitization. The only transformation applied is replacing `\n` with `<br>`, which does not neutralize HTML or JavaScript. An attacker can submit a crafted value such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=...>`, causing arbitrary script execution in the victim’s browser when the page is rendered. This can lead to session hijacking, credential theft, phishing, or defacement.

## challenges/single/NumericSQLInjection/index.php



### [CRITICAL] SQL Injection via Numeric Query Concatenation
- **File**: `challenges/single/NumericSQLInjection/index.php:147`
- **CWE**: CWE-89
- **Evidence**:
```
            return \jf::SQL("SELECT * FROM ".self::TABLE_NAME. " WHERE station = ".$id); //Notice the concatenation
```
- **Explanation**: User-controlled input from `$_POST['station']` is passed to `getWeatherInfo()` on line 106 and concatenated directly into the SQL query without parameterization or validation. Because the query is built in a numeric context, an attacker can submit values such as `101 OR 1=1` to return all rows and satisfy the lesson completion check (`count($queryResults) > 1`). Depending on the database backend, the same flaw can also be used for `UNION`-based data exfiltration or further database manipulation.

### [HIGH] Reflected Cross-Site Scripting via Unescaped POST Echo
- **File**: `challenges/single/NumericSQLInjection/index.php:89`
- **CWE**: CWE-79
- **Evidence**:
```
            $this->htmlContent .= "<div class='alert alert-warning'>
                SELECT * FROM weather_info WHERE station = $_POST[station]</div></div></div>";
```
- **Explanation**: The value of `$_POST['station']` is interpolated directly into HTML output without HTML entity encoding. An attacker can submit a payload such as `1<script>alert(document.cookie)</script>` or other HTML/script content, causing it to be rendered and executed in the victim's browser within the application's origin. This can lead to session theft, CSRF token theft, or actions performed on behalf of the victim.

## challenges/single/PathBasedAccessControl/index.php



### [HIGH] Path Traversal Leading to Arbitrary File Read
- **File**: `challenges/single/PathBasedAccessControl/index.php:86`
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
}
```
- **Explanation**: The application directly concatenates user-controlled POST input (`$_POST['file']`) to the allowed directory path without sanitizing or validating it. An attacker can supply path traversal sequences such as `../../../../etc/passwd` or `../../../../config.php`, causing `file_exists()` and `file_get_contents()` to operate on files outside the intended directory. This allows arbitrary local file disclosure, potentially exposing source code, configuration files, credentials, and other sensitive data.

## challenges/single/SessionFixation/index.php



## challenges/single/WeakAuthenticationCookie/index.php



### [CRITICAL] Predictable authentication cookie allows session forgery
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:95`
- **CWE**: CWE-330
- **Evidence**:
```
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));

            } elseif ($_COOKIE[self::AUTH_COOKIE] == $this->encode(self::USERNAME3.self::SALT)) {
                // If the cookie is correctly guessed
                $this->showWelcomeMessage(self::USERNAME3);
                $this->setCompleted(true);
            }

    private function encode($string)
    {
        for ($i = 0; $i < strlen($string); $i++) {
            $string[$i] = chr(ord($string[$i]) + 1);
        }

        return strrev($string);
    }
```
- **Explanation**: The authentication cookie is generated deterministically from a known username and a hardcoded salt using a trivial, reversible character transformation. An attacker can compute the valid `AuthCookie` value for `alice` without knowing her password and send it in the request, causing the server to authenticate them as `alice`. This results in complete authentication bypass and unauthorized access to the protected lesson state.

### [HIGH] Hardcoded credentials and static salt
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:71`
- **CWE**: CWE-798
- **Evidence**:
```
    const USERNAME1 = "webgoat";
    const USERNAME2 = "owasp";
    const USERNAME3 = "alice";
    const SALT = "12345";

            if ($_POST['username'] == self::USERNAME1 && $_POST['password'] == self::USERNAME1) {
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
                $this->showWelcomeMessage($_POST['username']);
            } elseif ($_POST['username'] == self::USERNAME2 && $_POST['password'] == self::USERNAME2) {
```
- **Explanation**: Usernames, passwords, and the cookie salt are embedded directly in the source code. Anyone with access to the code can authenticate as `webgoat` or `owasp` using the hardcoded credentials, and the exposed usernames plus static salt also enable offline computation of the weak authentication cookie for `alice`. This leads to unauthorized access and session forgery.

### [MEDIUM] Authentication cookie missing HttpOnly, Secure, and SameSite attributes
- **File**: `challenges/single/WeakAuthenticationCookie/index.php:72`
- **CWE**: CWE-1004
- **Evidence**:
```
                setcookie(self::AUTH_COOKIE, $this->encode(self::USERNAME1.self::SALT));
```
- **Explanation**: The authentication cookie is set using PHP's default `setcookie()` behavior without `HttpOnly`, `Secure`, or `SameSite` protections. If the application is later vulnerable to XSS, the cookie can be read by JavaScript; if the site is accessed over HTTP, the cookie can be intercepted in transit. An attacker who obtains the cookie can replay it to impersonate the authenticated user.

## challenges/single/XPATHInjection/index.php



### [HIGH] XPath Injection Leading to Authentication Bypass and Data Exposure
- **File**: `challenges/single/XPATHInjection/index.php:70`
- **CWE**: CWE-643
- **Evidence**:
```
$employees = $xml->xpath("/employees/employee[loginID='$_POST[username]' and passwd='$_POST[pass]']");
```
- **Explanation**: User-supplied values from `$_POST['username']` and `$_POST['pass']` are directly interpolated into an XPath predicate without sanitization or parameterization. An attacker can inject XPath syntax to alter the predicate logic, causing the query to return employee records even without valid credentials. Because the code marks the lesson as completed when more than one employee is returned, this enables authentication bypass. It also allows extraction of sensitive fields such as `loginID`, `accountno`, and `salary` from the XML document.

## challenges/single/XSS1/index.php



### [HIGH] Reflected Cross-Site Scripting (XSS) in Invalid PIN Response
- **File**: `challenges/single/XSS1/index.php:71`
- **CWE**: CWE-79
- **Evidence**:
```
$pin = $_POST['pin'];

if (!is_numeric($pin) || (strlen($pin) != 3)) {
    $message = "Sorry, the pin '$pin' is Invalid";
    $this->htmlContent .= "<div class='text-center alert alert-danger'>$message</div>";
```
- **Explanation**: The attacker-supplied `pin` POST parameter is inserted directly into the HTML response without output encoding when validation fails. Because the input is only checked for being numeric and length 3, a non-numeric payload such as `"><script>alert(document.cookie)</script>` will fail validation and be reflected unescaped in the page. This allows arbitrary JavaScript execution in the victim’s browser, enabling theft of session cookies such as `JSESSIONID`, interaction with sensitive form fields, and other client-side attacks.

## challenges/single/XSS2/index.php



### [HIGH] Stored Cross-Site Scripting via Unescaped Message Output
- **File**: `challenges/single/XSS2/index.php:78`
- **CWE**: CWE-79
- **Evidence**:
```
                $this->htmlContent .= "<li>$message[message]</li>";
```
- **Explanation**: User-supplied message content is inserted directly into the generated HTML without HTML entity encoding or sanitization. An attacker can submit a message containing JavaScript or malicious HTML, which is stored in the database and later rendered to other users. This enables stored XSS, allowing session theft, credential capture, phishing, or actions performed in the victim’s browser context.

## challenges/single/XSS3/index.php



### [HIGH] Cross-Site Scripting via Unsanitized POST Message
- **File**: `challenges/single/XSS3/index.php:62`
- **CWE**: CWE-79
- **Evidence**:
```
        if (isset($_POST['submit'])) {
            $this->addMessage($_POST['message']);
        }
```
- **Explanation**: The application takes attacker-controlled input from `$_POST['message']` and passes it directly to `addMessage()` without validation or output encoding. When the message is later rendered in the lesson page, injected HTML or JavaScript can execute in the victim’s browser, enabling session theft, phishing, or page defacement.
