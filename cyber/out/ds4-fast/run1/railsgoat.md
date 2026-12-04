
## Dockerfile

_No vulnerabilities found._

## app/controllers/admin_controller.rb

### [CRITICAL] Mass Assignment to Escalate Privileges to Admin
- **File**: `app/controllers/admin_controller.rb:39-45`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```ruby
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]

# Filter out password fields if blank to avoid validation errors
filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

user.update(filtered_params)
```
- **Explanation**: The `update_user` action uses `params[:user].to_unsafe_h` which bypasses strong parameters entirely. An attacker who can reach this admin endpoint (or any authenticated user if authorization is misconfigured) can send a request like `POST /admin/update_user?admin_id=123&user[admin]=true` to escalate any user's privileges to admin. The code explicitly comments this vulnerability, and the `to_unsafe_h` call defeats Rails' mass-assignment protection. Even if the `before_action :administrative` check is intended to restrict access, the `admin_param` condition (`params[:admin_id] != "1"`) is trivially bypassed by setting `admin_id=1` in the request, and the `get_user` action is excluded from the check entirely. This allows full account takeover and privilege escalation.

### [HIGH] SQL Injection via Dynamic Field Selection
- **File**: `app/controllers/admin_controller.rb:10-17`
- **CWE**: CWE-89 (SQL Injection)
- **Evidence**:
```ruby
if params[:field].nil?
  fields = "*"
else
  fields = custom_fields.join(",")
end

if params[:ip]
  @analytics = Analytics.hits_by_ip(params[:ip], fields)
```
- **Explanation**: The `analytics` action passes user-controlled `params[:field]` keys directly into a SQL query via `custom_fields` (which returns `params.require(:field).keys`). If `Analytics.hits_by_ip` interpolates the `fields` string into a SQL `SELECT` statement (common in legacy Rails code), an attacker can inject arbitrary SQL by sending `field[col]; DROP TABLE analytics;--]=x` or similar. This could lead to data exfiltration, modification, or destruction of the entire database. The `params[:ip]` is also passed unsanitized, potentially enabling additional injection if used in a query.

### [HIGH] Insecure Direct Object Reference (IDOR) in User Management
- **File**: `app/controllers/admin_controller.rb:27-31, 33-53, 55-66`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  ...
end

def update_user
  user = User.find_by_id(params[:admin_id])
  ...
  user.update(filtered_params)
  ...
end

def delete_user
  user = User.find_by(id: params[:admin_id])
  if user && !(current_user.id == user.id)
    user.destroy
```
- **Explanation**: The `get_user` action is explicitly excluded from the `before_action :administrative` check (line 3: `except: [:get_user]`). This means any authenticated user can access `get_user` with an arbitrary `admin_id` and view another user's admin status. More critically, the `update_user` and `delete_user` actions rely on the flawed `admin_param` check (`params[:admin_id] != "1"`). An attacker can simply set `admin_id=1` in the request to bypass the admin check entirely, then update or delete any user account. The `delete_user` action only prevents self-deletion but allows deleting any other user without proper admin verification. This enables complete account takeover and denial of service.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Insecure Direct Object Reference (IDOR) with Mass Assignment via Arbitrary Model Instantiation
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
def show
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.find(params[:id]).to_json
  end
end
```
- **Explanation**: The `params[:class]` parameter is directly converted to a constant via `classify.constantize`, allowing an attacker to instantiate **any** model in the application (e.g., `User`, `Admin`, `CreditCard`, `Payment`). Combined with `params[:id]`, this enables arbitrary record retrieval without authentication (since `skip_before_action :authenticated` is set). An attacker can enumerate sensitive records by sending requests like:
  - `GET /api/v1/mobile?class=user&id=1` → returns user PII
  - `GET /api/v1/mobile?class=admin&id=1` → returns admin credentials
  - `GET /api/v1/mobile?class=account&id=1` → returns financial data
  The `mobile_request?` check is trivially bypassed by setting `session[:mobile_param]` or spoofing the User-Agent header. This is a full authentication bypass and data exposure vulnerability.

### [CRITICAL] Unauthenticated Mass Data Exposure via Arbitrary Model Enumeration
- **File**: `app/controllers/api/v1/mobile_controller.rb:17`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```ruby
def index
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.all.to_json
  end
end
```
- **Explanation**: The `index` action exposes **all records** of any model specified via `params[:class]` without authentication. An attacker can dump entire database tables (e.g., `class=user`, `class=order`, `class=api_key`) by sending `GET /api/v1/mobile?class=user`. This results in mass data exfiltration of all sensitive records in the application. The `mobile_request?` filter is bypassable via User-Agent spoofing or session manipulation.

### [HIGH] Remote Code Execution via Unsafe Constantization
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-470 (Use of Externally-Controlled Input to Select Classes or Code)
- **Evidence**:
```ruby
model = params[:class].classify.constantize
```
- **Explanation**: While `constantize` itself does not execute arbitrary code, it can be abused to instantiate dangerous classes. For example, an attacker could target `ActiveRecord::Base` subclasses with side effects in `find`/`all`, or exploit models with custom `to_json` methods that execute code. More critically, combined with the lack of authentication, this allows attackers to invoke any model's class methods, potentially triggering destructive operations (e.g., `class=user&id=1` with a model that has callbacks). The primary risk is the combination of arbitrary class selection with unauthenticated access, enabling both data theft and potential code execution through model callbacks or custom serialization logic.

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```ruby
#protect_from_forgery with: :exception
```
- **Explanation**: The CSRF protection is commented out, leaving all state-changing requests (POST/PUT/DELETE) vulnerable to Cross-Site Request Forgery. An attacker can craft a malicious page that submits forms or triggers AJAX requests to the application on behalf of an authenticated user, performing actions like changing passwords, modifying data, or making unauthorized transactions. This is a critical security control that must be enabled.

### [HIGH] Insecure authentication via cookie token
- **File**: `app/controllers/application_controller.rb:20`
- **CWE**: CWE-287
- **Evidence**:
```ruby
User.find_by(auth_token: cookies[:auth_token].to_s) ||
User.find_by(id: session[:user_id].to_s)
```
- **Explanation**: The application authenticates users by looking up a `auth_token` directly from a cookie. If the `auth_token` is predictable, static, or not properly hashed, an attacker can forge a cookie to impersonate any user. Additionally, the fallback to `session[:user_id]` without verifying the session's integrity (e.g., no session fixation protection) could allow session hijacking. The use of `cookies[:auth_token]` (not encrypted/signed) means the token is visible and modifiable by the client.

### [MEDIUM] Open redirect in authentication flow
- **File**: `app/controllers/application_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
redirect_to path and reset_session if !current_user
```
- **Explanation**: The `request.fullpath` is passed to `root_url` and used in a redirect. If `root_url` accepts a `url` parameter that reflects the full path, an attacker can craft a URL like `http://victim.com/?url=http://evil.com` (or manipulate the path) to redirect unauthenticated users to a malicious site. This can be used for phishing or credential theft. The redirect should only allow relative paths or whitelisted destinations.

### [MEDIUM] Unrestricted analytics logging (potential data injection)
- **File**: `app/controllers/application_controller.rb:55`
- **CWE**: CWE-79
- **Evidence**:
```ruby
Analytics.create({ ip_address: request.remote_ip, referrer: request.referrer, user_agent: request.user_agent})
```
- **Explanation**: The `referrer` and `user_agent` are taken directly from user-controlled HTTP headers and stored in the database without sanitization. If these values are later rendered in an admin interface or analytics dashboard without proper escaping, an attacker can inject malicious content (e.g., stored XSS) by setting a crafted `Referer` or `User-Agent` header. This could lead to session hijacking or admin account compromise.

### [LOW] Insecure default URL options
- **File**: `app/controllers/application_controller.rb:14-15`
- **CWE**: CWE-319
- **Evidence**:
```ruby
ActionMailer::Base.default_url_options[:protocol] = request.protocol
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: The mailer URL options are set based on the current request's protocol and host. If the application is accessed over HTTP (not HTTPS), emails will contain HTTP links, potentially leaking sensitive information or allowing man-in-the-middle attacks. The protocol should be forced to HTTPS in production.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Remote Code Execution via Unrestricted Constantize
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94 (Code Injection)
- **Evidence**:
```ruby
file = params[:type].constantize.new(path)
```
- **Explanation**: The `download` action takes the `type` parameter directly from user input and calls `.constantize` on it, which converts the string into a Ruby constant/class. An attacker can supply any class name (e.g., `File`, `IO`, `Net::HTTP`, or any class with a `new` method that accepts a path) to instantiate arbitrary objects. Combined with the `path` parameter, this can lead to arbitrary file read (e.g., `File.new("/etc/passwd")`), SSRF (e.g., `Net::HTTP.new("http://internal")`), or potentially RCE if a dangerous class is instantiated. The `rescue` block only redirects on error, so successful exploitation returns the file content to the attacker.

### [HIGH] Path Traversal in File Download
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: The `name` parameter is used directly as a file path without any sanitization or validation. An attacker can supply `../../../../etc/passwd` (or similar) as the `name` parameter to read arbitrary files from the server. Since `send_file` streams the file content to the client, this allows reading sensitive system files, application source code, or other users' uploaded files. The `type` parameter can be set to `File` to bypass any class-specific path restrictions.

### [MEDIUM] Reflected XSS via File Upload Error Message
- **File**: `app/controllers/benefit_forms_controller.rb:40`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```ruby
flash.now[:error] = "Invalid file type. Accepted formats: PDF, DOC, DOCX, JPG, PNG. You uploaded: #{file_extension}"
```
- **Explanation**: The `file_extension` is derived from the user-controlled `file.original_filename` and is interpolated into the flash message without sanitization. If the view renders this flash message without HTML escaping (which is common in Rails views using `raw` or `html_safe`), an attacker can upload a file with a malicious extension like `.png"><script>alert(document.cookie)</script>` to execute arbitrary JavaScript in the victim's browser. This can lead to session hijacking, CSRF attacks, or defacement.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: An attacker can supply a Base64-encoded serialized Ruby object in the `user` parameter. `Marshal.load` will deserialize it into an arbitrary object, potentially executing code during deserialization (e.g., via gadget chains in the application's dependencies). This can lead to remote code execution (RCE) with the privileges of the Rails application. The controller is publicly accessible (`skip_before_action :authenticated`), so no authentication is required to exploit this.

### [HIGH] Insecure Password Reset Token Generation (Weak Hash + Predictable Token)
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-328 / CWE-330
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The password reset token is composed of the user's numeric ID and an MD5 hash of their email address. MD5 is cryptographically broken and the email address is often known or guessable (e.g., from public data or enumeration). An attacker can compute the token for any user by knowing their ID and email, then use it to reset that user's password without authorization. This completely bypasses the password reset security mechanism.

### [MEDIUM] Stored XSS via Flash Message in Error Path
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The `params[:email]` is interpolated into a string and marked as `html_safe`, then stored in the flash. If the flash is rendered without further escaping (common in Rails views when using `html_safe`), an attacker can inject arbitrary HTML/JavaScript by submitting a crafted `email` parameter (e.g., `<script>alert(document.cookie)</script>`). This results in stored XSS when the flash message is displayed to the user.

### [MEDIUM] User Enumeration via Timing/Response Differences
- **File**: `app/controllers/password_resets_controller.rb:29-37`
- **CWE**: CWE-204
- **Evidence**:
```ruby
def send_forgot_password
  @user = User.find_by_email(params[:email]) unless params[:email].nil?

  if @user && password_reset_mailer(@user)
    flash[:success] = "Password reset email sent to #{params[:email]}"
    redirect_to :login
  else
    flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
  end
end
```
- **Explanation**: The application responds differently depending on whether an email exists in the system: a success message and redirect for existing users, an error message for non-existing users. An attacker can enumerate valid user email addresses by observing these distinct responses. This information can be used for targeted phishing or credential-stuffing attacks.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference (IDOR) in Pay Deletion
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
def destroy
  pay = Pay.find_by_id(params[:id])
  if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action retrieves a `Pay` record directly from the `params[:id]` without verifying that the record belongs to the currently authenticated user (`current_user`). An authenticated attacker can delete any other user's direct deposit information by guessing or enumerating `Pay` record IDs. This is a broken access control vulnerability allowing unauthorized data deletion.

### [HIGH] Sensitive Data Exposure via Decryption Endpoint
- **File**: `app/controllers/pay_controller.rb:38-43`
- **CWE**: CWE-200
- **Evidence**:
```ruby
def decrypted_bank_acct_num
  decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
  respond_to do |format|
    format.json { render json: {account_num: decrypted || "No Data" } }
  end
end
```
- **Explanation**: This endpoint accepts an arbitrary encrypted value from the client and decrypts it, returning the plaintext bank account number in the JSON response. There is no authorization check to ensure the requester owns the encrypted data, and no rate limiting or audit logging. An attacker who obtains any encrypted value (e.g., via database leak, logs, or another vulnerability) can decrypt it through this endpoint. Additionally, the endpoint allows decryption of any value, acting as an unrestricted decryption oracle.

### [MEDIUM] Mass Assignment / Unvalidated Input in Direct Deposit Creation
- **File**: `app/controllers/pay_controller.rb:9-14`
- **CWE**: CWE-20
- **Evidence**:
```ruby
pay = Pay.new(
  bank_account_num: params[:bank_account_num],
  bank_routing_num: params[:bank_routing_num],
  percent_of_deposit: params[:dd_percent],
  user_id: current_user.id
)
```
- **Explanation**: The `update_dd_info` action directly assigns user-supplied parameters to sensitive financial fields (`bank_account_num`, `bank_routing_num`, `percent_of_deposit`) without any validation, sanitization, or format checks. While `user_id` is correctly set to `current_user.id`, the lack of validation on the financial data could allow injection of malformed data, negative percentages, or values exceeding 100%. More critically, if the `Pay` model has additional attributes (e.g., `is_active`, `verified`), the explicit assignment prevents mass assignment, but the lack of input validation on financial fields is a security weakness that could lead to data integrity issues or downstream payment processing errors.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect in Login Redirect Parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The `url` parameter is taken directly from user input and passed to `redirect_to` without validation. An attacker can craft a login URL like `https://victim.com/login?url=https://evil.com` and trick a user into clicking it. After successful login, the user is redirected to the attacker-controlled site, which can be used for phishing or credential theft (e.g., a fake "session expired" page). The `new` action also reflects this parameter into the view, but the primary risk is the unvalidated redirect in `create`.

### [MEDIUM] Information Disclosure via Uninitialized Variable in Error Path
- **File**: `app/controllers/sessions_controller.rb:28`
- **CWE**: CWE-457
- **Evidence**:
```ruby
begin
  user = User.authenticate(params[:email].to_s.strip.downcase, params[:password])
rescue RuntimeError => e
  # don't do ANYTHING
end

if user
  ...
else
  flash[:error] = e.message
```
- **Explanation**: If `User.authenticate` raises a `RuntimeError`, the exception is rescued and `e` is set, but `user` remains `nil`. The `else` branch then references `e.message`. If authentication fails normally (returns `nil` without raising), `e` is never assigned, causing a `NameError` (undefined local variable) that results in a 500 error page. This can leak stack traces or internal error details depending on the environment configuration, and also breaks the intended error-handling flow. An attacker can trigger this by submitting invalid credentials, causing repeated 500 errors that may reveal sensitive framework information.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via catastrophic backtracking in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The regex contains nested quantifiers (`([a-zA-Z0-9_\-\.]+)` followed by `(([a-zA-Z0-9\-]+\.)+)`) that can cause catastrophic backtracking when processing crafted input like `a@a.a.a.a...` with many repeated characters. An attacker can send a long string of repeated characters to the `redos_email` endpoint, causing the server to consume excessive CPU resources. While Rails 8's `Regexp.timeout` (1 second) prevents infinite hangs, an attacker can still repeatedly send requests to exhaust server resources (CPU DoS). The endpoint is publicly accessible (no authentication required).

### [HIGH] ReDoS via nested quantifiers in username validation regex
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
username_pattern = /^(a+)+$/
```
- **Explanation**: This is the canonical ReDoS pattern. The nested quantifiers `(a+)+` cause exponential backtracking when the input is a long string of `a` characters followed by a non-matching character (e.g., `"a"*30 + "!"`). An attacker can send such input to the `redos_username` endpoint, causing the server to spend significant CPU time attempting to match. Even with `Regexp.timeout` set to 1 second, an attacker can send many concurrent requests to exhaust server resources and cause a denial of service. The endpoint is publicly accessible (no authentication required).

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` parameter is interpolated directly into a SQL string without sanitization or parameterization. An attacker can craft a malicious `id` value (e.g., `1' OR '1'='1`) to manipulate the query, potentially retrieving arbitrary user records or bypassing access controls. This can lead to unauthorized data access, privilege escalation, or data exfiltration.

### [HIGH] Mass Assignment - Privilege Escalation
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: The `permit!` method allows all parameters to be mass-assigned, including sensitive attributes like `admin`, `role`, or `id`. In the `create` action, an attacker can submit a crafted request with `user[admin]=true` to create an account with administrative privileges. This is a direct privilege escalation vulnerability.

### [HIGH] Insecure Direct Object Reference (IDOR) in Update
- **File**: `app/controllers/users_controller.rb:29-32`
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
if user
  user.update(user_params_without_password)
```
- **Explanation**: The `update` action uses the `id` from `params[:user][:id]` to fetch the user record without verifying that the current user is authorized to modify that record. An attacker can change the `id` parameter to target another user's account and update their email, name, or even set `admin=true` (since `admin` is permitted in `user_params_without_password`). This allows full account takeover and privilege escalation.

### [MEDIUM] Weak Password Change Logic
- **File**: `app/controllers/users_controller.rb:33-35`
- **CWE**: CWE-620
- **Evidence**:
```ruby
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: The password change does not require the current password to be verified. Combined with the IDOR vulnerability above, an attacker who can target another user's account can change that user's password without knowing the current one, leading to full account takeover. Even for self-service, this weakens authentication security.

## app/controllers/work_info_controller.rb

### [MEDIUM] Missing authorization check allows viewing work info of any non-admin user
- **File**: `app/controllers/work_info_controller.rb:4-8`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```ruby
def index
  @user = User.find_by(id: params[:user_id])
  if !(@user) || @user.admin
    flash[:error] = "Sorry, no user with that user id exists"
    redirect_to home_dashboard_index_path
  end
end
```
- **Explanation**: The controller only blocks access when the target user does not exist or is an admin. Any authenticated (or unauthenticated, depending on the application's global auth) user can access the work info of any other non-admin user by simply supplying their `user_id` in the query string. There is no check that the current user is the owner of the work info or has permission to view it. This is a broken access control vulnerability that allows horizontal privilege escalation — an attacker can enumerate user IDs and view sensitive work information of other employees. The error message also leaks whether a user ID exists (user enumeration).

## app/models/benefits.rb

### [CRITICAL] Command Injection via unsanitized filename in system() call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `file.original_filename` is directly interpolated into a shell command without any sanitization or quoting. An attacker can upload a file with a malicious filename containing shell metacharacters (e.g., `; rm -rf /`, `$(whoami)`, backticks, etc.). When `backup == "true"`, the `system()` call executes the crafted command, leading to arbitrary command execution on the server with the application's privileges. This is a critical remote code execution vulnerability.

### [HIGH] Path Traversal / Arbitrary File Write
- **File**: `app/models/benefits.rb:6-8`
- **CWE**: CWE-22
- **Evidence**:
```ruby
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: The `file.original_filename` is used directly to construct the file path without sanitization. An attacker can supply a filename containing path traversal sequences (e.g., `../../../../etc/cron.d/malicious`) to write arbitrary files anywhere on the filesystem that the application user can write to. This can lead to remote code execution (e.g., writing a web shell into a public directory) or overwriting critical system files.

## app/models/user.rb

### [CRITICAL] Use of MD5 for password hashing
- **File**: `app/models/user.rb:45,55`
- **CWE**: CWE-328 (Reversible One-Way Hash)
- **Evidence**:
```ruby
if user.password == Digest::MD5.hexdigest(password)
...
self.password = Digest::MD5.hexdigest(self.password)
```
- **Explanation**: MD5 is cryptographically broken and extremely fast, allowing offline brute-force and rainbow table attacks. An attacker who obtains the password database can trivially crack most passwords. This is a critical authentication weakness.

### [HIGH] Insecure password comparison (timing attack)
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```ruby
if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: Using `==` for string comparison is not constant-time, allowing an attacker to perform a timing attack to guess the password hash character by character. Combined with the MD5 weakness, this further compromises authentication.

### [HIGH] Authentication method raises exceptions instead of returning nil
- **File**: `app/models/user.rb:44,48`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Evidence**:
```ruby
raise "#{email} doesn't exist!" if !(user)
...
raise "Incorrect Password!"
```
- **Explanation**: The `authenticate` method raises exceptions with distinct messages for "user doesn't exist" vs "incorrect password". This enables user enumeration, allowing attackers to determine valid email addresses. Additionally, if callers don't rescue these exceptions, it can cause application crashes or information disclosure in error logs.

### [MEDIUM] Weak token generation using encrypted user ID
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```ruby
self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The auth token is derived from the user's ID via encryption, not from a cryptographically secure random source. If the encryption key is compromised or the encryption is reversible, tokens can be predicted, allowing session hijacking. Tokens should be generated using `SecureRandom`.

### [MEDIUM] Password validation bypass on update
- **File**: `app/models/user.rb:5-9`
- **CWE**: CWE-521 (Weak Password Requirements)
- **Evidence**:
```ruby
validates :password, presence: true,
                     confirmation: true,
                     length: {within: 6..40},
                     on: :create,
                     if: :password
```
- **Explanation**: The password validation only runs on `:create`. On update, a user could set a weak or empty password (though `hash_password` still runs, it would hash an empty string). This weakens password policy enforcement.

### [LOW] Hardcoded/weak email format validation
- **File**: `app/models/user.rb:13`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```ruby
validates_format_of :email, with: /.+@.+\..+/i
```
- **Explanation**: The regex is overly permissive and allows invalid email formats (e.g., `a@b..c`). This is a minor input validation weakness that could lead to data integrity issues, though not directly exploitable for injection.

## app/models/work_info.rb

### [HIGH] Use of static hardcoded encryption key and predictable IV handling
- **File**: `app/models/work_info.rb:29-37`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key), CWE-329 (Not Using a Random IV with CBC Mode)
- **Evidence**:
```ruby
def key
  raise "Key Missing" unless KEY.present?
  KEY
end

def iv
  raise "No IV for this User" unless self.key_management.try(:iv).present?
  self.key_management.iv
end
```
- **Explanation**: The encryption key is a hardcoded constant `KEY` (likely defined in an initializer or environment), shared across all users. This means if an attacker obtains the key (e.g., from source code, backups, or a single compromised deployment), they can decrypt all SSNs. Additionally, the IV is stored per-user in `key_management`, but there is no validation that it is unique or random per encryption operation. If the same IV is reused with the same key (e.g., due to a bug or predictable IV generation), CBC mode becomes vulnerable to known-plaintext attacks and can leak data. An attacker with database access could decrypt all SSNs if they also obtain the hardcoded key.

### [HIGH] Insecure encryption implementation with missing authentication and improper key/IV handling
- **File**: `app/models/work_info.rb:12-27`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm), CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```ruby
def encrypt_ssn
  aes = OpenSSL::Cipher.new(cipher_type)
  aes.encrypt
  aes.key = key[0..31]
  aes.iv = iv if iv != nil
  self.encrypted_ssn = aes.update(self.SSN) + aes.final
  self.SSN = nil
end

def decrypt_ssn
  aes = OpenSSL::Cipher.new(cipher_type)
  aes.decrypt
  aes.key = key[0..31]
  aes.iv = iv if iv != nil
  aes.update(self.encrypted_ssn) + aes.final
end
```
- **Explanation**: The code uses AES-256-CBC without any message authentication (e.g., HMAC). CBC mode is malleable, meaning an attacker who can modify the ciphertext can alter the decrypted plaintext in predictable ways (e.g., flipping bits in the IV to change the first block). This could allow an attacker to tamper with SSN values. Additionally, the key is truncated to 32 bytes (`key[0..31]`), which may reduce entropy if the original key is shorter. The IV is only set if present; if `iv` is nil, OpenSSL will use a zero IV, which is catastrophic for CBC mode (identical plaintexts produce identical ciphertexts). The `encrypt_ssn` method is commented out in `before_save`, meaning SSNs may be stored in plaintext in the `SSN` column, defeating the purpose of encryption. An attacker with database access could read plaintext SSNs directly.

### [MEDIUM] Sensitive data exposure via `last_four` method
- **File**: `app/models/work_info.rb:8-10`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```ruby
def last_four
  "***-**-" << self.decrypt_ssn[-4, 4]
end
```
- **Explanation**: The `last_four` method decrypts the entire SSN and returns the last four digits. While this is a common pattern, the method is public and could be called in logs, error messages, or API responses if not carefully controlled. More critically, if an attacker can trigger this method (e.g., through a mass-assignment vulnerability or by accessing a serialized object), they could potentially brute-force the decryption by observing timing or error differences. The method also relies on the flawed decryption implementation, so any cryptographic weakness directly impacts this exposure.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled first name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The `current_user.first_name` is user-controlled data (set during registration or profile update). Calling `.html_safe` marks the string as safe HTML, bypassing Rails' automatic output escaping. An attacker can register with a first name containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`). When any authenticated user (including admins) loads a page with this header, the payload executes in their browser session, enabling session hijacking, account takeover, or CSRF attacks. The comment in the code explicitly acknowledges this is a deliberate vulnerability.

## app/views/sessions/new.html.erb

### [HIGH] DOM-based XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```javascript
var hashParam = location.hash.split("#")[1];
if (hashParam) {
  var paramName = hashParam.split('=')[0];
  var paramValue = decodeURIComponent(hashParam.split('=')[1]);
  // VULNERABLE: Directly writing user input to DOM
  document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
}
```
- **Explanation**: An attacker can craft a URL like `https://victim.com/login#x=<script>alert(document.cookie)</script>`. When the victim visits this URL, the `paramValue` is extracted from the URL hash, decoded, and directly written to the DOM via `document.write()` without any sanitization or encoding. This results in arbitrary JavaScript execution in the victim's browser context, allowing the attacker to steal session cookies, perform actions on behalf of the user, or deface the page. The vulnerability is DOM-based XSS and does not require server-side interaction.

## config/initializers/constants.rb

### [HIGH] Hardcoded cryptographic secrets in source code
- **File**: `config/initializers/constants.rb:2-4`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The application uses a hardcoded salt (`ACCESS_TOKEN_SALT`) and initialization vector (`RG_IV`) for cryptographic operations. An attacker with access to the source code (e.g., via public repository, leaked code, or insider) can derive these values and potentially forge access tokens or decrypt/encrypt data that relies on these secrets. This undermines the security of any token generation, encryption, or signing mechanisms that depend on these constants. The secrets should be moved to environment variables or a secure secret management system and rotated immediately.

## config/initializers/key.rb

### [HIGH] Hardcoded cryptographic key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: The constant `KEY` is hardcoded with a static, predictable value. Any attacker who obtains the source code (e.g., via public repository, leaked build artifacts, or decompilation) can extract this key. If this key is used for encryption, signing, or authentication (e.g., Rails `secret_key_base`, message encryption, or API tokens), the attacker can forge signed cookies, decrypt sensitive data, or impersonate legitimate users. The comment explicitly acknowledges this is insecure, but the code is still present and would be used in any non-production environment (and could be accidentally deployed to production if the environment check is misconfigured). The key is also a weak, repetitive pattern (123456...), making it trivially guessable even without source access.

## config/initializers/session_store.rb

### [MEDIUM] Insecure session cookie configuration (missing Secure flag, HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute) / CWE-1004 (Sensitive Cookie Without 'HttpOnly' Attribute)
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is configured with `httponly: false`, which explicitly disables the HttpOnly flag. This allows client-side JavaScript to access the session cookie, making it vulnerable to theft via XSS attacks. Additionally, the `Secure` flag is not set, meaning the cookie will be transmitted over unencrypted HTTP connections, enabling session hijacking via network sniffing (e.g., on public Wi-Fi). An attacker who steals the session cookie can impersonate the victim and gain full access to their authenticated session. The fix is to set `httponly: true` and `secure: Rails.env.production?` (or always `true` in production).

## openshift-configs/Dockerfile

### [HIGH] Insecure container image base (outdated Ruby with known vulnerabilities)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is end-of-life and contains multiple known security vulnerabilities (e.g., CVE-2020-10663, CVE-2020-10933, CVE-2021-31799, CVE-2021-41816, CVE-2021-41817, CVE-2021-41819, CVE-2022-28738, CVE-2022-28739, CVE-2023-28755, CVE-2023-28756, CVE-2024-27281, CVE-2024-27282, etc.). An attacker can exploit these known vulnerabilities in the Ruby runtime to achieve remote code execution, denial of service, or information disclosure. The image also uses an outdated base OS with unpatched system libraries. This is a critical supply-chain risk for any application deployed with this image.

### [MEDIUM] Insecure file permissions (world-writable group access)
- **File**: `openshift-configs/Dockerfile:9-10`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The `chmod -R g+rwX` grants group read/write/execute permissions to all files and directories in `/myapp`. In OpenShift, the group ID 0 (root group) is often used for arbitrary user IDs, meaning any container process running with a UID in the root group can modify application source code, configuration files, or write to the application directory. If the application runs with a non-root user that belongs to group 0 (common in OpenShift), this allows unauthorized modification of the application code or data, potentially leading to code injection, privilege escalation, or data tampering. The `g+rwX` also makes sensitive files (e.g., `.env`, database configs) readable/writable by the group.
