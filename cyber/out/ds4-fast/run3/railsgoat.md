
## Dockerfile

### [MEDIUM] Insecure container image base with outdated/known-vulnerable dependencies
- **File**: `Dockerfile:1`
- **CWE**: CWE-1035 (Use of Known Vulnerable Components)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: The image is pinned to `ruby:3.4.1` (a specific patch version) without a digest, and the `apt-get update`/`install` step does not pin package versions. This means the image may contain outdated system libraries (e.g., OpenSSL, libpq) and Ruby gems with known CVEs. An attacker could exploit known vulnerabilities in these components if the application is exposed. The lack of a digest also allows the base image tag to be silently updated to a different build with unexpected changes. While not directly exploitable from the Dockerfile alone, it introduces known vulnerable components into the runtime environment.

### [LOW] Unpinned base image tag allows supply-chain tampering
- **File**: `Dockerfile:1`
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: The base image is referenced by tag (`ruby:3.4.1`) rather than a SHA-256 digest. If the tag is updated or the registry is compromised, the build could pull a malicious image. This is a supply-chain risk, though it requires an attacker to control the registry or tag. Impact is full compromise of the built container.

_No other vulnerabilities found._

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
- **Explanation**: The `update_user` action uses `params[:user].to_unsafe_h` to bypass strong parameters and passes all user-supplied attributes directly to `user.update`. An attacker who can reach this admin endpoint (or any authenticated user if authorization is misconfigured) can set `admin=true` in the `user` parameter hash, escalating their own or another user's privileges to administrator. The comment in the code even acknowledges this vulnerability. The `to_unsafe_h` explicitly bypasses Rails' mass-assignment protection. Impact: complete privilege escalation and full application compromise.

### [HIGH] SQL Injection via Custom Fields in Analytics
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
- **Explanation**: The `custom_fields` method takes `params.require(:field).keys` and joins them with commas to build a column list passed to `Analytics.hits_by_ip`. If this method interpolates the `fields` string directly into a SQL query (e.g., `SELECT #{fields} FROM analytics WHERE ip = ?`), an attacker can inject arbitrary SQL by supplying crafted field names (e.g., `{"field"=>{"* FROM users; DROP TABLE analytics;--"=>"x"}}`). This allows reading, modifying, or deleting arbitrary database data. The `params[:ip]` is also passed unsanitized, potentially enabling additional injection if not parameterized.

### [HIGH] Insecure Direct Object Reference (IDOR) in User Deletion
- **File**: `app/controllers/admin_controller.rb:55-65`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
def delete_user
  user = User.find_by(id: params[:admin_id])
  if user && !(current_user.id == user.id)
    user.destroy
```
- **Explanation**: The `delete_user` action only checks that the target user is not the current user, but does not verify that the current user has admin privileges. The `before_action :administrative` is only applied `if: :admin_param`, which checks `params[:admin_id] != "1"`. An attacker can bypass this check by setting `admin_id=1` in the request, making `admin_param` false and skipping the admin authorization. Then they can delete any user by providing their ID in `params[:admin_id]`. This allows any authenticated user to delete arbitrary accounts, causing denial of service and data loss.

### [MEDIUM] Insecure Direct Object Reference (IDOR) in User Viewing
- **File**: `app/controllers/admin_controller.rb:27-31`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: The `get_user` action is explicitly excluded from the `before_action :administrative` check (via `except: [:get_user]`). This means any authenticated user can access this endpoint and view any user's details, including their admin status, by manipulating `params[:admin_id]`. This leaks sensitive user information and reveals which accounts are administrators, aiding further attacks.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Insecure Direct Object Reference (IDOR) with Mass Assignment / Arbitrary Model Access
- **File**: `app/controllers/api/v1/mobile_controller.rb:9-11, 16-18`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```ruby
def show
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.find(params[:id]).to_json
  end
end

def index
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.all.to_json
  end
end
```
- **Explanation**: The controller skips authentication (`skip_before_action :authenticated`) and only checks for a mobile user-agent or a session flag. An attacker can:
  1. **Access any model** by supplying arbitrary class names via `params[:class]` (e.g., `User`, `Admin`, `CreditCard`, `Payment`). The `classify.constantize` call resolves any constant, allowing access to internal models.
  2. **Read all records** via `index` (e.g., `/api/v1/mobile?class=user` returns all users) or **read specific records** via `show` with an `id` (e.g., `/api/v1/mobile?class=user&id=1`).
  3. Since authentication is skipped, any unauthenticated attacker can enumerate and exfiltrate sensitive data (PII, credentials, financial data) from the entire database. The `mobile_request?` check is trivially bypassed by setting a `mobile_param` session cookie or spoofing the User-Agent header.

### [HIGH] Unrestricted Mass Assignment via `to_json` Serialization
- **File**: `app/controllers/api/v1/mobile_controller.rb:11, 18`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```ruby
respond_with model.find(params[:id]).to_json
respond_with model.all.to_json
```
- **Explanation**: The `to_json` call serializes all attributes of the model, including sensitive fields like `password_digest`, `api_keys`, `tokens`, or internal flags. Combined with the arbitrary model access, this exposes sensitive internal data that should never be serialized. Even if the model access were restricted, `to_json` without explicit `only`/`except` options leaks all attributes. An attacker can retrieve password hashes, session tokens, or other secrets, enabling further compromise.

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```ruby
#protect_from_forgery with: :exception
```
- **Explanation**: The CSRF protection is commented out, leaving all state-changing requests (POST/PUT/DELETE) vulnerable to Cross-Site Request Forgery. An attacker can craft a malicious page that submits forms or triggers AJAX requests to the application on behalf of an authenticated user, performing actions like changing passwords, deleting data, or making unauthorized transactions. This is a critical security control that must be enabled.

### [HIGH] Insecure authentication via cookie token
- **File**: `app/controllers/application_controller.rb:20`
- **CWE**: CWE-287
- **Evidence**:
```ruby
User.find_by(auth_token: cookies[:auth_token].to_s) ||
User.find_by(id: session[:user_id].to_s)
```
- **Explanation**: The application authenticates users by looking up a plaintext `auth_token` stored in a cookie. If the token is predictable, static, or not properly rotated, an attacker can forge a cookie to impersonate any user. Additionally, the fallback to `session[:user_id]` without verifying the session's integrity (e.g., signed/encrypted session) could allow session fixation or manipulation. The use of a cookie-based token without proper cryptographic signing or expiration is a weak authentication mechanism.

### [MEDIUM] Open redirect in authentication flow
- **File**: `app/controllers/application_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
redirect_to path and reset_session if !current_user
```
- **Explanation**: The `request.fullpath` is passed to `root_url` and used in a redirect. If an attacker crafts a URL like `http://victim.com/?url=http://evil.com` (or manipulates the path to include external URLs), the redirect could send users to an external malicious site after authentication. This can be used for phishing or credential theft. The redirect target should be validated to ensure it's internal.

### [MEDIUM] Unrestricted analytics logging (potential data leakage)
- **File**: `app/controllers/application_controller.rb:55`
- **CWE**: CWE-200
- **Evidence**:
```ruby
Analytics.create({ ip_address: request.remote_ip, referrer: request.referrer, user_agent: request.user_agent})
```
- **Explanation**: The `create_analytic` method logs the referrer and user-agent for every request without any sanitization or rate limiting. An attacker can inject malicious content (e.g., XSS payloads) into the `referrer` or `user_agent` fields, which may be rendered later in an admin dashboard without proper escaping, leading to stored XSS. Additionally, logging sensitive referrer URLs could expose internal paths or query parameters to unauthorized viewers of the analytics data.

### [LOW] Insecure default URL options
- **File**: `app/controllers/application_controller.rb:14-15`
- **CWE**: CWE-319
- **Evidence**:
```ruby
ActionMailer::Base.default_url_options[:protocol] = request.protocol
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: The mailer URL options are set based on the incoming request's protocol and host. If the application is accessed over HTTP (not HTTPS), emails will contain HTTP links, potentially exposing sensitive links (e.g., password reset tokens) in transit. This can lead to session hijacking or token leakage if an attacker intercepts the email or the link is clicked over an insecure connection.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Remote Code Execution via Unsafe Constantize
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94 (Code Injection)
- **Evidence**:
```ruby
file = params[:type].constantize.new(path)
```
- **Explanation**: The `params[:type]` parameter is directly passed to `constantize`, which converts a string to a Ruby class constant. An attacker can supply any class name (e.g., `Kernel`, `IO`, `File`, or any class with a `new` method) to instantiate arbitrary objects. Combined with the `path` parameter, this can lead to arbitrary file read/write, command execution (e.g., via `Kernel` or `IO`), or other severe impacts. The `rescue` block only redirects on error, so successful exploitation is silent. This is a classic unsafe deserialization/constantize vulnerability.

### [HIGH] Path Traversal in File Download
- **File**: `app/controllers/benefit_forms_controller.rb:11-13`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: The `params[:name]` is used directly as a file path without any sanitization or validation. An attacker can supply `../../../../etc/passwd` or similar to read arbitrary files from the server. Even though `send_file` is used, the attacker can download sensitive files (e.g., database configs, source code, credentials). The `constantize` call also allows bypassing any file-type restrictions by using a class like `File` that accepts arbitrary paths.

### [MEDIUM] Reflected XSS via File Upload Error Messages
- **File**: `app/controllers/benefit_forms_controller.rb:40`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```ruby
flash.now[:error] = "Invalid file type. Accepted formats: PDF, DOC, DOCX, JPG, PNG. You uploaded: #{file_extension}"
```
- **Explanation**: The `file_extension` is derived from the user-controlled `file.original_filename` and is interpolated into the flash message without sanitization. If the filename contains HTML/JavaScript (e.g., `"><script>alert(1)</script>.pdf`), the extension extraction may include malicious content that gets rendered in the view, leading to stored/reflected XSS. The flash message is displayed to the user without escaping in the view template.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `params[:user]` parameter is Base64-decoded and passed directly to `Marshal.load`, which deserializes arbitrary Ruby objects from untrusted input. An attacker can craft a malicious serialized Ruby object that executes arbitrary code (e.g., via `Gem::Installer` or `ERB` gadgets) when deserialized. Since this controller skips authentication (`skip_before_action :authenticated`), the endpoint is publicly accessible, allowing remote code execution with the privileges of the Rails application. This is a critical vulnerability that can lead to full server compromise.

### [HIGH] Insecure Password Reset Token Generation (Weak Hash + Predictable Format)
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-328
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The password reset token is composed of the user ID and an MD5 hash of the user's email. MD5 is cryptographically broken and susceptible to collision attacks, and the token format is predictable. An attacker who knows or can guess a user's email address (common for public users) can compute the MD5 hash offline and forge a valid token for any user ID. This allows an attacker to reset any user's password without authorization, leading to account takeover.

### [HIGH] Stored XSS via Flash Message with Unsafe HTML
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The `params[:email]` is interpolated into a string and marked as `html_safe`, which prevents Rails from escaping it. An attacker can submit a crafted email parameter containing HTML/JavaScript (e.g., `<script>alert(1)</script>`) that will be rendered unescaped in the flash message on the next page load. This results in stored XSS, allowing arbitrary script execution in the victim's browser, potentially leading to session hijacking or other client-side attacks.

### [MEDIUM] User Enumeration via Password Reset Response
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
- **Explanation**: The application returns different responses depending on whether the email exists in the system: a success message ("Password reset email sent") for valid emails and an error message ("There was an issue...") for invalid ones. An attacker can enumerate valid user email addresses by observing these distinct responses, which can be used for targeted phishing or credential-stuffing attacks.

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
- **Explanation**: The `destroy` action retrieves a `Pay` record directly by the `id` parameter without verifying that the record belongs to the currently authenticated user (`current_user`). An attacker can delete any other user's direct deposit information by guessing or enumerating `id` values. This is a broken access control vulnerability that allows unauthorized deletion of sensitive financial data.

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
- **Explanation**: This endpoint accepts an arbitrary encrypted value from the client and returns the decrypted plaintext. There is no authorization check to ensure the requester owns the data, and no validation that the value is a legitimate encrypted bank account number. An attacker who obtains any encrypted value (e.g., from a database leak, logs, or another user's session) can decrypt it. Additionally, this endpoint could be abused as a decryption oracle to test candidate ciphertexts. The exposure of decrypted bank account numbers is a critical data confidentiality breach.

### [MEDIUM] Mass Assignment / Unvalidated Input in Pay Creation
- **File**: `app/controllers/pay_controller.rb:9-14`
- **CWE**: CWE-915
- **Evidence**:
```ruby
pay = Pay.new(
  bank_account_num: params[:bank_account_num],
  bank_routing_num: params[:bank_routing_num],
  percent_of_deposit: params[:dd_percent],
  user_id: current_user.id
)
```
- **Explanation**: The parameters `bank_account_num`, `bank_routing_num`, and `percent_of_deposit` are taken directly from user input without any validation, sanitization, or format checks. While `user_id` is correctly set to the current user, the financial data fields are not validated. An attacker could submit malformed or oversized values, potentially causing database errors, or inject unexpected data types. More importantly, there is no server-side validation that `percent_of_deposit` is within a valid range (e.g., 0-100), which could lead to business logic abuse. The lack of strong parameter validation for sensitive financial data is a security weakness.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect in login redirect parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The `url` parameter is taken directly from user input and used as the redirect destination after successful login. An attacker can craft a link like `https://victim.com/login?url=https://evil.com` and, after the victim logs in, they will be redirected to the attacker-controlled site. This can be used for phishing (e.g., a fake "session expired" page) or to steal authentication tokens if the redirect is combined with other attacks. The `new` action also stores this parameter in `@url` and renders it, potentially enabling further abuse.

### [MEDIUM] Unhandled exception leads to information disclosure in error flash
- **File**: `app/controllers/sessions_controller.rb:16-18,28`
- **CWE**: CWE-209
- **Evidence**:
```ruby
rescue RuntimeError => e
  # don't do ANYTHING
end
...
flash[:error] = e.message
```
- **Explanation**: If `User.authenticate` raises a `RuntimeError` (e.g., due to a database failure or unexpected input), the exception message is stored in `e` and later displayed to the user via `flash[:error]`. This can leak internal error details (database errors, stack traces, or sensitive system information) to unauthenticated users. An attacker could trigger such errors by sending malformed input to expose internal implementation details, aiding further attacks.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via catastrophic backtracking in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The regex contains nested quantifiers (`([a-zA-Z0-9_\-\.]+)` followed by `(([a-zA-Z0-9\-]+\.)+)`) that can cause catastrophic backtracking when processing crafted input like `a@a.a.a.a.a...` (many repeated segments). An unauthenticated attacker can send a request to `/tutorials/redos_email` with a malicious `email` parameter, causing the server to spend significant CPU time attempting to match the pattern. While Rails 8's `Regexp.timeout` (1 second) prevents infinite hangs, the attacker can still tie up server resources with repeated requests, leading to denial of service. The endpoint is publicly accessible (no authentication required).

### [HIGH] ReDoS via nested quantifiers in username validation regex
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
username_pattern = /^(a+)+$/
```
- **Explanation**: This is the canonical ReDoS pattern. The nested quantifiers `(a+)+` cause exponential backtracking when the input is a long string of `a` characters followed by a non-matching character (e.g., `"a" * 30 + "!"`). An unauthenticated attacker can send a request to `/tutorials/redos_username` with a malicious `username` parameter, causing the server to consume excessive CPU. Even with `Regexp.timeout` set to 1 second, an attacker can send many concurrent requests to exhaust server resources, resulting in denial of service. The endpoint is publicly accessible (no authentication required).

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` parameter is interpolated directly into a SQL string without sanitization or parameterization. An attacker can craft a malicious `id` value (e.g., `1' OR '1'='1`) to manipulate the query, potentially retrieving arbitrary user records or bypassing access controls. Since this is in the `update` action, an attacker could target any user ID and modify their account (including setting `admin` to `true` via `user_params_without_password`). This is a classic SQL injection leading to data breach and privilege escalation.

### [HIGH] Mass Assignment - Privilege Escalation via `admin` attribute
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: The `admin` attribute is explicitly permitted in the strong parameters. Any authenticated user can send a `PUT/PATCH` request to the `update` action with `user[admin]=true` and escalate their privileges to administrator. Combined with the SQL injection above, this allows full account takeover and administrative control.

### [HIGH] Insecure Direct Object Reference (IDOR) in update action
- **File**: `app/controllers/users_controller.rb:29-32`
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
if user
  user.update(user_params_without_password)
```
- **Explanation**: The `update` action uses the `id` from `params[:user][:id]` without verifying that the current user owns that account. Any authenticated user can modify another user's profile (email, admin flag, name) by supplying a different `user[id]` value. There is no authorization check (e.g., `current_user.id == params[:user][:id]`). This allows account takeover and privilege escalation.

### [MEDIUM] Insecure Session Management - Session Fixation
- **File**: `app/controllers/users_controller.rb:13`
- **CWE**: CWE-384
- **Evidence**:
```ruby
session[:user_id] = user.id
```
- **Explanation**: The session is not regenerated after login (`reset_session` is not called). If an attacker can set a victim's session ID (e.g., via a subdomain or other session fixation vector), the victim will authenticate with the attacker's session ID, allowing the attacker to hijack the session. This is a session fixation vulnerability.

### [MEDIUM] Mass Assignment in User Creation
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` allows all parameters to be mass-assigned during user creation. An attacker can register with `user[admin]=true` to create an admin account immediately. This is a critical privilege escalation vector during signup.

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
- **Explanation**: The controller only checks whether the requested user exists and is not an admin. It does not verify that the currently logged-in user is authorized to view the work information of the target user. Any authenticated (or even unauthenticated, depending on the application's global auth settings) user can access `/work_info?user_id=<any_non_admin_id>` and view the work info of any non-admin user. The check `@user.admin` only blocks access to admin users, but does not enforce that the requester is the same user or has appropriate permissions. An attacker can enumerate user IDs and access sensitive work information of other employees. The impact is unauthorized disclosure of personal/work data.

## app/models/benefits.rb

### [CRITICAL] Command Injection via unsanitized filename in system() call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `file.original_filename` is directly interpolated into a shell command without any sanitization or quoting. An attacker can upload a file with a malicious filename containing shell metacharacters (e.g., `; rm -rf /`, `$(whoami)`, backticks, etc.). When `backup == "true"`, the `system()` call executes the crafted command, leading to arbitrary command execution on the server with the application's privileges. This is a critical remote code execution vulnerability. Additionally, the `full_file_name` path is also unsanitized, but the primary injection vector is the filename in the `cp` command.

### [HIGH] Path Traversal via unsanitized filename in file write
- **File**: `app/models/benefits.rb:6-7`
- **CWE**: CWE-22
- **Evidence**:
```ruby
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
```
- **Explanation**: The `file.original_filename` is used directly to construct the file path without sanitization. An attacker can supply a filename containing path traversal sequences (e.g., `../../../../etc/somefile`) to write arbitrary files to any location the application has write access to. This can lead to arbitrary file write, potentially overwriting critical system files, web application files, or creating webshells for further compromise. The `wb+` mode also allows overwriting existing files.

### [MEDIUM] Unrestricted File Upload (Arbitrary File Write)
- **File**: `app/models/benefits.rb:4-9`
- **CWE**: CWE-434
- **Evidence**:
```ruby
def self.save(file, backup = false)
  data_path = Rails.root.join("public", "data")
  full_file_name = "#{data_path}/#{file.original_filename}"
  f = File.open(full_file_name, "wb+")
  f.write file.read
  f.close
```
- **Explanation**: The method accepts any uploaded file without validating its content type, extension, or size. An attacker can upload executable files (e.g., `.rb`, `.php`, `.html` with scripts) to the `public/data` directory. If the web server serves files from this directory, the attacker can upload a malicious script and execute it by accessing it via the web, leading to remote code execution or stored XSS. Even without direct execution, arbitrary file upload can be used for phishing, malware distribution, or further attacks.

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
- **Explanation**: MD5 is a cryptographically broken hash function that is vulnerable to collision attacks and can be cracked at high speed (billions of hashes per second with GPUs). An attacker who obtains the password database can trivially reverse the hashes using rainbow tables or brute-force attacks, exposing all user passwords. This is a critical authentication weakness.

### [HIGH] Insecure authentication error messages (user enumeration)
- **File**: `app/models/user.rb:44,48`
- **CWE**: CWE-204 (Observable Response Discrepancy)
- **Evidence**:
```ruby
raise "#{email} doesn't exist!" if !(user)
...
raise "Incorrect Password!"
```
- **Explanation**: The `authenticate` method raises different error messages for a non-existent email versus an incorrect password. An attacker can enumerate valid user accounts by attempting login with various emails and observing which error message is returned. This facilitates targeted attacks (e.g., credential stuffing, phishing).

### [MEDIUM] Weak authentication token generation
- **File**: `app/models/user.rb:59-66`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```ruby
def generate_token(column)
  loop do
    self[column] = Encryption.encrypt_sensitive_value(self.id)
    break unless User.exists?(column => self[column])
  end
  self.save!
end
```
- **Explanation**: The authentication token is generated by encrypting the user's numeric `id` (likely with a deterministic encryption scheme). This means tokens are predictable and reversible if the encryption key is known or if the encryption is weak. An attacker who can guess or obtain a user's ID can forge a valid auth token, leading to account takeover. The token should be a cryptographically secure random value (e.g., `SecureRandom.hex`).

## app/models/work_info.rb

### [HIGH] Use of static key and predictable IV for encryption
- **File**: `app/models/work_info.rb:12-27`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-329 (Not Using a Random IV with CBC Mode)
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

def key
  raise "Key Missing" unless KEY.present?
  KEY
end
```
- **Explanation**: The encryption uses a hardcoded `KEY` constant (referenced as `KEY` in `key` method) for all records. Additionally, the IV is reused per user (stored in `key_management`) and is not randomly generated per encryption operation. With CBC mode, reusing the same IV and key for multiple encryptions of the same plaintext (e.g., SSN) leaks information and allows known-plaintext attacks. An attacker with access to the database and the hardcoded key (which may be in source code or environment) can decrypt all SSNs. Even without the key, IV reuse in CBC can lead to plaintext recovery if the attacker can observe multiple ciphertexts. The `last_four` method also calls `decrypt_ssn` without handling exceptions, potentially exposing errors. This is a critical cryptographic weakness for sensitive PII (SSN).

### [MEDIUM] Sensitive data exposure via `last_four` method
- **File**: `app/models/work_info.rb:8-10`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```ruby
def last_four
  "***-**-" << self.decrypt_ssn[-4, 4]
end
```
- **Explanation**: The `last_four` method decrypts the full SSN and returns the last four digits. If this method is called in a context where the result is logged, rendered in an API response, or exposed via error messages, it could leak partial SSN data. More critically, the method does not handle decryption failures (e.g., if `encrypted_ssn` is nil or corrupted), which could raise exceptions that leak stack traces or internal state. While the last four digits are often considered less sensitive, combined with the weak encryption above, this increases the attack surface. An attacker who can trigger this method (e.g., via a serialized object or a view) could potentially brute-force the full SSN if they have access to the encrypted data and the weak key/IV scheme.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled first name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The `current_user.first_name` is user-controlled data (set during registration or profile update). Calling `.html_safe` marks it as safe HTML, bypassing Rails' default output escaping. An attacker can register with a first name containing malicious JavaScript (e.g., `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`). When any authenticated user (including the attacker or other users) views a page that renders this header, the script executes in their browser session, enabling session hijacking, account takeover, or other client-side attacks. The comment in the code explicitly acknowledges this dangerous pattern.

## app/views/sessions/new.html.erb

### [HIGH] Reflected DOM-based XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79 (Cross-Site Scripting)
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
- **Explanation**: An attacker can craft a URL like `https://victim.com/login#x=<script>alert(document.cookie)</script>`. When the victim visits this URL, the JavaScript extracts the value after `=` from the URL hash, decodes it, and writes it directly into the DOM using `document.write()`. Since the value is not sanitized or escaped, the attacker's script executes in the victim's browser context, allowing theft of session cookies, CSRF tokens, or other sensitive data, or performing actions on behalf of the victim. The `document.write()` call also overwrites the entire page content, making the attack more impactful. This is a classic DOM-based XSS vulnerability that bypasses server-side protections since the payload never reaches the server.

## config/initializers/constants.rb

### [HIGH] Hardcoded cryptographic secrets in source code
- **File**: `config/initializers/constants.rb:2-4`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The application uses a hardcoded salt (`ACCESS_TOKEN_SALT`) and initialization vector (`RG_IV`) for cryptographic operations. An attacker who obtains the source code (e.g., via public repository, leaked backup, or insider access) can use these static values to forge access tokens, decrypt sensitive data, or perform replay attacks. Since these values are never rotated and are identical across all deployments, any token or ciphertext generated with them is predictable. This directly undermines the security of authentication and encryption mechanisms relying on these constants.

## config/initializers/key.rb

### [HIGH] Hardcoded cryptographic key / secret
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```ruby
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The application defines a hardcoded secret key (`KEY`) in source code. Although the comment states it is only set in non-production environments, this key is committed to the repository and will be used in any development/staging environment that mirrors this code. If this key is used for encryption, signing, or authentication (e.g., Rails `secret_key_base`, message encryption, or API tokens), an attacker who obtains the source code (e.g., via public repo, leaked code, or insider access) can forge signed cookies, decrypt sensitive data, or impersonate users. Even in non-production, this is a concrete security weakness that can lead to full compromise if the same key is reused or if the environment is exposed. The code explicitly acknowledges this is insecure and should never be used in production, but the presence of a hardcoded key in source is a real vulnerability class.

## config/initializers/session_store.rb

### [MEDIUM] Insecure session cookie configuration (missing Secure flag, HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute) / CWE-1004 (Sensitive Cookie Without 'HttpOnly' Attribute)
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is configured with `httponly: false`, which explicitly disables the HttpOnly flag. This allows client-side JavaScript to access the session cookie, making it vulnerable to theft via XSS attacks. Additionally, the `secure` flag is not set, so the cookie will be transmitted over unencrypted HTTP connections, enabling session hijacking via network sniffing (e.g., on public Wi-Fi). An attacker who steals the session cookie can impersonate the victim and gain full access to their account. The fix is to set `httponly: true` and `secure: Rails.env.production?` (or always `true` in production).

## openshift-configs/Dockerfile

### [HIGH] Outdated Base Image with Known Vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: The base image `ruby:2.6.5` is severely outdated (Ruby 2.6 reached end-of-life in March 2022 and has known security vulnerabilities, including CVE-2021-41817, CVE-2021-41816, and CVE-2021-31799). Additionally, the `apt-get update` without version pinning in line 2 will install the latest available packages, which may introduce unexpected behavior or vulnerabilities. An attacker could exploit known Ruby vulnerabilities to achieve remote code execution or denial of service. The image should be updated to a currently supported Ruby version (e.g., 3.x) and use a more recent base image.

### [MEDIUM] Insecure File Permissions for OpenShift Container
- **File**: `openshift-configs/Dockerfile:9-10`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The `chmod -R g+rwX` grants group read/write/execute permissions to all files and directories in `/myapp`, including potentially sensitive files like `Gemfile.lock` and application source code. In OpenShift, the container runs with a random UID but group 0 (root group), so this makes all application files writable by any process in the group. If an attacker compromises any process running in the container, they can modify application code or configuration files, leading to code execution or data tampering. The permissions should be more restrictive (e.g., `g+rwX` only on directories, or use `chmod -R g+rX` and set specific write permissions only where needed).
