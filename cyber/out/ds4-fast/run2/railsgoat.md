
## Dockerfile

### [MEDIUM] Insecure container image base with outdated/known-vulnerable dependencies
- **File**: `Dockerfile:1`
- **CWE**: CWE-1035 (Use of Known Vulnerable Components)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: The image is pinned to `ruby:3.4.1` without a digest (e.g., `@sha256:...`), so the base image is mutable and may be replaced with a compromised or outdated version. More critically, `apt-get update` and `apt-get install` are run without pinning package versions, meaning the build will pull the latest available packages at build time. This introduces non-reproducible builds and can silently include packages with known vulnerabilities (e.g., in `nodejs` or `libpq-dev`). An attacker who can influence the package repository or who exploits a known CVE in an unpinned dependency could compromise the application container. The lack of a digest also means the image tag can be overwritten with a malicious image in a registry.

### [LOW] Missing non-root user in container
- **File**: `Dockerfile:9`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: The container runs as root by default (no `USER` directive). If the application has any vulnerability (e.g., RCE, path traversal), an attacker gains root access inside the container, which can lead to container escape or host compromise if the container is misconfigured. Running as a non-root user is a standard security hardening measure.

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
- **Explanation**: The `update_user` action uses `params[:user].to_unsafe_h` (or raw `params[:user]`) without strong parameters, allowing an attacker to submit arbitrary attributes in the `user` parameter. By including `"admin" => "true"` in the request body, any authenticated admin can escalate any user (including themselves) to admin privileges. Even worse, if the `User` model has other sensitive attributes (e.g., `email`, `role`, `account_id`), they can be modified. The comment in the code even acknowledges this vulnerability. An attacker with admin access can grant themselves or others full admin rights, leading to complete account takeover and data compromise.

### [HIGH] SQL Injection via Dynamic Field Selection
- **File**: `app/controllers/admin_controller.rb:10-17`
- **CWE**: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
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
- **Explanation**: The `analytics` action builds a comma-separated list of field names from `params[:field]` (via `custom_fields`) and passes them directly to `Analytics.hits_by_ip`. If this method interpolates the `fields` string into an SQL query (e.g., `SELECT #{fields} FROM analytics WHERE ip = ?`), an attacker can inject arbitrary SQL by sending `field` parameters containing malicious content like `*, (SELECT password FROM users)--`. This can lead to data exfiltration, modification, or deletion. The `params[:ip]` is also passed unsanitized, potentially enabling SQL injection if not parameterized.

### [MEDIUM] Insecure Direct Object Reference (IDOR) in User Deletion
- **File**: `app/controllers/admin_controller.rb:55-65`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
def delete_user
  user = User.find_by(id: params[:admin_id])
  if user && !(current_user.id == user.id)
    user.destroy
```
- **Explanation**: The `delete_user` action only checks that the target user is not the current user, but does not verify that the current user has the `admin` role. The `before_action :administrative` is only applied `if: :admin_param`, which checks `params[:admin_id] != "1"`. An attacker can bypass this by setting `admin_id=1` in the request, which skips the admin check entirely. This allows any authenticated user to delete arbitrary users (except themselves) by manipulating the `admin_id` parameter, leading to unauthorized account deletion and denial of service.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Insecure Direct Object Reference (IDOR) with Mass Assignment / Arbitrary Model Access
- **File**: `app/controllers/api/v1/mobile_controller.rb:9-11`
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
- **Explanation**: The `show` action allows an unauthenticated attacker to instantiate **any** Ruby class in the application via `params[:class].classify.constantize` and retrieve any record by ID. Combined with `skip_before_action :authenticated`, this exposes all data from any model (e.g., `User`, `Admin`, `CreditCard`, `Order`) without authentication. The `mobile_request?` check is trivially bypassed by setting `session[:mobile_param]` to `"1"` or using a User-Agent containing "ios"/"android". An attacker can enumerate IDs to dump the entire database.

### [CRITICAL] Remote Code Execution via Unsafe Constantize
- **File**: `app/controllers/api/v1/mobile_controller.rb:10,17`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-94 (Code Injection)
- **Evidence**:
```ruby
model = params[:class].classify.constantize
```
- **Explanation**: `constantize` on user-controlled input can resolve to arbitrary classes, including those with dangerous side effects when `.all` or `.find` is called. While direct RCE is not guaranteed, an attacker can invoke methods on any class (e.g., `File`, `Dir`, `Process`) that respond to `.all` or `.find`, potentially leading to file disclosure, command execution, or other severe impacts. This is a classic unsafe reflection vulnerability.

### [HIGH] Unauthenticated Data Exposure via Mass Assignment
- **File**: `app/controllers/api/v1/mobile_controller.rb:15-18`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```ruby
def index
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.all.to_json
  end
end
```
- **Explanation**: The `index` action returns **all** records from any model without authentication. An attacker can request `/api/v1/mobile?class=user` to dump all users, or target sensitive models like `Account`, `Payment`, etc. The `mobile_request?` filter is bypassable as described above. This is a direct data breach vector.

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
- **Explanation**: The application authenticates users by looking up a `auth_token` stored in a plain cookie. If the token is predictable, static, or not properly rotated, an attacker can forge or steal the cookie to impersonate any user. Additionally, the fallback to `session[:user_id]` without verifying the session's integrity (e.g., signed/encrypted session) could allow session fixation or manipulation. The use of `cookies[:auth_token]` (not `cookies.signed` or `cookies.encrypted`) means the token is visible and modifiable by the client, enabling token theft via XSS or network sniffing.

### [MEDIUM] Open redirect in authentication flow
- **File**: `app/controllers/application_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
redirect_to path and reset_session if !current_user
```
- **Explanation**: The `request.fullpath` is passed as a `url` parameter to `root_url` and then used in a redirect. If an unauthenticated user visits a URL like `http://victim.com/evil.com` or `http://victim.com//evil.com`, the redirect may send them to an external site controlled by the attacker. This can be leveraged for phishing attacks, credential theft, or bypassing security controls. The redirect target should be validated against a whitelist of internal paths.

### [MEDIUM] Unrestricted analytics logging (information disclosure)
- **File**: `app/controllers/application_controller.rb:55`
- **CWE**: CWE-200
- **Evidence**:
```ruby
Analytics.create({ ip_address: request.remote_ip, referrer: request.referrer, user_agent: request.user_agent})
```
- **Explanation**: This logs the referrer and user-agent for every request, including unauthenticated ones. The referrer may contain sensitive data (e.g., query parameters with tokens, PII, or internal URLs) that gets persisted in the database. An attacker who can access the analytics data (e.g., via SQL injection or a compromised admin account) could harvest this information. Additionally, the `user_agent` can be used for fingerprinting. This should be sanitized or restricted to authenticated users only.

### [LOW] Insecure sanitization function (stored XSS vector)
- **File**: `app/controllers/application_controller.rb:58-60`
- **CWE**: CWE-79
- **Evidence**:
```ruby
def sanitize_font(css)
  css
end
```
- **Explanation**: The `sanitize_font` method is exposed as a helper and simply returns the input unchanged. If this is used to render user-supplied CSS or font data in views (e.g., in style attributes or `<style>` tags), it allows injection of arbitrary CSS/HTML, potentially leading to stored XSS. An attacker could inject `</style><script>alert(1)</script>` or CSS-based exfiltration. The method should use a proper sanitizer (e.g., `Sanitize` gem or `ActionController::Base.helpers.sanitize`).

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Remote Code Execution via Unrestricted Constantize
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94 (Code Injection)
- **Evidence**:
```ruby
file = params[:type].constantize.new(path)
```
- **Explanation**: The `download` action takes the `type` parameter directly from user input and calls `.constantize` on it, which converts the string into a Ruby constant/class. An attacker can supply any class name (e.g., `File`, `Net::HTTP`, or any class with a constructor that accepts a path) to instantiate arbitrary objects. Combined with the `path` parameter, this can lead to arbitrary file read (e.g., `File.new("/etc/passwd")`), SSRF (e.g., `Net::HTTP.new("http://internal")`), or potentially RCE if a dangerous class is instantiated. The `rescue` block only redirects on error, so successful exploitation returns the file content to the attacker.

### [HIGH] Path Traversal in File Download
- **File**: `app/controllers/benefit_forms_controller.rb:11-13`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: The `name` parameter is used directly as a file path without any sanitization or validation. An attacker can supply `../../../../etc/passwd` as the `name` parameter to read arbitrary files from the server. Since `send_file` will serve the file content, this allows reading sensitive system files, application source code, or credentials. The `type` parameter can be set to `File` to instantiate a `File` object with the malicious path.

### [MEDIUM] Reflected XSS via File Extension in Error Message
- **File**: `app/controllers/benefit_forms_controller.rb:40`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```ruby
flash.now[:error] = "Invalid file type. Accepted formats: PDF, DOC, DOCX, JPG, PNG. You uploaded: #{file_extension}"
```
- **Explanation**: The `file_extension` is derived from the user-controlled `file.original_filename` and is interpolated into the flash message without sanitization. If the flash message is rendered without HTML escaping (e.g., using `raw` or `html_safe` in the view), an attacker can upload a file named `test.html<script>alert(document.cookie)</script>` to inject arbitrary JavaScript. This can lead to session hijacking or other client-side attacks.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `params[:user]` parameter is Base64-decoded and passed directly to `Marshal.load`, which deserializes arbitrary Ruby objects from untrusted input. An attacker can craft a malicious serialized Ruby object that executes arbitrary code (e.g., via `Gem::Installer` or `ERB` gadgets) when deserialized. Since this controller skips authentication (`skip_before_action :authenticated`), the endpoint is publicly accessible, allowing remote code execution with the privileges of the Rails application. This is a critical vulnerability.

### [HIGH] Broken Authentication / Password Reset Token Weakness
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-330
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The password reset token is generated using only the user ID and an MD5 hash of the user's email address. MD5 is cryptographically broken, and the email address is often known or guessable (e.g., from public data or enumeration). An attacker can compute the token for any user by knowing their email and ID (which is often sequential). This allows an attacker to reset any user's password without authorization, leading to account takeover. Additionally, the token is not time-limited or invalidated after use.

### [MEDIUM] Stored XSS via Flash Message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The `params[:email]` is interpolated into a string and marked as `html_safe`, which prevents Rails from escaping it. If an attacker submits a crafted email parameter containing HTML/JavaScript (e.g., `<script>alert(1)</script>`), it will be rendered as raw HTML in the flash message on the next page load. This can lead to stored XSS, allowing an attacker to execute arbitrary JavaScript in the context of the victim's browser, potentially stealing session cookies or performing actions on behalf of the user.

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
- **Explanation**: The application reveals whether an email address is registered by returning different flash messages ("Password reset email sent" vs. "There was an issue...") and different HTTP status codes (redirect vs. 200). An attacker can enumerate valid user email addresses by observing these differences, which can be used for targeted phishing or credential-stuffing attacks.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference (IDOR) in `destroy` action
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
def destroy
  pay = Pay.find_by_id(params[:id])
  if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action retrieves a `Pay` record directly from the `params[:id]` without verifying that the record belongs to the currently authenticated user (`current_user`). An authenticated attacker can delete any other user's direct deposit information by guessing or enumerating `id` values. This is a broken access control vulnerability that allows unauthorized deletion of sensitive financial data.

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
- **Explanation**: This endpoint accepts an arbitrary encrypted value from the client and returns the decrypted plaintext. There is no authorization check to ensure the requester owns the encrypted data, and no validation that the value is a legitimate encrypted bank account number. An attacker who obtains any encrypted value (e.g., through a previous data breach, log leakage, or by guessing) can decrypt it via this endpoint. Additionally, this endpoint could be abused as a decryption oracle to test candidate ciphertexts. This exposes sensitive financial data (bank account numbers) to unauthorized parties.

### [MEDIUM] Mass Assignment / Unvalidated Input in `update_dd_info`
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
- **Explanation**: The `percent_of_deposit` parameter is taken directly from user input without validation. An attacker could set an arbitrary percentage (e.g., 1000 or negative values) that may cause incorrect fund distribution or application logic errors. More critically, if the `Pay` model has additional attributes (e.g., `active`, `verified`), the explicit assignment prevents mass assignment, but the lack of validation on `percent_of_deposit` allows business logic abuse. While not directly exploitable for code execution, it can lead to financial misconfiguration.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect in login redirect parameter
- **File**: `app/controllers/sessions_controller.rb:12,26`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The `url` parameter is taken directly from user input and used as the redirect target after successful authentication. An attacker can craft a login link like `https://victim.com/login?url=https://evil.com` and, after the victim logs in, they will be redirected to the attacker-controlled site. This can be used for phishing (e.g., presenting a fake "session expired" page) or to steal the victim's session token if the redirect URL is crafted to include it. The `redirect_to` in Rails will follow external URLs unless restricted with `allow_other_host: false` or an allowlist.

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
- **Explanation**: If `User.authenticate` raises a `RuntimeError` (e.g., due to a database failure or unexpected internal error), the exception message is stored in `e` and later displayed to the user via `flash[:error]`. This can leak internal error details (database connection strings, stack traces, or internal logic) to unauthenticated users. An attacker could trigger such errors by sending malformed input or causing resource exhaustion, then read the error message to gain insight into the application's internals for further attacks.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via catastrophic backtracking in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The regex contains nested quantifiers (`([a-zA-Z0-9_\-\.]+)` followed by `(([a-zA-Z0-9\-]+\.)+)`) that can cause catastrophic backtracking when processing crafted input like `a@a.a.a.a...` with many repeated characters. An unauthenticated attacker can send a long string to the `redos_email` endpoint (which skips authentication via `skip_before_action :authenticated`) to consume CPU resources. While Rails 8's `Regexp.timeout` limits the hang to 1 second, repeated requests can still cause denial of service by exhausting server resources.

### [HIGH] ReDoS via nested quantifiers in username validation
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
username_pattern = /^(a+)+$/
```
- **Explanation**: This is the canonical ReDoS pattern. The nested quantifiers `(a+)+` cause exponential backtracking on input like `"a"*30 + "!"`. The `redos_username` endpoint is publicly accessible (authentication is skipped) and accepts arbitrary user input. An attacker can send a long string of 'a's followed by a non-matching character to trigger catastrophic backtracking, consuming CPU for up to 1 second per request (Rails 8 timeout). Multiple concurrent requests can effectively DoS the application.

### [MEDIUM] Missing Subresource Integrity (SRI) on CDN assets
- **File**: `app/controllers/tutorials_controller.rb:117` (referenced in `app/views/layouts/application.html.erb`)
- **CWE**: CWE-829
- **Evidence**:
```ruby
location: "app/views/layouts/application.html.erb",
description: "CDN assets loaded without integrity checks",
impact: "If CDN is compromised, malicious code can be injected",
```
- **Explanation**: The application loads third-party JavaScript/CSS from CDNs without SRI attributes. If the CDN is compromised (as in the British Airways Magecart attack), malicious code can be injected into the application, leading to data theft, session hijacking, or other client-side attacks. This is a supply chain vulnerability that affects all users of the application.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` parameter is interpolated directly into a SQL string without sanitization or parameterization. An attacker can craft a malicious `id` value (e.g., `1' OR '1'='1`) to manipulate the query, potentially retrieving arbitrary user records or bypassing access controls. This can lead to unauthorized data access, privilege escalation, or data exfiltration.

### [HIGH] Mass Assignment – Privilege Escalation via `admin` Parameter
- **File**: `app/controllers/users_controller.rb:50-55`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end

def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: Both `user_params` (used in `create`) and `user_params_without_password` (used in `update`) explicitly permit the `admin` attribute. An attacker can set `admin=true` in the request parameters to create or update a user with administrative privileges. This allows full privilege escalation and unauthorized access to admin-only functionality.

### [HIGH] Insecure Direct Object Reference (IDOR) in User Update
- **File**: `app/controllers/users_controller.rb:26-45`
- **CWE**: CWE-639
- **Evidence**:
```ruby
def update
  user = User.where("id = '#{params[:user][:id]}'")[0]
  if user
    user.update(user_params_without_password)
    ...
```
- **Explanation**: The `update` action uses the `id` from `params[:user][:id]` to fetch the user record without verifying that the current user is authorized to modify that record. An authenticated attacker can change the `id` parameter to target any user (including admins) and modify their email, name, or admin status. Combined with the mass assignment issue, this allows full account takeover and privilege escalation.

### [MEDIUM] Insecure Session Management – No Session Expiration or Regeneration
- **File**: `app/controllers/users_controller.rb:13`
- **CWE**: CWE-613
- **Evidence**:
```ruby
session[:user_id] = user.id
```
- **Explanation**: After user creation, the session is set without regenerating the session ID, which could allow session fixation attacks. Additionally, there is no session expiration or timeout mechanism visible, increasing the risk of session hijacking if a session token is stolen.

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
- **Explanation**: The controller only checks whether the requested user exists and is not an admin. It does not verify that the currently logged-in user is authorized to view the work information of the target user. Any authenticated (or even unauthenticated, depending on the application's global auth settings) user can access `/work_info?user_id=<any_non_admin_user_id>` and view the work information of any non-admin user. The check `@user.admin` only blocks access to admin users, but does not enforce that the requester is the same user or has appropriate permissions. An attacker can enumerate user IDs and access sensitive work details of other employees. The fix should include a check like `current_user == @user` or an explicit authorization policy (e.g., Pundit/CanCanCan).

## app/models/benefits.rb

### [CRITICAL] Command Injection via unsanitized filename in system() call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `file.original_filename` is directly interpolated into a shell command passed to `system()`. An attacker can upload a file with a malicious filename containing shell metacharacters (e.g., `; rm -rf /`, `$(whoami)`, backticks, `|`). When `backup == "true"`, the `cp` command is executed with the attacker-controlled filename, leading to arbitrary command execution on the server with the application's privileges. This is a critical remote code execution vulnerability.

### [HIGH] Path Traversal via unsanitized filename in file write
- **File**: `app/models/benefits.rb:6-7`
- **CWE**: CWE-22
- **Evidence**:
```ruby
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
```
- **Explanation**: The `file.original_filename` is used directly to construct the file path without sanitization. An attacker can upload a file with a name like `../../../../etc/cron.d/malicious` or `..%2f..%2f...` to write arbitrary files outside the intended `public/data` directory. This can lead to arbitrary file write, potentially overwriting system files, creating web shells, or modifying application code, resulting in full server compromise.

### [HIGH] Arbitrary File Write / Overwrite via unsanitized filename
- **File**: `app/models/benefits.rb:6-8`
- **CWE**: CWE-434
- **Evidence**:
```ruby
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: The application writes uploaded file content to a path derived from the user-controlled `original_filename` without any validation of file type, extension, or content. An attacker can upload a malicious file (e.g., an executable script, HTML with JavaScript, or a `.php`/`.erb` file) to the `public/data` directory. If the web server serves files from this directory, the attacker can achieve stored XSS, execute server-side code, or serve malicious content to other users. The lack of file type restrictions and the use of `wb+` (which overwrites existing files) increases the impact.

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
- **Explanation**: MD5 is a cryptographically broken hash function that is vulnerable to collision attacks and can be cracked at high speed using GPU-based tools (e.g., hashcat) or rainbow tables. An attacker who obtains the password database can trivially recover plaintext passwords, especially for common or short passwords. This is a critical authentication weakness.

### [HIGH] Weak authentication token generation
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
- **Explanation**: The authentication token is generated by encrypting the user's numeric `id` (likely with a deterministic encryption scheme). This means tokens are predictable and reversible—an attacker who knows or guesses a user's ID can compute their auth token, or can decrypt a token to obtain the user ID. This allows session hijacking or account takeover. The token should be a cryptographically secure random value (e.g., `SecureRandom.hex`).

### [MEDIUM] Insecure password comparison
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-208 (Observable Timing Discrepancy)
- **Evidence**:
```ruby
if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: Using the `==` operator for password comparison is not constant-time, allowing timing attacks to potentially reveal the password hash character by character. While MD5 is already broken, this compounds the issue. Use `ActiveSupport::SecurityUtils.secure_compare` instead.

### [MEDIUM] Weak email validation regex
- **File**: `app/models/user.rb:13`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```ruby
validates_format_of :email, with: /.+@.+\..+/i
```
- **Explanation**: The regex is overly permissive and does not properly validate email format (e.g., it accepts `a@b..c` or `a@b.c.`). This could allow malformed emails to be stored, potentially leading to email-based attacks (e.g., phishing, account enumeration) or bypassing email verification logic. Use a proper email validation library or stricter regex.

## app/models/work_info.rb

### [HIGH] Use of static key and predictable IV for encryption
- **File**: `app/models/work_info.rb:12-27`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-329 (Not Using an Unpredictable IV)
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
- **Explanation**: The encryption uses a single global `KEY` constant (likely hardcoded in the application) for all records, and the IV is either nil (in which case OpenSSL uses a zero IV) or derived from `key_management.iv` which is not validated for uniqueness or randomness. If the IV is nil, the same plaintext SSN will always produce the same ciphertext, enabling frequency analysis and pattern matching. If the key is hardcoded, an attacker who obtains the source code (or the constant) can decrypt all SSNs. Additionally, the `iv` method raises an exception if no IV exists, but the `encrypt_ssn` method is commented out (`#before_save :encrypt_ssn`), meaning SSNs may be stored in plaintext. This is a critical flaw in protecting sensitive PII.

### [HIGH] Sensitive data stored in plaintext due to disabled encryption callback
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-311 (Missing Encryption of Sensitive Data)
- **Evidence**:
```ruby
#before_save :encrypt_ssn
```
- **Explanation**: The `before_save` callback that would encrypt the SSN is commented out. As a result, the `SSN` attribute is stored in plaintext in the database. An attacker with database access (e.g., via SQL injection, backup theft, or insider threat) can read all Social Security Numbers directly. This is a critical data breach risk.

### [MEDIUM] Insecure cryptographic mode (CBC) without authentication
- **File**: `app/models/work_info.rb:39-41`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```ruby
def cipher_type
  "aes-256-cbc"
end
```
- **Explanation**: AES-CBC is used without any message authentication (e.g., HMAC or GCM). This allows padding-oracle attacks if an attacker can submit modified ciphertexts to the `decrypt_ssn` method (e.g., via a web endpoint that calls it). Even without a direct oracle, CBC is vulnerable to bit-flipping attacks that can alter decrypted plaintext. For sensitive data like SSNs, an authenticated encryption mode (AES-GCM) should be used.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled first name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The `first_name` attribute of the current user is rendered with `.html_safe`, which bypasses Rails' automatic HTML escaping. If an attacker can set their `first_name` to contain malicious JavaScript (e.g., via the account settings/profile update functionality), the payload will be executed in the browser of any authenticated user who views a page containing this header. This is a stored XSS vulnerability that can lead to session hijacking, account takeover, or other client-side attacks. The comment in the code even acknowledges the risky use of `html_safe`. The fix is to remove `.html_safe` and let Rails escape the output by default.

## app/views/sessions/new.html.erb

### [HIGH] Reflected DOM-based XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```erb
<script>
  // support for multiple languages coming soon!
  try {
    var hashParam = location.hash.split("#")[1];
    if (hashParam) {
      var paramName = hashParam.split('=')[0];
      var paramValue = decodeURIComponent(hashParam.split('=')[1]);
      // VULNERABLE: Directly writing user input to DOM
      document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
    }
  } catch(err) {
    // Silently fail
  }
</script>
```
- **Explanation**: The script reads the URL fragment (hash) and extracts the value after `=`, then writes it directly into the DOM using `document.write()` without any sanitization or encoding. An attacker can craft a URL like `https://victim.com/login#x=<script>alert(document.cookie)</script>` (URL-encoded). When the victim visits this link, the `paramValue` will contain the attacker's payload, which is injected into the page and executed in the victim's browser context. This allows the attacker to steal session cookies, perform actions on behalf of the user, or deface the page. The `document.write` call is particularly dangerous because it can be used to inject arbitrary HTML/JavaScript that executes immediately.

## config/initializers/constants.rb

### [HIGH] Hardcoded cryptographic secrets in source code
- **File**: `config/initializers/constants.rb:2-4`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The application uses a hardcoded salt (`ACCESS_TOKEN_SALT`) and initialization vector (`RG_IV`) for cryptographic operations. An attacker who obtains the source code (e.g., via a public repository, leaked backup, or insider access) can derive the exact salt/IV used to generate access tokens or encrypt data. This allows them to forge valid access tokens, decrypt sensitive data, or perform offline brute-force attacks on token values. The secrets should be stored in environment variables or a secure secrets manager and rotated immediately.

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
- **Explanation**: The application defines a hardcoded secret key (`KEY`) directly in source code. Although the comment states this is for non-production environments, the constant is globally accessible and may be used for signing, encryption, or authentication in any environment where this initializer is loaded (e.g., staging, test, or if the environment check is misconfigured). An attacker who obtains the source code (e.g., via a public repository, leaked artifact, or insider) can use this key to forge signed cookies, decrypt sensitive data, or impersonate users. The key is also weak (a repeated numeric pattern), making it trivially guessable even without source access. This is a concrete, exploitable weakness that violates secure key management practices.

## config/initializers/session_store.rb

### [MEDIUM] Insecure session cookie configuration (missing Secure flag, HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute) / CWE-1004 (Sensitive Cookie Without 'HttpOnly' Attribute)
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is configured with `httponly: false`, which explicitly disables the HttpOnly flag. This allows client-side JavaScript to access the session cookie, making it vulnerable to theft via XSS attacks. Additionally, the `secure` flag is not set, meaning the cookie will be transmitted over unencrypted HTTP connections, allowing session hijacking via network sniffing (e.g., on public Wi-Fi). An attacker who steals the session cookie can impersonate the victim and gain full access to their account. The fix is to set `httponly: true` and `secure: Rails.env.production?` (or always `true` in production).

## openshift-configs/Dockerfile

### [HIGH] Outdated Base Image with Known Vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: The base image `ruby:2.6.5` is severely outdated (Ruby 2.6 reached end-of-life in March 2022 and has known security vulnerabilities, including CVE-2021-41817, CVE-2021-41816, and CVE-2021-31799). Additionally, the `apt-get update` without version pinning in line 2 will install the latest available packages, but the base OS image itself may contain unpatched vulnerabilities. An attacker could exploit known vulnerabilities in the Ruby runtime or underlying OS packages to achieve remote code execution or denial of service. The image should be updated to a currently supported Ruby version (e.g., 3.x) and regularly rebuilt with security patches.

### [MEDIUM] Insecure File Permissions for OpenShift Arbitrary UID Execution
- **File**: `openshift-configs/Dockerfile:9-10`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: While this configuration is intended to allow OpenShift's arbitrary user IDs to write to the application directory, it grants group-write permissions (`g+rwX`) to the entire `/myapp` directory tree. If the application runs with a compromised or malicious process, or if there is a path traversal vulnerability in the application, an attacker could modify application code or configuration files, leading to remote code execution or data tampering. The permissions should be more restrictive (e.g., only grant write access to specific directories like `/myapp/tmp` or `/myapp/log`) rather than the entire application directory.
