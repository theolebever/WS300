
## Dockerfile

### [HIGH] Container runs as root
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
...
ADD . /myapp
```
- **Explanation**: The image defines no `USER` directive, so the application process runs as root inside the container. A compromised application or container escape can therefore yield root-level control in the container, increasing impact and bypassing normal privilege separation.

### [MEDIUM] Entire build context copied into image
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the whole build context into the image. Unless a `.dockerignore` excludes them, files such as `.env`, credentials, private keys, `.git`, or local config are baked into image layers and become readable by anyone who can pull or inspect the image.

## app/controllers/admin_controller.rb

### [CRITICAL] Broken access control: admin check bypass via `admin_id == "1"` and excluded `get_user`
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
skip_before_action :has_info
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` authorization filter only runs when `params[:admin_id] != "1"`. Any non-admin (or unauthenticated, since `has_info` is skipped) request that sets `admin_id=1` skips the admin check entirely. Additionally, `get_user` is excluded from the filter altogether, and `skip_before_action :has_info` removes the authentication filter for the whole controller. As a result, `get_user`, `update_user`, `delete_user`, and `analytics` can be reached without admin privileges — e.g., `delete_user` with `admin_id=1` deletes user 1 (unless it is the caller), and `get_user` exposes arbitrary user records.

### [HIGH] Mass assignment of user attributes including `admin` role
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915
- **Evidence**:
```
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]

# Filter out password fields if blank to avoid validation errors
filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

user.update(filtered_params)
```
- **Explanation**: `params[:user]` is passed straight to `user.update` with no strong parameters and no attribute filtering (only blank passwords are rejected). An attacker who can reach `update_user` (e.g., via the access-control bypass above, or as any admin-adjacent user) can submit `user[admin]=true` (or any other writable attribute) and escalate their own or another account's privileges.

### [HIGH] SQL injection risk via user-controlled column list in analytics
- **File**: `app/controllers/admin_controller.rb:70`
- **CWE**: CWE-89
- **Evidence**:
```
def custom_fields
  params.require(:field).keys
end
...
fields = custom_fields.join(",")
...
@analytics = Analytics.hits_by_ip(params[:ip], fields)
```
- **Explanation**: The `field` parameter's keys are joined into a raw column list and passed to `Analytics.hits_by_ip`. Column names cannot be parameterized in SQL, so if the model interpolates `fields` into the query (the standard pattern for this code), an attacker can inject arbitrary SQL/column expressions via crafted `field` keys (e.g., `field[x]=1,(SELECT ...)`), leading to data exposure or manipulation of analytics data.

### [MEDIUM] Unauthenticated user record disclosure via `get_user`
- **File**: `app/controllers/admin_controller.rb:27`
- **CWE**: CWE-200
- **Evidence**:
```
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: `get_user` is explicitly excluded from the `administrative` filter and `has_info` is skipped, so any caller can pass any `admin_id` and retrieve that user's record (and admin flag). Additionally, a nil user (nonexistent id) raises `NoMethodError` on `@user.admin`, causing a 500 error.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Arbitrary class constantization from user input
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-94
- **Evidence**:
```
if params[:class]
  model = params[:class].classify.constantize
  respond_with model.find(params[:id]).to_json
end
```
- **Explanation**: `params[:class]` is attacker-controlled and is passed through `constantize`, which resolves any class/module name in the application (e.g. `User`, `AdminUser`, `Payment`, or any other model). An attacker can enumerate and instantiate arbitrary classes and then call `.find`/`.all` on them, bypassing any intended model restrictions. This is a code/object-instantiation injection primitive and can be chained to read or manipulate data outside the intended scope.

### [HIGH] Missing authentication and authorization (broken access control)
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-284
- **Evidence**:
```
skip_before_action :authenticated
before_action :mobile_request?
```
- **Explanation**: Authentication is explicitly skipped and the only remaining gate is `mobile_request?`, which is not an authorization check. Any unauthenticated client can reach `show`/`index` and, combined with the arbitrary `params[:class]`, read records from any model (`model.all.to_json` dumps entire tables). This is a broken access control / IDOR-style exposure of application data.

### [MEDIUM] Spoofable mobile-request gate
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-290
- **Evidence**:
```
def mobile_request?
  if session[:mobile_param]
    session[:mobile_param] == "1"
  else
    request.user_agent =~ /ios|android/i
  end
end
```
- **Explanation**: The only gate is a user-agent regex (`/ios|android/i`), which is trivially spoofed by any client, and the session branch trusts `session[:mobile_param]` without any server-side proof of a legitimate mobile client. The check provides no real access control and should not be relied on to restrict the endpoint.

_No vulnerabilities found._

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: `protect_from_forgery` is commented out, so no CSRF token validation is performed for state-changing requests. Any authenticated user can be tricked into submitting forged requests (e.g., via a malicious page) that perform actions in the application, since the session cookie is sent automatically.

### [MEDIUM] Host header injection in mailer URLs
- **File**: `app/controllers/application_controller.rb:14-15`
- **CWE**: CWE-644
- **Evidence**:
```
ActionMailer::Base.default_url_options[:protocol] = request.protocol
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: Email URLs are built from the attacker-controlled `Host`/`X-Forwarded-Host` headers. An attacker can send a request with a forged host header, causing emails generated by the app (password resets, notifications, etc.) to contain links pointing at an attacker-controlled domain, enabling phishing/credential theft.

### [MEDIUM] No-op `sanitize_font` helper
- **File**: `app/controllers/application_controller.rb:58-60`
- **CWE**: CWE-79
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The helper is named as a sanitizer but returns the input unchanged. If its output is rendered into a style attribute/stylesheet, attacker-controlled CSS (e.g., `expression()`, `url()`, or `@import`) can be injected, leading to CSS injection/XSS-adjacent attacks and UI manipulation.

### [MEDIUM] `administrative` check does not halt execution
- **File**: `app/controllers/application_controller.rb:34-38`
- **CWE**: CWE-862
- **Evidence**:
```
def administrative
  if !is_admin?
   redirect_to root_url
  end
end
```
- **Explanation**: `redirect_to` only halts the filter chain when called from a `before_action`. As a plain private method called inside an action, execution continues after the redirect, so the protected action body still runs for non-admin users — a broken access control pattern.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary class instantiation and arbitrary file read via `constantize` + unsanitized path
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22 (Path Traversal) / CWE-94 (Code Injection via constantize)
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:type]` is passed directly to `.constantize`, allowing an attacker to instantiate any class in the application's autoloadable/loaded namespace with the attacker-controlled `params[:name]` as the constructor argument. With `type=File`, `File.new(path)` opens any path on the server (e.g., `../../config/database.yml`, `/etc/passwd`), and `send_file` streams its contents back to the attacker. Other classes (e.g., `IO`, `URI`, or app-specific classes) can be abused for further impact. This is an unauthenticated-by-design arbitrary file read / potential code execution primitive.

### [HIGH] Uploaded files stored in `public/` and served directly without content validation
- **File**: `app/controllers/benefit_forms_controller.rb:57`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```ruby
file_extension = File.extname(file.original_filename).downcase
unless allowed_extensions.include?(file_extension)
```
```ruby
data_path = Rails.root.join("public", "data")
```
- **Explanation**: Only the filename extension is checked (`.pdf .doc .docx .jpg .jpeg .png`); file contents are never validated (no magic-byte/MIME sniffing), and the file is saved under `public/data`, which is served directly by the web server. An attacker can upload a polyglot or a file with a valid extension whose contents are dangerous (e.g., an HTML/JS payload disguised as `.png`, or a malicious document), and it will be reachable at a predictable public URL. Combined with the `download` action's lack of authorization checks, uploaded files are exposed to anyone who can guess/enumerate names.

### [MEDIUM] No authorization check on `download` / `index` actions
- **File**: `app/controllers/benefit_forms_controller.rb:9`
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```ruby
def download
  begin
    path = params[:name]
    file = params[:type].constantize.new(path)
    send_file file, disposition: "attachment"
```
- **Explanation**: The `download` action reads and returns any file path supplied by the caller with no check that the file belongs to `current_user` or that the user is authorized to access it. Any authenticated (or unauthenticated, depending on `ApplicationController`) user can download arbitrary files from the server, including other users' benefit forms.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via Marshal.load on user-controlled input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `user` parameter is base64-decoded and passed directly to `Marshal.load`. An unauthenticated attacker can supply a base64-encoded Marshal payload of an arbitrary Ruby object (e.g., a crafted object whose `init_with`/`_load` methods execute attacker-controlled code), achieving remote code execution. This is exploitable without any credentials.

### [HIGH] Predictable, non-expiring password reset token (MD5 of email)
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-330
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The reset token is `id-MD5(email)`. MD5 is a fast, unsalted, publicly known hash, so anyone who knows a victim's email address (or can enumerate emails via the forgot-password flow) can compute the token offline and call `confirm_token` to reset that user's password. Tokens also never expire and are not single-use, so a leaked token remains valid indefinitely.

### [HIGH] Password reset endpoint trusts attacker-supplied serialized user object
- **File**: `app/controllers/password_resets_controller.rb:8`
- **CWE**: CWE-639
- **Evidence**:
```
if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
  user.password = params[:password]
  user.save!
```
- **Explanation**: `reset_password` sets the password on whatever object `Marshal.load` produced, with no verification that the token was confirmed or that the user is authorized. Combined with the deserialization flaw, an attacker can reset any account's password (or execute arbitrary code) without a valid reset token.

### [MEDIUM] Stored/reflected XSS via html_safe flash message with unescaped user input
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is interpolated into a string marked `.html_safe`, bypassing Rails' output escaping. An attacker can submit a crafted email value containing HTML/JavaScript (e.g., `<script>...</script>`) and have it rendered unescaped in the flash message, executing script in the victim's browser (or in the attacker's own session).

### [LOW] Token validation crashes / fails open on missing user
- **File**: `app/controllers/password_resets_controller.rb:56`
- **CWE**: CWE-754
- **Evidence**:
```
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: If the token's numeric id does not match an existing user, `@user` is `nil` and `@user.email` raises `NoMethodError`, causing a 500 error. While not directly exploitable for privilege escalation, it is an unhandled error path on attacker-controlled input and can be used for denial of service / error-based probing.

## app/controllers/pay_controller.rb

### [HIGH] Missing ownership check on Pay deletion (IDOR)
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action loads a `Pay` by raw `params[:id]` and destroys it without verifying that the record belongs to `current_user`. Any authenticated user can enumerate IDs and delete other users' payment records, causing data loss/integrity damage.

### [HIGH] Arbitrary decryption endpoint (decryption oracle)
- **File**: `app/controllers/pay_controller.rb:38`
- **CWE**: CWE-321
- **Evidence**:
```
decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
respond_to do |format|
  format.json { render json: {account_num: decrypted || "No Data" } }
end
```
- **Explanation**: The endpoint decrypts whatever ciphertext the caller supplies and returns the plaintext. An attacker can submit arbitrary (or captured) encrypted values and receive the decrypted bank account numbers, exposing sensitive financial data. The endpoint should only decrypt values belonging to the current user (or not expose decryption at all).

## app/controllers/sessions_controller.rb

### [HIGH] Open redirect via unvalidated `url` parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The `url` parameter is taken directly from the request and passed to `redirect_to` after authentication. An attacker can craft a login link (e.g., `/sessions/new?url=https://evil.example/phish`) that, once the victim logs in, redirects them to an attacker-controlled site. This enables phishing/credential-harvesting flows and can be combined with the login form to lure users into attacker pages. The redirect target should be validated against an allowlist of local paths (e.g., only permit paths starting with `/` and not `//`).

### [MEDIUM] Permanent auth token cookie without explicit security attributes
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614
- **Evidence**:
```
if params[:remember_me]
  cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: When "remember me" is used, the raw `auth_token` is stored in a permanent cookie. The code does not explicitly set `secure`, `same_site`, or `httponly` attributes, and the token is persisted indefinitely. If the cookie is readable by client-side scripts or transmitted over plain HTTP, the long-lived token can be stolen and replayed. The cookie should be set with `httponly: true, secure: true, same_site: :strict` and a bounded expiry, and the token should be rotated/invalidated on logout.

_Note: `flash[:error] = e.message` at line 28 can raise a `NoMethodError` when `User.authenticate` returns `nil` without raising (leaving `e` undefined), but this is a robustness issue rather than a security vulnerability and is not reported._

## app/controllers/tutorials_controller.rb

### [MEDIUM] Unauthenticated ReDoS via nested quantifiers in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The pattern contains nested quantifiers (`(([a-zA-Z0-9\-]+\.)+)`), which cause exponential backtracking on crafted input. Because the controller skips authentication (`skip_before_action :authenticated`, line 4), any unauthenticated remote client can submit a long, adversarial `email` parameter and force the server to burn CPU for up to the Regexp.timeout (1s) per request, enabling resource exhaustion / denial of service when repeated.

### [MEDIUM] Unauthenticated ReDoS via nested quantifiers in username validation regex
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
username_pattern = /^(a+)+$/
```
- **Explanation**: The canonical `(a+)+` nested-quantifier pattern exhibits catastrophic backtracking on inputs like `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection via string interpolation in `User.where`
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is interpolated directly into a SQL string. An attacker can supply a crafted id (e.g. `1' OR '1'='1`) to alter the query, extract/modify arbitrary users, or bypass the intended lookup. This is a classic unsanitized dynamic query.

### [CRITICAL] Mass assignment via `permit!` in signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` permits every attribute submitted in the `user` param hash. Since `create` is explicitly unauthenticated (`skip_before_action :authenticated, only: [:new, :create]`), an unauthenticated attacker can sign up with privileged attributes such as `admin: true`, `role`, or any other writable column, gaining administrative access.

### [HIGH] Arbitrary user update / IDOR via attacker-controlled id
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
...
user.update(user_params_without_password)
```
- **Explanation**: The `update` action loads the target user from `params[:user][:id]` rather than from `current_user`. Any authenticated user can pass another user's id and modify that account's attributes (email, name, and — see below — admin flag). The redirect uses `current_user.id`, but the update itself is not scoped to the current user.

### [HIGH] Privilege escalation via permitted `:admin` attribute
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-269
- **Evidence**:
```ruby
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: `:admin` is explicitly permitted in the update path. Combined with the IDOR above, an attacker can set `admin: true` on their own account (or another user's) and gain administrative privileges.

### [MEDIUM] Password change logic bypasses confirmation/validation handling
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-287
- **Evidence**:
```ruby
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: The password is assigned directly and only checked for equality with its confirmation; there is no current-password verification, no strength/length validation, and no protection against setting a blank/weak password. Combined with the IDOR, an attacker who can update another user's record can also change that user's password (if the model permits), taking over the account.

## app/controllers/work_info_controller.rb

### [HIGH] Insecure direct object reference (IDOR) — no authorization check on `user_id`
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```ruby
@user = User.find_by(id: params[:user_id])
if !(@user) || @user.admin
  flash[:error] = "Sorry, no user with that user id exists"
  redirect_to home_dashboard_index_path
end
```
- **Explanation**: The controller loads a user purely from the client-supplied `params[:user_id]` and never verifies that the current authenticated user is allowed to view that record (e.g., that `@user == current_user` or that the current user has an authorized relationship to the target). Any authenticated user can enumerate other users' IDs and render their work info by changing the `user_id` parameter. Additionally, the guard logic is inverted/incorrect: it redirects admins and nonexistent users, but lets any non-admin user through — so the only thing preventing access is the target being an admin, not the requester's authorization. The redirect also lacks a `return`/`head`, though it is the last statement here. Impact: unauthorized disclosure of another user's work information.

_No other vulnerabilities found._

## app/models/benefits.rb

### [CRITICAL] OS command injection via unsanitized filename in `system` call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}")
```
- **Explanation**: `file.original_filename` is attacker-controlled and interpolated directly into a shell command string. An attacker can supply a filename containing shell metacharacters (e.g., `x; rm -rf / #` or `$(...)`), causing arbitrary command execution on the server when `backup == "true"`.

### [HIGH] Path traversal in uploaded file path
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
full_file_name = "#{data_path}/#{file.original_filename}"
```
- **Explanation**: `file.original_filename` is used unsanitized to build the destination path. A filename containing `../` (e.g., `../../config/database.yml`) allows the uploaded content to be written outside `public/data`, overwriting arbitrary files writable by the application (e.g., application code, config, or other files), leading to code execution or data corruption.

## app/models/user.rb

### [HIGH] Unsalted MD5 password hashing
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327
- **Evidence**:
```
self.password = Digest::MD5.hexdigest(self.password)
```
- **Explanation**: Passwords are hashed with unsalted MD5, a fast, broken cryptographic hash. Attackers can crack stored passwords offline via rainbow tables/brute force, and identical passwords produce identical hashes. This must be replaced with a slow, salted KDF (e.g., bcrypt/Argon2).

### [HIGH] Password verification via MD5 comparison and exception-based auth flow
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-327
- **Evidence**:
```
if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: The stored password is compared against an MD5 digest of the supplied password, and the comparison is not constant-time. Combined with the weak hash, this enables offline cracking and timing-based attacks. Also, `authenticate` raises exceptions (`"#{email} doesn't exist!"`) that leak whether an email is registered (user enumeration) and can be used to distinguish valid vs. invalid accounts.

### [MEDIUM] Predictable, deterministic auth token derived from user ID
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
- **Evidence**:
```
self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The auth token is a deterministic encryption of the user's numeric ID rather than a cryptographically random secret. If the encryption key is known/recoverable or the token is predictable, an attacker can derive or forge tokens for other users (e.g., by encrypting another user's ID), bypassing authentication. Tokens should be generated with a CSPRNG (e.g., `SecureRandom.hex`).

### [LOW] User enumeration via distinct exceptions in authenticate
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
raise "#{email} doesn't exist!" if !(user)
```
- **Explanation**: The method raises a distinct error when the email does not exist versus when the password is wrong, allowing an attacker to enumerate registered email addresses. A generic error should be returned for both cases.

## app/models/work_info.rb

### [HIGH] Sensitive SSN stored in plaintext (encryption hook disabled)
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```
    #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` callback is commented out, so `self.SSN` is persisted to the database in cleartext. Anyone with read access to the database (or a backup, or a SQL injection/dump) can read full SSNs. The encryption methods exist but are never invoked, so the data is never protected.

### [MEDIUM] AES-256-CBC used without integrity protection (malleable ciphertext)
- **File**: `app/models/work_info.rb:12`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Evidence**:
```
    def encrypt_ssn
      aes = OpenSSL::Cipher.new(cipher_type)
      aes.encrypt
      aes.key = key[0..31]
      aes.iv = iv if iv != nil
      self.encrypted_ssn = aes.update(self.SSN) + aes.final
      self.SSN = nil
    end
```
- **Explanation**: AES-256-CBC provides confidentiality only; there is no HMAC/AEAD tag over the ciphertext. An attacker who can modify `encrypted_ssn` in the database can flip bits and cause controlled plaintext corruption (CBC bit-flipping), and there is no way to detect tampering. Additionally, `aes.iv = iv if iv != nil` is misleading: `iv` raises when missing, so the guard never protects anything, and IV reuse across records is possible depending on how `key_management.iv` is generated. Authenticated encryption (e.g., AES-GCM) should be used instead.

### [LOW] Key handling: silent truncation of KEY and no key-length validation
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
      aes.key = key[0..31]
```
- **Explanation**: `key[0..31]` silently truncates a key longer than 32 bytes and, if the configured `KEY` is shorter than 32 bytes, `aes.key=` will raise (or, in some paths, produce a weaker effective key). There is no explicit validation that the key is exactly 32 bytes for AES-256, so misconfiguration can silently weaken or fail encryption. A length check and explicit error would prevent silent downgrade.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored/reflected XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-controlled input rendered with `.html_safe`, which disables Rails' automatic HTML escaping. An attacker who sets their first name to an HTML/JS payload (e.g. `<script>alert(document.cookie)</script>` or an `<img onerror=...>` tag) will have that markup injected into every authenticated page that renders this header. This enables arbitrary script execution in the victim's browser (session theft, account actions, phishing). The fix is to remove `.html_safe` and let the default escaping apply.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter written to DOM with document.write
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
  83    try {
  84      var hashParam = location.hash.split("#")[1];
  85      if (hashParam) {
  86        var paramName = hashParam.split('=')[0];
  87        var paramValue = decodeURIComponent(hashParam.split('=')[1]);
  88        // VULNERABLE: Directly writing user input to DOM
  89        document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
  90      }
  91    } catch(err) {
```
- **Explanation**: The value of the URL fragment (`location.hash`) is decoded and concatenated directly into an HTML string that is written to the page via `document.write()`. Because the attacker controls the hash, they can inject arbitrary markup/script, e.g. `https://host/sessions#x=<img src=x onerror=alert(document.cookie)>`. When a victim visits the crafted link, the injected payload executes in the application's origin, enabling session/cookie theft, phishing, or actions performed as the victim. The `paramName` variable is unused and the `try/catch` does not sanitize anything. Fix by never writing untrusted input via `document.write`; instead render the message using `textContent`/`innerText` (or a sanitized element) and avoid `decodeURIComponent`-then-HTML-concatenation entirely.

Note: the rest of the file (`text_field_tag`, `hidden_field_tag`, `check_box_tag`, `link_to`) uses Rails' default HTML escaping, so no additional injection issues are present in the view itself.

## config/initializers/constants.rb

### [HIGH] Hardcoded access-token salt in source
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The token salt/secret is committed in the repository and shipped to every environment, so anyone with source access can derive or forge tokens that depend on it. It should be injected from a secret manager/environment variable and rotated.

### [MEDIUM] Hardcoded cryptographic IV in source
- **File**: `config/initializers/constants.rb:3`
- **CWE**: CWE-329
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed IV/nonce in source is reused across encryptions and is visible to attackers, weakening confidentiality and enabling pattern/key-stream analysis for the affected cipher. A fresh random IV should be generated per encryption and stored alongside the ciphertext.

## config/initializers/key.rb

### [LOW] Hardcoded encryption key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: A static key is committed to the repository and used outside production. Anyone with read access to the source (or the repository history) can recover the key and decrypt/forge data protected by it. The production branch leaves the key retrieval unimplemented, so the file does not provide a safe production path. Secrets should be supplied via environment variables or a secrets manager, not hardcoded.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie readable by JavaScript (httponly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag) / CWE-352-adjacent session exposure
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: By setting `httponly: false`, the session cookie is exposed to client-side JavaScript. Any XSS (or any injected/third-party script) can read `document.cookie` and exfiltrate the session identifier, allowing an attacker to hijack authenticated sessions. The cookie should remain `httponly: true` (the Rails default) so it is not accessible to script.

## openshift-configs/Dockerfile

### [HIGH] EOL base image with known vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 and its bundled OS/package stack are end-of-life and no longer receive security fixes. The image will ship known, unpatched vulnerabilities in Ruby, OpenSSL, and system packages, increasing exploitability of the deployed application.

### [HIGH] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM ruby:2.6.5
...
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The Dockerfile defines no `USER` instruction, so the container process runs as root by default. Any application compromise yields root-level control inside the container, including access to files, network namespaces, and mounted volumes.

### [MEDIUM] Build context copied wholesale into image
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-538
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire build context into the image. Unless a restrictive `.dockerignore` is present, local files such as `.env`, credentials, private keys, `.git`, CI tokens, or developer configs can be baked into the image and exposed to anyone who can pull or inspect it.

### [LOW] World/group-writable application files
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: Files under `/myapp` are made group-writable (`g+rwX`) and assigned to group `0`. This weakens filesystem permissions and can allow group members or processes with group access to modify application code or configuration, increasing the impact of a compromise.
