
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
- **Explanation**: The image defines no `USER` directive, so the default container process is the base image’s root user. Any application compromise runs as root inside the container, greatly expanding impact and making container escape/privilege-escalation scenarios more severe.

### [HIGH] Broad build-context copy can bake secrets into the image
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire local build context, including `.env`, credentials, SSH keys, CI tokens, `.git` history, logs, or local overrides if no restrictive `.dockerignore` is present. Those files become readable layers in the built image and may be shipped to registries.

### [LOW] Mutable, undigested base image
- **File**: `Dockerfile:1`
- **CWE**: CWE-1357
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: Referencing a mutable tag without a digest risks an inconsistent/modified upstream base image and undermines reproducibility; builds are not pinned to a known-good, immutable artifact.

## app/controllers/admin_controller.rb

### [CRITICAL] Mass assignment allowing admin role escalation
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915
- **Evidence**:
```
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]
...
user.update(filtered_params)
```
- **Explanation**: `params[:user]` is the raw request payload (unfiltered except blank password fields) and is passed straight to `user.update`. An attacker can submit any attribute, including `admin: true` (or role fields), to promote themselves or any user to an administrator. The code comment itself confirms the intent of this flaw (mass assignment of the `admin` flag). This is a privilege-escalation vulnerability with full impact.

### [HIGH] Authorization bypass for admin_id == "1" / unprotected get_user (broken access control)
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` filter is only applied when `params[:admin_id] != "1"`. Any request targeting user id `"1"` (e.g., `delete_user`, `update_user`, `analytics`, `get_all_users`) skips the admin check entirely — a non-admin can delete or modify user 1. Additionally, `get_user` is excluded from the filter altogether, so any caller can read an arbitrary user's record via `params[:admin_id]` (IDOR/information disclosure), independent of authentication. Line 56's only check (`current_user.id == user.id`) guards against self-deletion but not against privilege-less deletion of user 1.

### [HIGH] Unsanitized field names passed to analytics query
- **File**: `app/controllers/admin_controller.rb:71`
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
- **Explanation**: Raw request key names are joined into a column list and passed to `Analytics.hits_by_ip`, and `params[:ip]` is passed through unvalidated. If the analytics backend interpolates these into a SQL string (the standard pattern for a `field`-driven query), an attacker can inject arbitrary SQL via `field` keys or the `ip` parameter, exposing or modifying analytics/user data. At minimum, arbitrary field selection and unfiltered IP parameters enable unauthorized data extraction.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Unauthenticated arbitrary class `constantize` leading to data disclosure
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-94
- **Evidence**:
```
skip_before_action :authenticated
...
if params[:class]
  model = params[:class].classify.constantize
  respond_with model.find(params[:id]).to_json
```
- **Explanation**: Authentication is skipped, and the `params[:class]` value is passed through `String#classify`/`String#constantize`, which loads and instantiates any class name the attacker supplies. An unauthenticated client can request `GET /api/v1/mobile?class=User` (or any other model/class reachable in the app, e.g. `Order`, `Account`, `ApiKey`, or plugin/service classes) and read records via `show` (`find(params[:id]).to_json`) or dump full tables via `index` (`model.all.to_json`), exposing data or any sensitive attributes serialized. Depending on which classes can be constantized, this can also reach more dangerous behavior (e.g. classes whose `.all`/`.find` trigger side effects).

### [MEDIUM] Mobile-request gate is user-agent spoofable and provides no real access control
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-1188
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
- **Explanation**: The only extra check is `request.user_agent =~ /ios|android/i` (plus a `session[:mobile_param]` flag that is never set by the application). User-Agent is client-controlled, so any caller can simply send an iOS/Android User-Agent and sail through, reducing this to a presence-of-header check, not authentication or authorization. Combined with `skip_before_action :authenticated`, the endpoint is fully open.

_Note: the `show` action also falls through with no response body when `params[:class]` is absent, and `respond_with nil.to_json` in `index` serializes `null`, but these are minor robustness issues rather than exploitable vulnerabilities._

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  #protect_from_forgery with: :exception
```
- **Explanation**: `protect_from_forgery` is commented out, so no CSRF token validation occurs. Any state-changing request (POST/PATCH/DELETE) can be triggered cross-site with the victim's ambient `cookies[:auth_token]` or session cookie, allowing unauthorized actions (e.g., re-timing retirement, time-off, work info, performance data).

### [MEDIUM] Host header injection in mailer default URL generation
- **File**: `app/controllers/application_controller.rb:14-15`
- **CWE**: CWE-644 (Host Header Injection)
- **Evidence**:
```
    def mailer_options
      ActionMailer::Base.default_url_options[:protocol] = request.protocol
      ActionMailer::Base.default_url_options[:host]     = request.host_with_port
    end
```
- **Explanation**: `:protocol` and `:host` are copied verbatim from the attacker-controlled `Host` header (and `X-Forwarded-Proto`). Any mailer link generated during the request (e.g., password reset, invite, dashboard links) will point at the attacker's chosen host, enabling phishing/credential harvesting and links to attacker-controlled domains. Setting global `default_url_options` from request data is also unsafe. Should use a configured/canonical host instead.

### [MEDIUM] Open redirect via `request.fullpath` in root_url
- **File**: `app/controllers/application_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```
      path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
      redirect_to path and reset_session if !current_user
```
- **Explanation**: `root_url(url: request.fullpath)` passes the request's raw path/query straight through as the URL. A crafted request path beginning with `//` is interpreted by browsers as protocol-relative, so the redirect sent to the browser can point to an attacker-controlled host. This is exploitable for phishing/credential theft and abuse of authenticated-looking redirects. The path should be validated against an allowlist/relative-path pattern before redirecting.

## app/controllers/benefit_forms_controller.rb

### [HIGH] Unauthenticated arbitrary file read via `constantize` and user-controlled path
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-22
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:type]` is attacker-controlled and passed directly to `constantize`; `params[:name]` is attacker-controlled and used as a file path. An attacker can select a constant such as `File` and supply `..`, absolute paths, or sensitive file paths, causing the server to read or return the file instead of enforcing the intended type.

### [HIGH] Missing per-user authorization for benefit form listing and download
- **File**: `app/controllers/benefit_forms_controller.rb:71`
- **CWE**: CWE-284
- **Evidence**:
```ruby
@uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: `index` and `download` operate on every file in `public/data` without filtering by `current_user` or checking ownership. Any authenticated user can enumerate and download other users’ benefit forms.

### [MEDIUM] Uploaded benefit forms are stored in the public web directory
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-200
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
```
- **Explanation**: Uploaded files are written under `public/data`, which Rails serves as static content. Once uploaded, they can be reachable without an application authorization check, exposing files intended to remain limited to the uploading user.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via Marshal.load on user input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The attacker controls the `params[:user]` value, which is base64-decoded and passed directly to `Marshal.load`. A crafted Marshal payload can instantiate arbitrary Ruby objects and execute arbitrary code during deserialization (e.g., via malicious `init_with`/`instance_variables` hooks or known gadget chains). Since this endpoint is explicitly `skip_before_action :authenticated`, an unauthenticated remote attacker can achieve full application compromise, including access to user data and file system/network interactions.

### [HIGH] Predictable password-reset token based on unsalted MD5 of email
- **File**: `app/controllers/password_resets_controller.rb:48`
- **CWE**: CWE-327 / CWE-330
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The reset token is only the user's integer ID plus an unsalted MD5 of their email address. User IDs are typically sequential and emails are often known/guessable (e.g., from the reset form input or public information), so an attacker can compute a valid token themselves: `MD5(victim_email)` combined with the victim's ID. There is no secret, expiry, or one-time-use semantics. An attacker can then call `confirm_token` and set a new password for any account, fully bypassing the email-based reset flow. MD5 is also cryptographically broken, so even a secret-bearing variant would be weak.

### [MEDIUM] Stored/reflected XSS via html_safe flash rendering unescaped email
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is attacker-controlled and is interpolated into a string marked `html_safe`. If the flash message is rendered with `raw`/`html_safe` (as flash messages typically are), arbitrary HTML/JavaScript in the email field executes in the browser. Combined with an attacker-chosen email value, this enables reflected XSS in an unauthenticated flow.

### [LOW] Token validation ignores the verified user identity across requests / no expiry or binding
- **File**: `app/controllers/password_resets_controller.rb:52`
- **CWE**: CWE-345
- **Evidence**:
```
def is_valid?(token)
  if token =~ /(?<user>\d+)-(?<email_hash>[A-Z0-9]{32})/i

    # Fetch the user by their id, and hash their email address
    @user = User.find_by(id: $~[:user])
    email = Digest::MD5.hexdigest(@user.email)

    # Compare and validate our hashes
    return true if email == $~[:email_hash]
  end
end
```
- **Explanation**: `is_valid?` renders the reset form based only on the token, but the subsequent `reset_password` action does not re-validate the token or bind the password change to that confirmed user — it operates on an attacker-supplied marshalled user object instead. Tokens are also valid forever with no expiry and no one-time use, so a legitimately issued token remains usable indefinitely. Additionally, if the `id` is not found, `@user.email` raises a `NoMethodError`, producing an unhandled error (and a potential 500 / exception-disclosure surface).

## app/controllers/pay_controller.rb

### [HIGH] Broken access control in `destroy` (IDOR)

- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
  def destroy
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action fetches a `Pay` record solely by the client-supplied `params[:id]` and destroys it without checking that the record belongs to `current_user` (or that the caller is authorized to act on it). Any authenticated user can iterate or guess ids and delete arbitrary other users' payment records, destroying financial data.

### [HIGH] Unauthenticated/unauthorized decryption oracle in `decrypted_bank_acct_num`

- **File**: `app/controllers/pay_controller.rb:38`
- **CWE**: CWE-306 / CWE-345
- **Evidence**:
```
  def decrypted_bank_acct_num
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
    end
  end
```
- **Explanation**: The endpoint passes an attacker-controlled `params[:value_to_decrypt]` directly to the decryption routine and returns the plaintext to the caller, with no authorization checks, ownership validation, rate limiting, or restriction on which ciphertexts may be decrypted. An attacker can submit arbitrary ciphertext blobs (e.g., captured or intercepted encrypted bank account numbers) and receive the decrypted values, exposing sensitive financial data. If the decryption routine is deterministic or oracle-like, this can also be used to validate candidate plaintexts.

_No other vulnerabilities found._

## app/controllers/sessions_controller.rb

### [HIGH] Open redirect via unvalidated `params[:url]`
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
def create
  path = params[:url].present? ? params[:url] : home_dashboard_index_path
  ...
  if user
    ...
    redirect_to path
```
- **Explanation**: After a successful (or attempted) login, the controller redirects to an attacker-controlled URL taken directly from the `url` parameter with no allowlist/host validation. An attacker can craft a login link (e.g. `/sessions/new?url=https://evil.example/phish`) and lure a victim into a legitimate login flow; once authenticated, the app redirects the victim to the attacker site, enabling phishing/token or credential theft. The same unvalidated parameter is assigned to `@url` in `new` (line 7) and is also reachable in the `destroy`/`new` flow, so the value can be propagated into the page/form as well. Fix by only permitting relative paths (e.g. `url_for` with path validation or `%r{\A/}` check) and defaulting to an internal path otherwise.

Other observations (not reported as distinct vulnerabilities): the `rescue RuntimeError` block swallows the exception, and when `authenticate` returns `nil` without raising, `e` is `nil` and line 28 (`e.message`) will raise `NoMethodError` — a reliability defect rather than an exploitable security hole. The permanent `auth_token` cookie may also deserve review for expiry/rotation, but no concrete flaw is demonstrable from this snippet alone.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via unauthenticated email validation endpoint
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The pattern contains nested quantifiers over overlapping character classes and alternations, making it susceptible to exponential backtracking. Because the controller skips authentication (lines 3-4), any unauthenticated remote client can send a crafted `email` parameter and force the server to burn CPU (up to the regex timeout, ~1s per request), allowing resource exhaustion / denial of service when repeated.

### [HIGH] ReDoS via unauthenticated username validation endpoint
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
username_pattern = /^(a+)+$/
```
- **Explanation**: This is a classic catastrophic backtracking pattern. An unauthenticated caller can pass a long string of 'a' characters (e.g., hundreds of 'a's) causing exponential backtracking during the match attempt, consuming server CPU and degrading or hanging the application (bounded only by the 1-second `Regexp.timeout`). With repeated requests this enables denial of service.

### [MEDIUM] Unauthenticated access to tutorial/demo endpoints
- **File**: `app/controllers/tutorials_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```
skip_before_action :has_info
skip_before_action :authenticated
```
- **Explanation**: Bypassing authentication/info-check callbacks on an endpoint that performs regex evaluation and enumerates security findings removes access control, exposing the ReDoS-prone endpoints (and the informational supply-chain details) to anonymous clients.

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection in user lookup in `update`
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is interpolated directly into a SQL string. An authenticated (or otherwise crafted request) attacker can inject SQL, e.g. `id` = `1' OR '1'='1`, to read, modify, or delete arbitrary rows.

### [CRITICAL] Mass assignment via `permit!` on signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` allows every attribute in the `user` parameter to be assigned, including `admin`, `id`, role, or any other writable column. Since `:new` and `:create` skip authentication, an unauthenticated attacker can create an account with `admin=true` (or other privileged attributes) and bypass any access-control assumptions.

### [HIGH] Missing authorization + mass assignment of privilege in `update`
- **File**: `app/controllers/users_controller.rb:29,55`
- **CWE**: CWE-284
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
...
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: The update action loads a user by client-supplied `id` without verifying that it equals `current_user.id`, and permits the `:admin` attribute. An attacker can update any user account in the system, including flipping another user's `admin` flag (privilege escalation) or overwriting another user's email/password (line 33–35). No ownership check is performed before `user.save!`.

### [HIGH] Arbitrary password change / account takeover
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-639
- **Evidence**:
```ruby
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: Combined with the unauthenticated-ish flow above and the lack of ownership validation, an attacker can set a new password on another user's account (identifiable via the injectable/controllable `params[:user][:id]`), taking over that account.

## app/controllers/work_info_controller.rb

### [HIGH] Insecure direct object reference / missing authorization on user info

- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controllable Key)
- **Evidence**:
```
      @user = User.find_by(id: params[:user_id])
      if !(@user) || @user.admin
        flash[:error] = "Sorry, no user with that user id exists"
        redirect_to home_dashboard_index_path
      end
```
- **Explanation**: The action loads any `User` by `params[:user_id]` and renders it without checking whether the current (authenticated) user is allowed to view that record. Any authenticated user can simply change `user_id` in the request to another non-admin user's ID and read that user's work info (or, depending on the template/`@user` data, any fields exposed). The only checks are "record exists" and "record is not admin", which is neither an authentication check nor an ownership/access-control check. There is also no ownership verification against `current_user`, so this permits IDOR-style cross-user data disclosure.

_(Note: the redirect branch also has no early return, though the action ends there; the authorization failure is the real issue.)_

## app/models/benefits.rb

### [CRITICAL] OS command injection via unsanitized upload filename
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}")
```
- **Explanation**: `file.original_filename` (and the derived `full_file_name`) are attacker-controlled and interpolated directly into a shell command. An attacker can submit an upload whose filename contains shell metacharacters (e.g. `x; rm -rf / #` or backticks/`$()`) when `backup` is `"true"`, achieving arbitrary command execution in the web process context.

### [HIGH] Path traversal via upload filename
- **File**: `app/models/benefits.rb:6-7`
- **CWE**: CWE-22
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
```
- **Explanation**: `file.original_filename` is concatenated directly into the destination path without sanitization. A filename such as `../../config/database.yml` causes `File.open` to write attacker-supplied content outside `public/data`, overwriting or creating arbitrary files writable by the application (e.g., application source, config, or executable files), leading to further compromise.

## app/models/user.rb

### [HIGH] Unsalted MD5 password hashing
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-328
- **Evidence**:
```
if user.password == Digest::MD5.hexdigest(password)
...
self.password = Digest::MD5.hexdigest(self.password)
```
- **Explanation**: Passwords are hashed with unsalted MD5, which is fast and has been broken for password storage. If the database is exposed, attackers can recover or brute-force passwords with commodity GPUs.

### [MEDIUM] Account enumeration via authentication error
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-209
- **Evidence**:
```
user = find_by_email(email)
raise "#{email} doesn't exist!" if !(user)
```
- **Explanation**: The code distinguishes “email does not exist” from “Incorrect Password!”, letting an unauthenticated attacker determine which email addresses are registered.

### [MEDIUM] Authentication token derived from predictable user ID
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
- **Evidence**:
```
self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The auth token is generated from the user’s ID rather than a cryptographically random secret. If predictable or recoverable through the encryption/key management path, this weakens bearer-token authentication and can make tokens linkable or derivable.

### [LOW] Weak-password update path bypasses password policy
- **File**: `app/models/user.rb:5`
- **CWE**: CWE-521
- **Evidence**:
```
validates :password, presence: true,
                      confirmation: true,
                      length: {within: 6..40},
                      on: :create,
                      if: :password
```
- **Explanation**: Password presence/length/confirmation requirements apply only on create. An update that changes the password can skip the length and confirmation checks, allowing weaker passwords to be stored and hashed.

## app/models/work_info.rb

### [HIGH] AES-256-CBC without integrity protection (no MAC/HMAC), allowing ciphertext tampering/forgery
- **File**: `app/models/work_info.rb:13`
- **CWE**: CWE-327 / CWE-310 (cryptographic weakness; unauthenticated encryption)
- **Evidence**:
```
def encrypt_ssn
  aes = OpenSSL::Cipher.new(cipher_type)
  aes.encrypt
  aes.key = key[0..31]
  aes.iv = iv if iv != nil
  self.encrypted_ssn = aes.update(self.SSN) + aes.final
```
```
def decrypt_ssn
  aes = OpenSSL::Cipher.new(cipher_type)
  aes.decrypt
  aes.key = key[0..31]
  aes.iv = iv if iv != nil
  aes.update(self.encrypted_ssn) + aes.final
end
```
- **Explanation**: AES-CBC provides confidentiality but no authenticity. An attacker who can modify the `encrypted_ssn` column (or a related value) can alter ciphertext and observe decrypted/tampered SSNs, or flip bits to change the decrypted plaintext in predictable ways (padding/bit-flip attacks), because decryption is never validated. There is no HMAC or AEAD mode (e.g., AES-GCM) to detect tampering.

### [MEDIUM] Optional/possibly static IV handling
- **File**: `app/models/work_info.rb:16`
- **CWE**: CWE-329 (inadequate/predictable IV)
- **Evidence**:
```
aes.iv = iv if iv != nil
```
- **Explanation**: When `iv` is nil (or when the stored IV is reused across messages), the cipher falls back to an OpenSSL/default IV, which is either predictable or reused. Worse, `iv` is fetched from `key_management` and `encrypt_ssn` reassigns `encrypted_ssn` without persisting/rotating a fresh IV, so repeated encryptions of the same SSN yield identical ciphertext, leaking plaintext equality. IV should be freshly generated per encryption and stored alongside the ciphertext.

### [MEDIUM] Overexposed SSN decryption / full plaintext read
- **File**: `app/models/work_info.rb:8`
- **CWE**: CWE-359 / CWE-200 (sensitive data exposure via unnecessary full decryption)
- **Evidence**:
```
def last_four
  "***-**-" << self.decrypt_ssn[-4, 4]
end
```
- **Explanation**: `last_four` fully decrypts the SSN just to extract four digits, bringing the entire sensitive payload into memory and exposing it to any caller. It does not itself fail closed; combined with any caller that logs or serializes the object, the full SSN may leak. Prefer encrypting with a keyed fingerprint or storing only the last-four and a separate protected value.

Note: the encryption is currently disabled (`#before_save :encrypt_ssn` commented out at line 5), and `KEY` is undefined in this snippet (likely an external/secret constant), so those points are not independently reported.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored/reflected XSS via unescaped `current_user.first_name` rendered with `html_safe`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The user-controlled `first_name` is marked HTML-safe before rendering, bypassing Rails' automatic HTML escaping. An attacker who can set their first_name (e.g. via account settings) to a payload such as `<script>alert(document.cookie)</script>` or an `<img onerror=...>` tag will have the payload execute in the browser for every viewer of the page (the attacker, and potentially other authenticated users if the name is shared or the page is rendered for others). This enables session theft, defacement, or unauthorized actions in the context of the app. The fix is to remove `.html_safe` and render the value normally (`<%= current_user.first_name %>`), letting Rails escape it.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
var hashParam = location.hash.split("#")[1];
if (hashParam) {
  var paramName = hashParam.split('=')[0];
  var paramValue = decodeURIComponent(hashParam.split('=')[1]);
  // VULNERABLE: Directly writing user input to DOM
  document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
}
```
- **Explanation**: The value of `location.hash` (attacker-controlled, e.g. `/sessions#foo=<img src=x onerror=alert(1)>`) is URL-decoded and concatenated directly into an HTML string written to the page via `document.write`. Any HTML/JavaScript in the hash is rendered as live markup, executing attacker-supplied script in the application's origin (session theft, phishing, etc.). No encoding/escaping is applied.

_No other vulnerabilities found._

## config/initializers/constants.rb

### [HIGH] Hardcoded access token salt
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The token salt/secret is committed in source code and therefore readable by anyone with repository access or anyone who can obtain the deployed application artifacts. If this value is used to derive or validate access tokens, an attacker can compute or forge valid token material, leading to authentication bypass/session compromise. Cryptographic material should be supplied via environment variables or a secrets manager and excluded from version control.

## config/initializers/key.rb

### [MEDIUM] Hardcoded application key in source control
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```
  if Rails.env.production?
    # Specify env variable/location/etc. to retrieve key from
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: The fallback branch defines a fixed, publicly readable `KEY` value for any non-production environment. Anyone with repository access can use the same key to forge Rails-signed/session/cookie material or otherwise undermine integrity when this environment is used. The production branch is only a comment and leaves key retrieval unspecified/unconfigured, so the file does not enforce a secure secret source; deploying it as-is would leave secrets outside controlled handling. Use environment variables, a secret manager, or Rails encrypted credentials instead.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie readable by JavaScript (HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: Setting `httponly: false` tells browsers to expose the `_railsgoat_session` cookie to client-side JavaScript. Any XSS vulnerability in the app (or an allowed third-party script/content) can then read the authenticated session cookie with `document.cookie` and replay it from an attacker-controlled context, enabling account takeover of the victim without knowing credentials. The default `:cookie_store` is HttpOnly; this explicit override weakens the session. Set `httponly: true` (the default) and, where feasible, also set `secure: true` and an explicit `same_site` policy.

## openshift-configs/Dockerfile

### [HIGH] EOL base image with known vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (use of unmaintained component)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is long end-of-life and the underlying Debian base is unsupported; its packages and Ruby gems carry numerous unpatched CVEs (including OpenSSL, and various stdlib/gem issues). Any service built on this image inherits those known exploitable flaws with no vendor fixes available.

### [MEDIUM] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250 (execution with unauthorized privileges)
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
...
ADD . /myapp
```
- **Explanation**: There is no `USER` instruction, so the application runs as UID 0 at runtime. An attacker who achieves code execution in the container (e.g., via an app flaw) immediately gets root inside it, bypassing namespace/file-permission isolation on shared hosts and complicating read-only/no-new-privileges controls.

### [MEDIUM] Build context copied wholesale, risking secret/credential leakage into image layers
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-538 / CWE-668 (exposure of sensitive data)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire build context into the image. Without a `.dockerignore` or an explicit allowlist, `.env` files, `.git/` (containing credentials/history), private keys, `kubeconfig`, and other host-local secrets are baked into image layers and pushed with the image.

### [LOW] Overly permissive group-write on application files
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732 (insufficient access control)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: Group 0 (root) gains write access to all application files and directories, and any process running in that group can modify application code or executable scripts on disk, weakening integrity of the deployed bundle. Prefer least-privilege permissions (e.g., read-only app files, separate writable data paths).
