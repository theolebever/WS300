
## Dockerfile

### [HIGH] Build context copied wholesale into image can expose secrets
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the entire local build context into the image. If the context contains `.env`, credentials, private keys, `.git/`, CI tokens, or other local files, they become baked into image layers and can be extracted from the image. A `.dockerignore` or explicit `COPY` of only required paths is needed.

### [HIGH] Container defaults to root privileges
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: No `USER` directive is defined, so the final image runs with the base image default user, which for `ruby:3.4.1` is root. Application and container-escape impact is increased because processes, installed files, and filesystem writes run with root privileges. The app should run as a non-root user.

### [LOW] Base image tag is mutable and not digest-pinned
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: A tag-only reference can move or be republished, so builds are not reproducible and operators do not control the exact base image content. Pinning by digest, or at least using reviewed digests/internal mirror, reduces this risk.

## app/controllers/admin_controller.rb

### [HIGH] Mass assignment of privileged attributes via `params[:user]`
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915
- **Evidence**:
```
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]
filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }
user.update(filtered_params)
user.save!
```
- **Explanation**: `params[:user]` is passed straight through as attributes to `user.update` (with only blank passwords stripped). An attacker can submit `{"user": {"admin": "true", ...}}` and grant themselves or any other account administrator privileges, turning any authenticated session into a full admin. The only fields filtered are blank passwords; no authorization keys or permitted-attribute whitelist are enforced.

### [HIGH] Authorization check skipped when `admin_id` is the string `"1"`
- **File**: `app/controllers/admin_controller.rb:75`
- **CWE**: CWE-285
- **Evidence**:
```
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: `before_action :administrative` only runs when `params[:admin_id] != "1"`. Sending `admin_id=1` disables the admin requirement on `dashboard`, `analytics`, `get_all_users`, and `update_user`/`delete_user`. Any non-admin user can hit these endpoints by setting `admin_id=1`, list all users, modify/delete users, and grant `admin` via the mass-assignment bug above.

### [HIGH] Unauthenticated/non-admin access to any user record (IDOR) via `get_user`
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
skip_before_action :has_info
...
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: `get_user` is explicitly excluded from the `administrative` filter, and `skip_before_action :has_info` also drops the authentication-related callback. Any caller can pass an arbitrary `admin_id` and read another user's record/attributes (and trigger an exception/500 if the id does not exist via `@user.admin` on nil), with no ownership or role verification.

### [MEDIUM] Potential SQL injection through user-controlled `field`/`ip` parameters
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
- **Explanation**: `fields` is built by joining attacker-controlled hash keys (`field[]=...`) into a string and `params[:ip]` is passed raw alongside it into `Analytics.hits_by_ip`. Unless the model safely whitelists columns and binds the ip parameter, these values are almost certainly interpolated into a raw/string-built query, allowing injection or arbitrary field/filter selection. The absence of whitelisting/parameterization here is the concrete flaw to verify; the only guard is the model, which is not shown to sanitize.

### [MEDIUM] Authentication-adjacent callback skipped globally
- **File**: `app/controllers/admin_controller.rb:4`
- **CWE**: CWE-306
- **Evidence**:
```
skip_before_action :has_info
```
- **Explanation**: This skips the `has_info` filter for the whole controller, so any required-info/authentication precondition is disabled for every action in this controller (`dashboard`, `analytics`, `get_all_users`, `update_user`, `delete_user`, `get_user`). Combined with `admin_id=1`, it removes the only server-side gate protecting user administration.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Unauthenticated arbitrary class constantization leading to data disclosure
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-94 (Improper Control of Generation of Code) / CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
  skip_before_action :authenticated
  before_action :mobile_request?
...
      if params[:class]
        model = params[:class].classify.constantize
        respond_with model.find(params[:id]).to_json
```
- **Explanation**: Authentication is explicitly skipped and `mobile_request?` only returns a boolean that is never used (no redirect/halt), so every request reaching this endpoint is unauthenticated. `params[:class]` is attacker-controlled input passed to `String#classify.constantize`, which resolves any class name in the Rails autoload/application namespace. An unauthenticated attacker can point it at any ActiveRecord model (e.g. `user`, `account`, `order`) and use `index` to dump the full table via `model.all.to_json`, or `show` to read individual records via `find(params[:id])`. Because no authorization check exists, this exposes arbitrary database records — including other users' data — with no credentials at all. Line 17 (`index`) is the same flaw, and on failure of `constantize` the app may also be driven into unhandled exceptions.

### [MEDIUM] No-op access control gate on the public endpoint
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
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
- **Explanation**: `before_action :mobile_request?` does not halt the chain or verify the return value — the check has no effect on authorization. Even if a mobile request is expected, any client (including a generic HTTP client or browser) can complete the action. Combined with the skipped authenticated filter and attacker-controlled model selection, this makes the endpoint fully open to unauthenticated access.

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: `protect_from_forgery` is commented out, so the application does not verify CSRF tokens on mutating requests. Any state-changing action (e.g., user data updates, admin actions) can be triggered cross-site via a forged form/request using an authenticated user's session cookie.

### [MEDIUM] Host header trusted for generated mailer URLs
- **File**: `app/controllers/application_controller.rb:15`
- **CWE**: CWE-644 (Exposure of Sensitive Information / Host Header Injection)
- **Evidence**:
```
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: The `Host` header of the incoming request is copied verbatim into `default_url_options` used to build absolute URLs in outbound email. An attacker can send a request with a spoofed Host header (or be tricked into one) so that legitimate-looking emails contain links pointing to an attacker-controlled domain, enabling phishing and host-header-based abuse.

### [MEDIUM] `sanitize_font` helper provides no sanitization
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-80 (Improper Neutralization / Injection)
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The helper is exposed via `helper_method` and returns the CSS string completely unchanged. Any caller using it inside an inline `style` attribute (or equivalent unescaped context) receives attacker-controlled CSS — enabling injection of arbitrary style rules, `url()` loads (data exfiltration/tracking), or in older contexts script-like payloads. The name implies sanitization that does not exist.

### [LOW] Session/auth fallback and redirect path handling
- **File**: `app/controllers/application_controller.rb:20`
- **CWE**: CWE-384
- **Evidence**:
```
User.find_by(auth_token: cookies[:auth_token].to_s) ||
User.find_by(id: session[:user_id].to_s)
```
- **Explanation**: Authentication is resolved from a static bearer token cookie and from `session[:user_id]` with loose `.to_s` string coercion, and `authenticated` redirects using user-controlled request data (`request.fullpath`) rather than a fixed path, broadening the attack surface for session confusion and host-header/open-redirect-style abuse. This is weaker than the CSRF and mailer issues above; it should be addressed by tightening session handling, token rotation, and fixed redirect targets.

## app/controllers/benefit_forms_controller.rb

### [HIGH] Arbitrary class constantization via user-controlled `params[:type]`
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-502 (Deserialization of Untrusted Data) / CWE-94
- **Evidence**:
```
file = params[:type].constantize.new(path)
```
- **Explanation**: `params[:type]` is attacker-controlled and is passed to `.constantize`, letting an attacker instantiate any loadable Ruby class with `.new(path)`. Classes available such as `File`, `IO`, `YAML`, etc. can be instantiated with attacker-controlled arguments, and the resulting object is handed to `send_file`. This bypasses any intended class-specific handling and can be chained with the path parameter to reach sensitive files or unsafe objects.

### [HIGH] Path traversal / arbitrary file read via `params[:name]` in download
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is used directly (unsanitized, without any allowlist or root restriction) as the path to open and stream. An attacker supplies a traversal path such as `../../config/credentials.yml` (or any readable file) and downloads it. Combined with the constantize issue above (e.g. `type=File`), an authenticated user can read arbitrary files on the server, including secrets, credentials, and application source.

### [HIGH] Broken access control: all uploaded files exposed to any authenticated user
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
@uploaded_files = Dir.glob("#{data_path}/*")
```
- **Explanation**: `load_uploaded_files` lists every file in the shared `public/data` directory regardless of the user, and `download` serves any requested file with no ownership check (the `user_id` in the path is never used to scope records). Any authenticated user can enumerate and download other users' benefit forms — disclosing sensitive personal data.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via Marshal.load of user-controlled input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: `params[:user]` is attacker-controlled, and its base64-decoded contents are passed directly to `Marshal.load`. An attacker can craft a serialized Ruby object payload (e.g., `Marshal.dump` of a malicious object whose marshal format triggers arbitrary code execution on load). Since the action is `skip_before_action :authenticated`, this is unauthenticated remote code execution on the server.

### [HIGH] Password reset token is predictable (MD5 of email) with no expiry
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-330 / CWE-640
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The reset token is `<user_id>-MD5(email)`. MD5 is unsalted and fast, and email addresses are often known/public. An attacker can compute the token for any victim by guessing the email (or obtaining it), call `confirm_token`, and complete the password reset flow for that account — an unauthenticated account takeover. There is also no token expiration or single-use semantics, so a captured token works indefinitely.

### [HIGH] Reflected XSS via `.html_safe` on unsanitized user input
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The raw, user-supplied `params[:email]` is interpolated into a string that is marked safe with `.html_safe`. If the flash message is rendered unescaped (the standard Rails behavior for html_safe flash), a payload such as `<script>alert(1)</script>` in the email field is injected into the page. An attacker can craft a link that, when opened by a victim, executes JavaScript in the victim's browser (session theft, etc.).

### [MEDIUM] Unbounded/unvalidated token validation with nil dereference on unknown user id
- **File**: `app/controllers/password_resets_controller.rb:56-57`
- **CWE**: CWE-20
- **Evidence**:
```
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: If the token id does not correspond to an existing user, `@user` is `nil` and `@user.email` raises `NoMethodError`, causing a 500 error. This is a robustness/error-handling weakness that can be used for denial-of-service and provides error-based probing; combined with the predictable token issue it makes the validation path unreliable.

## app/controllers/pay_controller.rb

### [HIGH] Missing ownership check on record deletion (broken access control)
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-862
- **Evidence**:
```ruby
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action fetches a `Pay` by raw `params[:id]` and deletes it without verifying that `pay.user_id == current_user.id`. Any authenticated user can enumerate IDs and destroy other users' payment records (including bank account details), causing unauthorized destructive action.

### [HIGH] Unrestricted decryption endpoint exposing sensitive values
- **File**: `app/controllers/pay_controller.rb:38`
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
- **Explanation**: The endpoint decrypts whatever ciphertext it is given and returns the plaintext (bank account number) to any caller. There is no ownership verification or validation that the submitted value belongs to the current user. If an attacker obtains (or sniffs/observes) any encrypted bank account value — e.g. from logs, other endpoints, or the `show` payload — they can submit it here and receive the decrypted account number. This is a decryption oracle that defeats the purpose of encryption.

### [LOW] Unvalidated financial inputs in payment creation
- **File**: `app/controllers/pay_controller.rb:9`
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
- **Explanation**: Params are passed directly into the model with no server-side validation (e.g., percentage must be a sane range, account/routing numbers must match format). If the model layer lacks dependent validation, this permits malformed or out-of-range deposit percentages and invalid bank identifiers to be persisted, undermining financial processing integrity.

## app/controllers/sessions_controller.rb

### [HIGH] Open redirect via unvalidated `url` parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The `url` parameter is taken directly from the request and passed to `redirect_to` after a successful login. An attacker can craft a login link (e.g., `/login?url=https://evil.com/phish`) so the victim, after authenticating, is redirected to an attacker-controlled site that can phish for credentials or deceive the user about the post-login destination. `redirect_to` will also happily redirect to absolute external URLs; only internal relative URLs should be permitted (e.g., `URI.parse`/`valid_url` check, or `url_from` allowing only local paths).

### [MEDIUM] Authentication token stored in a persistent, readable cookie
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-200
- **Evidence**:
```ruby
cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: The remember-me path stores the user's bearer `auth_token` directly in a permanent cookie. Tokens persist beyond the session lifetime, are replayed as credentials, and are typically exposed to client-side JavaScript and any future endpoint reading the cookie jar unless explicitly encrypted/signed and hardened (httponly/secure/same_site/expiry). A client-side compromise (or an XSS elsewhere) can exfiltrate a long-lived credential. At minimum, use a short-lived, encrypted, httponly, secure cookie and rotate/revoke the token; a session-based approach with a server-side session record would be safer.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via nested quantifiers in `redos_username`
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity)
- **Evidence**:
```
username = params[:username]

username_pattern = /^(a+)+$/

begin
  start_time = Time.now
  is_valid = username =~ username_pattern
```
- **Explanation**: The pattern `/^(a+)+$/` has nested quantifiers, causing exponential backtracking on attacker-controlled input such as `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`. With `Regexp.timeout` set to ~1s, each request burns up to a second of a worker (and Ruby regex work), so repeated unauthenticated requests can exhaust the application's thread/process pool and degrade or deny service. This endpoint also skips authentication (`skip_before_action :authenticated`), so any anonymous caller can trigger it.

### [MEDIUM] ReDoS via complex nested-quantifier email regex in `redos_email`
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity)
- **Evidence**:
```
email = params[:email]

email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The pattern contains overlapping alternations and nested quantifiers (e.g. `(([a-zA-Z0-9\-]+\.)+)`), which are susceptible to catastrophic backtracking on specially crafted local-part/domain inputs. Although the `Regexp.timeout` (default 1s in Rails 8) caps per-request time, an unauthenticated attacker can send many crafted requests (`?email=...`) to repeatedly consume worker resources and block the event loop or raise `Regexp::TimeoutError` load. The safe counterpart (`redos_email_safe`) exists, so the vulnerable pattern is unnecessary.

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
      user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is concatenated directly into SQL. An authenticated attacker can supply a crafted id to break out of the string context, enumerate, read, or attempt to modify unintended `users` rows, bypassing the intended user lookup.

### [CRITICAL] Unauthenticated mass assignment during signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
  def user_params
    params.require(:user).permit!
  end
```
```
  def create
    user = User.new(user_params)
    if user.save
      session[:user_id] = user.id
```
- **Explanation**: `:new` and `:create` skip authentication, and `permit!` allows every attribute to be assigned. An unauthenticated attacker can submit privileged attributes such as `admin`, role, or verification flags when creating an account, then receive a session for the newly created privileged account.

### [CRITICAL] IDOR and privilege escalation via account update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
      user = User.where("id = '#{params[:user][:id]}'")[0]
```
```
  def user_params_without_password
    params.require(:user).permit(:email, :admin, :first_name, :last_name)
  end
```
```
        user.update(user_params_without_password)
        if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
          user.password = params[:user][:password]
        end
```
- **Explanation**: `update` loads the target user solely from attacker-controlled `params[:user][:id]`, without requiring the target to be `current_user`. The permitted attributes include `:admin`, and the password can be set for the selected user. An authenticated attacker can therefore modify any account, grant themselves/a chosen account admin status, or reset another user's password and take over the account.

## app/controllers/work_info_controller.rb

### [HIGH] Broken access control / IDOR on work info view
- **File**: `app/controllers/work_info_controller.rb:3-9`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The controller loads any `User` from the `user_id` parameter and only rejects missing users and admins. Any authenticated (or unauthenticated, depending on ApplicationController) requester can supply another user's `id` and, if that user is not an admin, reach the `index` template rendering that user's work information. There is no check that the current user owns the record (or is otherwise authorized to view it), so an attacker can enumerate `user_id` values and harvest other users' work info. The conditional also fails open for non-admin users, which is exactly the path that renders the sensitive data. Fix by verifying `current_user` is the requested user (or an authorized viewer) and explicitly halting with a forbidden response otherwise.

_Note: the admin/non-admin branch also has a logic flaw (the error message is shown even when the user exists but is an admin), but the exploitable issue is the missing object-level authorization check._

## app/models/benefits.rb

### [CRITICAL] Shell command injection via unsanitized filename in `system`
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The attacker-controlled `file.original_filename` (and the path derived from it) is interpolated directly into a shell command string passed to `system`. A malicious filename containing shell metacharacters (e.g. `x; touch /tmp/pwn;`) executes arbitrary commands with the privileges of the application process. Since `full_file_name` already embeds the raw filename, even a benign-looking name in a crafted upload yields remote code execution.

### [HIGH] Path traversal / arbitrary file write via unsanitized original filename
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: `file.original_filename` is concatenated directly onto `public/data` with no sanitization or normalization. Uploading a file named `../../some/path/file` causes `File.open(..., "wb+")` to write the attacker's content to an arbitrary location on disk (path traversal), potentially overwriting application files (e.g. configuration, initializers, or scripts) and leading to code execution or denial of service.

_Note: A second caller also passes the same unsanitized name into the `system` command (see above), compounding the risk._

## app/models/user.rb

### [HIGH] Passwords hashed with MD5 (unsalted)

- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327 / CWE-916
- **Evidence**:
```
self.password = Digest::MD5.hexdigest(self.password)
```
```
if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: Passwords are stored/verified using unsalted MD5. MD5 is cryptographically broken and vulnerable to rainbow tables/precomputation, so a database leak or bit-flip lets an attacker instantly recover user credentials. Passwords should use a slow, salted password hashing function (e.g., bcrypt/Argon2).

### [MEDIUM] Authentication/auth token derived deterministically from user ID

- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330 (Predictable pseudo-random number / token)
- **Evidence**:
```
self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The `auth_token` is generated by encrypting the user's numeric `id` rather than a cryptographically random value. If the encryption is deterministic (no random nonce/IV per token, as the `Encryption.encrypt_sensitive_value` helper is used this way), tokens are predictable and reusable across accounts or time — an attacker who knows or can guess the encryption scheme/key can derive tokens for other users by encrypting their IDs. Tokens should be random (`SecureRandom.hex`/`SecureRandom.base64`) with a fresh, unpredictable value per user.

## app/models/work_info.rb

### [MEDIUM] SSN stored in plaintext because the encryption callback is disabled
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```
    #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` callback — the only thing that would encrypt the SSN — is commented out, and no other code path encrypts `SSN` before persistence. As a result, `WorkInfo#SSN` (a highly sensitive identifier) is written to the database in plaintext. Anyone with read access to the database, backups, or a leaked query can harvest plaintext SSNs. The dead `encrypt_ssn`/`decrypt_ssn` methods only add confusion; data is never actually protected.

### [MEDIUM] AES-256-CBC with no authentication and IV reuse per user
- **File**: `app/models/work_info.rb:40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-329 (Improper Verification of Cryptographic Signature)
- **Evidence**:
```
    def cipher_type
      "aes-256-cbc"
    end
```
- **Explanation**: The SSN is encrypted with unauthenticated AES-CBC `(aes.update(self.SSN) + aes.final`) with no HMAC/AEAD tag (e.g., AES-GCM), so `encrypted_ssn` can be silently tampered with; combined with deserialization-style decryption (`decrypt_ssn` feeding attacker-controlled ciphertext into `aes.final`), this enables padding-oracle/malleability attacks and undetected plaintext modification. Additionally, each `user` has a single `key_management` holding a single IV, and all records for that user use the same key + IV (`key[0..31]`, `aes.iv = iv`), so IV reuse across ciphertexts with the same key leaks plaintext relationships (CBC keystream reuse) and defeats semantic security.

### [LOW] Hardcoded-length key slicing and IV handling may fail or be inconsistent
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
      aes.key = key[0..31]
```
- **Explanation**: The key is sliced by character positions (`key[0..31]`) rather than read as a fixed 32-byte value, and `iv` is conditionally applied (`aes.iv = iv if iv != nil`). If the IV is absent the cipher silently proceeds without a per-message IV (falling back to a deterministic default), and the slicing/`iv` presence logic is fragile across encodings. This weakens the intended confidentiality guarantees and makes the crypto behavior inconsistent between save-time and decrypt-time.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via html_safe on user first_name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-controlled input that is marked HTML-safe, bypassing Rails' output escaping. An attacker who sets their first name to a script payload (e.g., `<script>alert(document.cookie)</script>`) will have arbitrary JavaScript executed in the context of every authenticated page's header for any user viewing it — including an attacker viewing their own profile or an admin viewing the attacker's rendered content. This enables session/token theft and full account compromise of any user who loads the page rendering the payload.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter in login view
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
- **Explanation**: The `location.hash` fragment is attacker-controlled. An attacker crafts a link to the login page with a hash such as `#x=<img src=x onerror=alert(1)>`. The script decodes the value and injects it into the DOM via `document.write` without sanitization, executing arbitrary JavaScript in the login page context. This can steal session tokens/cookies, phish the victim, or perform actions as the authenticated user.

### [MEDIUM] Potentially attacker-controlled post-login redirect via hidden `url` field
- **File**: `app/views/sessions/new.html.erb:39`
- **CWE**: CWE-601
- **Evidence**:
```
<%= hidden_field_tag :url, @url %>
```
- **Explanation**: The form submits a hidden `url` parameter carrying `@url` (presumably a redirect target). If the login controller honors this value without validating it is a same-origin path, an attacker can craft an authenticated link (e.g., to a fake `login?url=https://evil.example`) so that after the victim logs in they are redirected to an external attacker-controlled site, enabling phishing/credential theft. The value should be validated server-side (e.g., only allow relative paths or same-host URLs) before redirect.

## config/initializers/constants.rb

### [HIGH] Hardcoded cryptographic salt/IV in source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The token salt and IV are embedded in a checked-in initializer, so anyone with repository, CI, build, or deployment access can read them. Salts used for token/session/key derivation must be secret or unique per deployment; exposure undermines token integrity and can enable predictability/forgeability or reuse of crypto material depending on how the value is used. These values should be injected from environment/secrets management and rotated; any material already committed should be treated as compromised.

## config/initializers/key.rb

### [MEDIUM] Hardcoded application key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: A static key is committed to the repository and used in any non-production environment, making it publicly known rather than rotated per-deployment. Anyone with repository access can forge anything protected by this key (e.g., signed/encrypted values derived from `KEY`) and can replay or validate attacker-crafted tokens. Note the production branch is empty, so production would lack this key entirely, while development/test rely on a well-known hardcoded value. Secrets should be supplied via environment variables or a secrets manager instead of source control.

_No other vulnerabilities found._

## config/initializers/session_store.rb

### [MEDIUM] Session cookie marked non-HttpOnly
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: Setting `httponly: false` allows client-side JavaScript to read the session cookie. If an attacker can run script in the browser (e.g., via XSS or a compromised third-party asset/domain), they can exfiltrate the session cookie and reuse it to hijack or impersonate the logged-in user. The session cookie should be `httponly: true`.

## openshift-configs/Dockerfile

### [HIGH] Unmaintained base image with unpinned tag
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is end-of-life and no longer receives security fixes, leaving known vulnerabilities in Ruby, OpenSSL and related libraries unpatched. The tag is also mutable and not pinned by digest or a verified mirror, so the exact bits pulled at build time are not guaranteed, creating a supply-chain risk. Fix by using a supported Ruby (e.g., current 2.7/3.x) and pinning the image by digest (`ruby:<tag>@sha256:...`).

### [MEDIUM] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
ADD . /myapp
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The Dockerfile sets no `USER`, so the image defaults to root. Combined with `chmod -R g+rwX` / `chgrp -R 0`, files are group-accessible/writable for root-group members, and any process spawned in the container inherits broad write access to application files. A code execution flaw or compromised dependency in the app would run with root privileges and write access across the filesystem. Add an unprivileged `USER`/`UID` and avoid broad group-write bits.

Note: `apt-get` installs without version pinning and leaves `build-essential`, apt lists and toolchain in the final image (CWE-1104/attack-surface); those are more hardening/surface-reduction items than directly exploitable flaws, so they are not counted as separate findings.
