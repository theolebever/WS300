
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
- **Explanation**: The Dockerfile sets no `USER` directive and the base image runs as root, so the application process and any services in the final image run with root privileges. A compromise of the app can gain broader filesystem/network access from the container.

### [MEDIUM] Base image is referenced by mutable tag instead of digest
- **File**: `Dockerfile:1`
- **CWE**: CWE-353
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: `ruby:3.4.1` is a mutable tag and is not pinned to a content-addressed digest or verified artifact. The build can silently pull a different image over time, removing reproducibility and weakening supply-chain control.

### [MEDIUM] Whole build context is copied into the image
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire build context, including local files not meant for the image (`.env`, credentials, `.git`, build artifacts), into the final image unless a restrictive `.dockerignore` exists. Secrets and source data present in the context become embedded in image layers and are retrievable from the image.

## app/controllers/admin_controller.rb

### [CRITICAL] Mass assignment of user attributes (privilege escalation via `admin` flag)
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
- **Explanation**: `params[:user]` is converted with `to_unsafe_h` and passed straight to `user.update`, with only blank password fields filtered out. No strong parameters or attribute whitelist are applied, so an attacker can submit any user attribute — including `admin` — and flip it to true. The comment in the code itself acknowledges this. An attacker who can reach `update_user` (e.g., by exploiting the `admin_param` bypass or via a lower-privileged route) can self-grant or grant another account the admin role.

### [HIGH] Admin authorization bypass via `admin_param` logic
- **File**: `app/controllers/admin_controller.rb:75`
- **CWE**: CWE-639
- **Evidence**:
```
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `:administrative` before_action is only applied when `params[:admin_id] != "1"`. By setting `admin_id=1`, the admin check is skipped entirely for `dashboard`, `analytics`, `get_all_users`, `update_user`, and `delete_user`, allowing a non-admin to invoke admin functionality (list all users, delete users, update users) scoped to user id "1" (or failing user lookups, still bypassing the gate). This is an access-control bypass keyed on attacker-controlled input.

### [HIGH] `get_user` excluded from admin check — unauthenticated/unauthorized user record read
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-639
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
skip_before_action :has_info
```
```
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: `get_user` is explicitly excluded from the `:administrative` check (and `skip_before_action :has_info` removes the base controller's info/auth filter for the whole controller). Any request can call `get_user?admin_id=<arbitrary>`, causing it to load an arbitrary user record by id — an IDOR/broken access control leaking user data. Without a resource-level ownership check, an attacker can enumerate/read other users' data through this endpoint.

### [HIGH] Possible SQL injection via user-controlled column names in `custom_fields`
- **File**: `app/controllers/admin_controller.rb:71`
- **CWE**: CWE-89
- **Evidence**:
```
def custom_fields
  params.require(:field).keys
end
```
```
fields = custom_fields.join(",")
...
@analytics = Analytics.hits_by_ip(params[:ip], fields)
```
- **Explanation**: `params[:field].keys` are attacker-controlled strings joined with commas and passed to `Analytics.hits_by_ip` as the field list. If that helper builds a query by interpolating the field list (the obvious reading of the code, and the reason the lookup happens in one string), an attacker can submit keys like `ip), (SELECT password FROM users--` to inject arbitrary SQL or exfiltrate/alter analytics data. `params[:ip]` is also passed unsanitized for the IP filter. At minimum this is a serious injection risk that must be parameterized or whitelisted against allowed analytics columns.

### [MEDIUM] Authentication filter skipped for entire admin controller
- **File**: `app/controllers/admin_controller.rb:4`
- **CWE**: CWE-306
- **Evidence**:
```
skip_before_action :has_info
```
- **Explanation**: The base controller's `has_info` guard (which presumably enforces that the request carries valid identification/authentication context) is skipped for every action in this controller. Combined with the `admin_param` bypass and the `get_user` exclusion, admin endpoints can be reached without the base authentication precondition, enabling access to admin functionality by unauthenticated or unprivileged requests.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Unauthenticated arbitrary class constantization and model exposure
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-915 (Improper Control of Dynamically-Managed Code)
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
- **Explanation**: The action skips authentication (`skip_before_action :authenticated`) and then passes attacker-controlled `params[:class]` through `constantize`, instantiating any class reachable in the application's constant namespace. An unauthenticated client can request any ActiveRecord model (e.g. `User`, `Account`, `Payment`, tokens/secrets-bearing models) via `index` to dump entire tables as JSON, or `show` to read a specific record. `classify` does not validate the namespace, so no allowlist exists.

### [HIGH] Mobile-request gate never halts the request (authentication/UA check bypass)
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```ruby
before_action :mobile_request?
...
def mobile_request?
  if session[:mobile_param]
    session[:mobile_param] == "1"
  else
    request.user_agent =~ /ios|android/i
  end
end
```
- **Explanation**: A `before_action` whose return value is ignored does not halt the callback chain; the action runs regardless of the result. The only "gate" beyond the skipped `authenticated` check therefore cannot block non-mobile clients — requests with any User-Agent reach `show`/`index`, and `session[:mobile_param]` (when present) is simply a string comparison with no binding to a verified mobile context.

_No other vulnerabilities found._

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: The CSRF token check is commented out, so state-changing requests from authenticated sessions are not protected against cross-site request forgery. An attacker can make a logged-in victim submit forged requests (e.g., parameter-bearing forms/POST/PUT/PATCH/DELETE) to change data or trigger actions.

### [MEDIUM] Request-controlled mailer host/protocol and mutable global config
- **File**: `app/controllers/application_controller.rb:13`
- **CWE**: CWE-644
- **Evidence**:
```
def mailer_options
  ActionMailer::Base.default_url_options[:protocol] = request.protocol
  ActionMailer::Base.default_url_options[:host]     = request.host_with_port
end
```
- **Explanation**: Outgoing mail URLs are generated from the incoming request’s protocol/host and are assigned to a global `ActionMailer::Base` setting. A forged or unexpected `Host`/`X-Forwarded-Host`-derived value can make generated links point to an attacker-controlled origin, enabling phishing/link tampering; the mutable global configuration is also race-prone across concurrent requests.

### [MEDIUM] No-op `sanitize_font` helper exposes unsanitized CSS
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-20
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The helper is registered as a helper method and named as a sanitizer, but returns its input unchanged. If views pass attacker-influenced CSS through it (e.g., font/style settings), untrusted CSS can be emitted without sanitization, enabling CSS injection/style-based abuse and undermining any intended font-safety control.

## app/controllers/benefit_forms_controller.rb

### [HIGH] Arbitrary class instantiation and file read via user-controlled `type`/`name` params
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22 / CWE-94 (path traversal / arbitrary code-ish instantiation)
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:type]` is passed to `constantize`, and `params[:name]` is passed directly to the constructed object. An attacker can supply e.g. `type=File` and `name=/etc/passwd` (or any filesystem path) and the controller will open that file and stream it back via `send_file`, bypassing the intended benefit-form download logic. `constantize` also allows instantiating arbitrary classes in the app/gemspace with attacker-controlled arguments, which can reach additional dangerous behaviors. This yields arbitrary file read (and potentially more) — full bypass of access control for sensitive files outside the `public/data` directory.

### [MEDIUM] Uploaded files stored in the public directory and served without authorization
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-639 (Insecure direct object reference / exposure of sensitive data)
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
@uploaded_files = Dir.glob("#{data_path}/*")...
```
- **Explanation**: Files written by `Benefits.save` land under `public/data`, which is served directly by the web server. Benefit forms (likely containing personal/health-related data) are reachable at `/data/<filename>` without authentication and without any per-user check — any unauthenticated or low-privilege visitor can enumerate and download files uploaded by other users, and extensions other than the restricted image/document types are not meaningfully restricted by content. This exposes sensitive data and allows bypassing the controller's access checks.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via Marshal.load on user-controlled input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `user` parameter is base64-decoded and passed directly to `Marshal.load` on a route that skips authentication. An attacker can craft a malicious serialized object (e.g., a `User` or any gadget) to be instantiated in the application process, achieving arbitrary code execution/object instantiation with the privileges of the app. This is a classic unserialize RCE.

### [HIGH] Predictable, non-expiring password-reset token
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-331 / CWE-330
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The reset token is deterministic (`user_id` + MD5 of the email, a public/known value) and has no expiry, nonce, or single-use semantics. Anyone who knows or guesses a victim's email (or the user id) can compute the token offline and pass `confirm_token`, then reset the victim's password — full account takeover. MD5 is also a broken hash for this purpose and is unsuitable for security tokens.

### [HIGH] Reflected/stored XSS via unescaped email in flash rendered as HTML-safe
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is attacker-controlled and interpolated into a string marked `.html_safe`, bypassing Rails' output encoding. If the flash message is rendered unescaped (e.g., via `html_safe`/raw), a crafted email containing HTML/script executes in the browser of the visitor, enabling session theft/XSS.

### [MEDIUM] Password reset sets password on attacker-influenced user object without verification of reset intent
- **File**: `app/controllers/password_resets_controller.rb:8`
- **CWE**: CWE-287
- **Evidence**:
```
if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
  user.password = params[:password]
  user.save!
```
- **Explanation**: Combined with the `Marshal.load` above (and no binding of the reset to a validated token), the reset action can write a new password onto an attacker-supplied object/user. Even setting aside the deserialization flaw, this flow does not tie password changes to an authenticated reset token, allowing password changes outside the intended verified flow.

### [LOW] Unchecked nil user in token validation
- **File**: `app/controllers/password_resets_controller.rb:56`
- **CWE**: CWE-476
- **Evidence**:
```
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: If the regex matches but the id does not exist, `@user` is nil and `@user.email` raises, causing errors/500s for crafted tokens. Not directly exploitable beyond instability, but removes the safe-failure path of `is_valid?`.

## app/controllers/pay_controller.rb

### [HIGH] Insecure direct object reference / missing ownership check on Pay deletion
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: `params[:id]` is used directly with no verification that the record belongs to `current_user`. Any authenticated user can iterate IDs (e.g. via sequential parameters) and destroy other users' pay records. This is an unauthorized deletion / destructive-action flaw with potential impact on user financial records.

### [HIGH] Server-side decryption oracle for arbitrary attacker-supplied ciphertext
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-321 (Use of Hard-Coded/Static Cryptographic Key — more precisely CWE-200 Exposure of Sensitive Information) / CWE-327
- **Evidence**:
```
decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
```
- **Explanation**: The endpoint accepts an arbitrary `value_to_decrypt` parameter and returns the plaintext. An authenticated user can submit ciphertexts captured elsewhere (e.g., other users' bank account numbers) and have the server decrypt them with the application's secret key, returning sensitive data (bank account numbers) belonging to other users. This is a decryption oracle / authorization bypass on sensitive data.

### [MEDIUM] (lower priority) Unbounded creation / error handling in update_dd_info
- **File**: `app/controllers/pay_controller.rb:16`
- **CWE**: CWE-754 (Improper Check for Unusual or Exceptional Conditions)
- **Evidence**:
```
msg = true if pay.save!
```
- **Explanation**: `save!` raises on validation failure, yielding an unhandled exception rather than a controlled response; not directly exploitable for compromise, but it is unreliable error handling around mass-assignment-like input (`bank_account_num`, `bank_routing_num`, `dd_percent`) with no validation/authorization on ownership of the resulting record.

## app/controllers/sessions_controller.rb

### [HIGH] Post-login open redirect to attacker-controlled URL
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: After successful authentication, the controller redirects to `params[:url]` without validating that the URL is same-origin or a relative path. An attacker can craft a login link such as `/sessions?url=https://evil.example/phish`; users who log in are then redirected to the external site, enabling credential-phishing and misleading session flows. Validate with a same-origin allowlist or restrict redirects to paths starting with `/` and reject protocol-relative/absolute URLs.

## app/controllers/tutorials_controller.rb

### [HIGH] Unauthenticated ReDoS via nested-quantifier regex (`/^(a+)+$/`)
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity)
- **Evidence**:
```
def redos_username
  username = params[:username]
  username_pattern = /^(a+)+$/
  begin
    start_time = Time.now
    is_valid = username =~ username_pattern
```
- **Explanation**: The controller skips `authenticated` (line 4), so this is reachable without any credentials. The `(a+)+` pattern exhibits exponential/catastrophic backtracking: a crafted non-matching username (e.g., a long string of `a`s plus a trailing `b`) makes the regex engine scan an enormous number of combinations. Even with Rails 8's default `Regexp.timeout` (1s), each request burns a worker/thread for ~1 second, allowing unauthenticated attackers to exhaust application capacity.

### [MEDIUM] Unauthenticated ReDoS via complex email regex with nested quantifiers
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity)
- **Evidence**:
```
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: Same exposed, unauthenticated pattern as above. The nested quantifier group `(([a-zA-Z0-9\-]+\.)+)` combined with the surrounding structure is susceptible to catastrophic backtracking on attacker-controlled `params[:email]`. Although `Regexp::TimeoutError` is rescued and `Regexp.timeout` (1s default) limits a single match, each malicious request can still tie up a thread/worker for the full timeout, enabling a resource-exhaustion (DoS) condition against an endpoint with no authentication or rate limiting.

Note: the `supply_chain` and `check_dependencies` actions only render static, illustrative demo content (no real secrets, system data, or live vulnerability scans), so they are not flagged as vulnerabilities on their own.

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection in user update lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is interpolated directly into a raw SQL string. An attacker can inject SQL via the `user[id]` parameter (e.g. `' OR '1'='1' --`) to read, modify, or enumerate the users table, bypassing normal query scoping.

### [HIGH] Mass assignment via permit! on signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` permits every attribute sent by the client. During signup, an attacker can set privileged/self-referencing attributes (e.g. `admin: true`, or any other writable column), granting themselves elevated privileges on account creation.

### [HIGH] Mass assignment of admin flag on account update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: `:admin` is permitted, so any authenticated user can submit `user[admin]=true` in the update request and grant themselves (or another record) admin rights.

### [HIGH] Insecure direct object reference / missing authorization in update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]

if user
  user.update(user_params_without_password)
```
- **Explanation**: The target record is chosen solely from the client-supplied `user[id]`, with no check that the record belongs to `current_user` (the redirect even uses `current_user.id`, confirming intent to edit the current user). An attacker can read/modify any user's account (email, names, admin flag) and, via the same flow, set another user's password.

### [MEDIUM] Password change without current-password verification
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-640
- **Evidence**:
```
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: The new password is accepted with only a client-side confirmation match — no check of the existing/current password. Combined with the IDOR above, this allows account takeover of other users. Even for the legitimate user, a stolen session or request can change the password silently.

## app/controllers/work_info_controller.rb

### [HIGH] Broken access control / IDOR via unvalidated `user_id`
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```
@user = User.find_by(id: params[:user_id])
if !(@user) || @user.admin
  flash[:error] = "Sorry, no user with that user id exists"
  redirect_to home_dashboard_index_path
end
```
- **Explanation**: The action trusts the `user_id` request parameter and only rejects missing users and admins; it never verifies that the current/authenticated user is allowed to view that user's work information (or that `params[:user_id]` matches the caller). An authenticated attacker can change `user_id` to a different non-admin user's id and read that user's work info. The admin/missing-user branch is also inconsistent with a normal authorization rule (admins are refused), indicating the intended authorization check is missing/inverted rather than enforced.

## app/models/benefits.rb

### [CRITICAL] OS command injection via interpolated filename in `system` call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}")
```
- **Explanation**: `full_file_name` and `file.original_filename` are attacker-controlled (the uploaded file's name comes from the client's multipart request). Because the whole command is passed as a single string, it is executed via the shell, so a filename like `x; rm -rf /; #` or `$(...)` injects arbitrary OS commands. An unauthenticated attacker who can trigger this path can execute arbitrary code in the server's context.

### [HIGH] Path traversal via uploaded filename
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
```
- **Explanation**: `file.original_filename` is not sanitized or constrained to a basename. A filename containing `../` (e.g., `../../config/secrets.yml`) causes `full_file_name` to resolve outside the `public/data` directory. The subsequent `File.open(full_file_name, "wb+")` will overwrite or create arbitrary files writable by the application process (e.g., application code, config files), enabling arbitrary file overwrite/content injection on the server.

## app/models/user.rb

### [HIGH] Unsalted MD5 password hashing
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327 (also CWE-916)
- **Evidence**:
```
def hash_password
  if will_save_change_to_password?
    self.password = Digest::MD5.hexdigest(self.password)
  end
end
```
- **Explanation**: MD5 is a broken, fast hash unsuitable for password storage; there is no salt. An attacker who obtains the `password` column can use rainbow tables or cheap brute-force/GPU attacks to recover plaintext passwords for all users. The same MD5 check is used at line 45 during authentication. Passwords should be hashed with a slow, salted password hashing function (bcrypt, Argon2, scrypt).

### [HIGH] Predictable authentication token derived from sequential user ID
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330 / CWE-798
- **Evidence**:
```
def generate_token(column)
  loop do
    self[column] = Encryption.encrypt_sensitive_value(self.id)
    break unless User.exists?(column => self[column])
  end
  self.save!
end
```
- **Explanation**: The `auth_token` is a deterministic encryption of `self.id`. It is not a cryptographically random, unpredictable secret. Tokens are a pure function of the sequential, predictable user ID, and there is no secret randomness mixed in; an attacker with access to the encryption mechanism/key or a network path where tokens leak can enumerate or derive valid tokens for known IDs (e.g., id 1, 2, 3...). Session/authentication tokens must be generated with a CSPRNG (e.g., `SecureRandom.hex(...)`) and be unguessable.

### [MEDIUM] Account-enumeration via authentication error messages
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
raise "#{email} doesn't exist!" if !(user)
...
raise "Incorrect Password!"
```
- **Explanation**: `authenticate` raises distinct, attacker-visible errors depending on whether the email exists. This lets an attacker enumerate valid registered email addresses (and, combined with an attacker-visible response, determine valid accounts), aiding credential-stuffing and targeted attacks. A generic "invalid credentials" error should be returned for both cases.

### [LOW] Weak password policy (minimum 6 characters)
- **File**: `app/models/user.rb:7`
- **CWE**: CWE-521
- **Evidence**:
```
length: {within: 6..40},
```
- **Explanation**: A 6-character minimum (max 40) is insufficient for a password stored as a plain MD5 digest. Combined with the unsalted MD5 hashing, very short passwords are trivially recovered, further weakening existing accounts.

## app/models/work_info.rb

### [HIGH] SSN encryption hook disabled, leaving SSN stored/readable in plaintext
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```
    #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` callback is commented out, so the `SSN` column is written as-is to the database and never encrypted. `decrypt_ssn`/`last_four` then operate on `encrypted_ssn` (which will be nil), while the plaintext SSN persists in the DB and in any backups, logs, or replication streams. Anyone with read access to the `work_info` table (SQL injection, compromised DB credentials, insider, accidental exposure of a dump) obtains full SSNs of users, a major privacy/compliance breach.

### [MEDIUM] AES-256-CBC used without integrity protection (no MAC/AEAD)
- **File**: `app/models/work_info.rb:13`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```
      aes = OpenSSL::Cipher.new(cipher_type)
      aes.encrypt
      aes.key = key[0..31]
      aes.iv = iv if iv != nil
```
- **Explanation**: The code uses `aes-256-cbc` with no authentication tag (no HMAC/AEAD such as AES-GCM or CCM). CBC is malleable and vulnerable to padding-oracle/bit-flipping attacks: an attacker who can modify the stored `encrypted_ssn` (e.g., via a secondary write path, DB replication, or manipulation of backups) can flip bits predictably and cause the decrypted plaintext to change, or infer/alter sensitive data. Data integrity is unverified, so tampering may be silently accepted.

### [LOW] Derived/truncation of key and always-required IV with no randomness guarantee
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
      aes.key = key[0..31]
      aes.iv = iv if iv != nil
```
- **Explanation**: The key is unconditionally truncated to the first 32 bytes of a global `KEY` without validating its length/entropy (`key[0..31]` silently pads/short-keys if `KEY` is shorter than 32 bytes), and the IV comes entirely from `key_management.iv` and is never freshly generated/stored alongside ciphertext. If that IV is reused across records or is weak/constant, CBC confidentiality degrades (same-IV reuse across different plaintexts leaks relationships) and truncation reduces effective key strength. Requires an IV-nonce uniqueness guarantee and a properly length-checked key.

_No other vulnerabilities found._

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is rendered into the page without HTML escaping. If a user sets their first name to an HTML/JS payload (e.g. `<script>alert(document.cookie)</script>` or an `<img onerror=...>` payload), it will be injected verbatim into every page of the authenticated layout for that user (and potentially other users viewing shared/admin contexts), resulting in persistent XSS. The comment shows the `html_safe` was added without validation, bypassing Rails' default escaping. The fix is to remove `.html_safe` and let Rails escape the value.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
   83     try {
   84       var hashParam = location.hash.split("#")[1];
   85       if (hashParam) {
   86         var paramName = hashParam.split('=')[0];
   87         var paramValue = decodeURIComponent(hashParam.split('=')[1]);
   88         // VULNERABLE: Directly writing user input to DOM
   89         document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
   90       }
```
- **Explanation**: `location.hash` is attacker-controlled. The value after `=` is decoded and concatenated directly into a string passed to `document.write` (unsanitized), so any HTML/script contained in the hash is injected into the page. An attacker can craft a login URL such as `/sessions/new#x=<script>alert(document.cookie)</script>` (or `<img src=x onerror=...>`) and, when a victim visits it, the script executes in the application origin — enabling session-cookie theft, phishing, or other DOM-based attacks. `paramName` is captured but unused, and no encoding, sanitization, or `textContent` usage guards the output.

## config/initializers/constants.rb

### [HIGH] Hardcoded cryptographic salt and IV in source code
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The salt and IV are plaintext constants committed to the repository. An attacker with any read access to the source (or its history) can extract them and use them to defeat the intended cryptographic key derivation/encryption. Salts are meant to be unique, non-secret public values, but hard-coding a single static salt means all tokens derive from the same material, enabling rainbow-table/dictionary attacks against token hashes; a hard-coded IV also removes the per-message randomness required for safe symmetric encryption (e.g., AES-CBC/CTR) and, if reused across messages, can leak plaintext relationships. These values must be moved to environment variables/secrets management and rotated.

Same issue applies to `RG_IV` at line 4 (`config/initializers/constants.rb:4`), which repeats the same hardcoded-secret problem.

### [HIGH] Hardcoded IV constant
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-321
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A statically known IV reused for encryption destroys confidentiality guarantees: for AES-CBC/ECB and similar modes, identical IVs/keys across ciphertexts enable pattern recovery and known-plaintext attacks, and if the value is also used to seed PRNGs/token generation it compromises uniqueness. An attacker who obtains this constant (trivially, from the repo) can interact with or predict encrypted/token values. It should be generated per operation and kept out of source control.

## config/initializers/key.rb

### [MEDIUM] Hardcoded cryptographic key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: The key value is checked into source control and used outside production, so anyone with repository or build-artifact access can read it. If this key is used for Rails/session/cookie signing or secret-derived material, the attacker can forge signed data or otherwise undermine the protections depending on how `KEY` is consumed. The production branch has no secret retrieval, so it also does not provide a safe fallback. This should be supplied via environment/secret manager and kept out of source; severity may be lower only because the current configuration restricts it to non-production, but it must not ship to real deployments.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie set with `httponly: false`
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004 (Sensitive Cookie Without HttpOnly Flag)
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is explicitly configured as readable by client-side JavaScript. Any XSS vulnerability in the application (or any injected script) can read `document.cookie` and steal the `_railsgoat_session` token, allowing the attacker to replay the victim's authenticated session without their credentials. The default (`httponly: true`) should not be disabled.

_No other issues noted in this file (e.g., missing `secure`/`same_site` are not explicitly shown, but the explicit `httponly: false` is the confirmed defect)._

## openshift-configs/Dockerfile

### [MEDIUM] Outdated/EOL base image `ruby:2.6.5`
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 and its bundled system libraries are past end-of-life and no longer receive security patches. The image will ship known exploitable vulnerabilities in Ruby, OpenSSL, and other components. Any dependency with unpatched CVEs becomes an exploitable surface in the running application.

### [HIGH] Application runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:2-10`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
RUN mkdir /myapp
WORKDIR /myapp
ADD Gemfile /myapp/Gemfile
...
RUN chgrp -R 0 /myapp \
    && chmod -R g+rwX /myapp
```
- **Explanation**: The Dockerfile never switches to an unprivileged user. The container process runs as root, so any code execution or vulnerability in the application (e.g., unauthenticated request handlers) yields root-level capabilities inside the container, including writing files and interacting with mounted volumes.

### [MEDIUM] `ADD . /myapp` copies build context unchecked (secrets/sensitive files baked into image)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200 (Exposure of Sensitive Information) / CWE-538
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: With no `.dockerignore` shown, the entire build context—including `.env`, credentials, private keys, local config, and developer files—is copied into the image and shipped/layered. Any such secrets become readable to anyone with access to the image (e.g., by extracting layers). `ADD` also has surprising behavior (unpacking archives); `COPY` would be safer.

### [LOW] Broad group-write/execute permissions (`chmod -R g+rwX`) on the app tree
- **File**: `openshift-configs/Dockerfile:9-10`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
    && chmod -R g+rwX /myapp
```
- **Explanation**: Files are made readable/writable by group 0 and executable files marked `+x` recursively. Combined with the root-running process and the unchecked `ADD .`, any file copied into the image (including secrets) is made writable within the group context and world-traversable. Permissions should be minimized and sensitive files kept out of the image entirely.

_Note: dependency vulnerabilities in the bundled gems cannot be confirmed from this file alone—`Gemfile.lock` contents are not shown, so that is not reported._
