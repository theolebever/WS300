
## Dockerfile



### [MEDIUM] Container runs as root by default
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: The Dockerfile does not define a `USER` directive, so the application process starts with the default root user. If an attacker compromises the Ruby application or a gem, they gain root privileges inside the container, can modify application files, read sensitive environment variables or mounted secrets, and may have an easier path to container escape or lateral movement.

## app/controllers/admin_controller.rb



### CRITICAL Broken access control: administrative check bypassed by client-controlled admin_id
- **File**: `app/controllers/admin_controller.rb:75`
- **CWE**: CWE-639
- **Evidence**:
```
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: `before_action :administrative` is only run when `admin_param` returns true. Because `admin_param` is based on the request parameter `admin_id`, an attacker can send `admin_id=1` to make it return false and skip the administrative check for `analytics`, `get_all_users`, `update_user`, and `delete_user`. This allows a non-admin to reach privileged admin actions, enumerate users, view analytics, and modify or delete user ID 1; combined with the mass-assignment flaw, it can lead to account takeover or privilege escalation.

### CRITICAL Mass assignment allowing privilege escalation and account takeover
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
- **Explanation**: The controller converts user-supplied parameters to an unsafe hash and passes that hash directly to `user.update`. This bypasses strong parameter filtering and allows mass assignment of arbitrary attributes, including `admin`, `password`, and other sensitive fields. An attacker can submit `user[admin]=true` or `user[password]=attacker` to escalate privileges or take over an account. With the `admin_id=1` authorization bypass, a non-admin can target user ID 1 and set its password.

### HIGH Broken access control: get_user is excluded from the administrative check
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
```
- **Explanation**: The `except: [:get_user]` clause disables the administrative filter for the `get_user` action. Any caller that can reach the controller can request `get_user` with an arbitrary `admin_id`, causing the action to load and expose `@user` and the user's admin status. This enables user enumeration and unauthorized access to user data (IDOR/information disclosure), and may reveal sensitive attributes if rendered by the view.

### HIGH SQL injection via user-controlled dynamic field list
- **File**: `app/controllers/admin_controller.rb:13`
- **CWE**: CWE-89
- **Evidence**:
```
      else
        fields = custom_fields.join(",")
      end

      if params[:ip]
        @analytics = Analytics.hits_by_ip(params[:ip], fields)
```
- **Explanation**: `custom_fields` returns the keys of the user-supplied `field` parameter, and those keys are joined into a raw comma-separated string that is passed to `Analytics.hits_by_ip`. If the model method interpolates `fields` into a SQL SELECT clause (the usual pattern for a comma-separated field list), an attacker can inject arbitrary SQL through `field` keys, for example `field[*, (SELECT password FROM users)]=x`. This can expose or modify data depending on the query context.

## app/controllers/api/v1/mobile_controller.rb



### [CRITICAL] Unauthenticated arbitrary model data exposure via client-controlled constantization
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-639
- **Evidence**:
```
def show
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.find(params[:id]).to_json
  end
end
```
- **Explanation**: The controller skips authentication and allows the client to choose the Ruby constant to load. An attacker can request `?class=User&id=1` or `?class=Admin&id=1` without valid credentials, causing disclosure of arbitrary application data. The same pattern in `index` allows dumping entire tables via `model.all.to_json`.

### [MEDIUM] Insecure authorization based on spoofable User-Agent
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-603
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
- **Explanation**: The only access gate for an unauthenticated endpoint is a spoofable `User-Agent` check (or a session flag). Any attacker can set `User-Agent: iOS` or `User-Agent: Android` to satisfy `mobile_request?`, bypassing the intended mobile-only restriction and reaching the data-exposure actions.

## app/controllers/application_controller.rb



### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: CSRF protection is commented out for the base controller, leaving state-changing actions unprotected. An attacker can host a page that submits a form or issues a state-changing request using the victim's session cookie, causing unauthorized actions such as modifying data or performing privileged operations.

### [MEDIUM] Host header injection in mailer URL options
- **File**: `app/controllers/application_controller.rb:14`
- **CWE**: CWE-441
- **Evidence**:
```
ActionMailer::Base.default_url_options[:protocol] = request.protocol
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: The mailer host and protocol are derived from the current request. If the application does not strictly validate or lock down the `Host` header, an attacker can trigger mail generation with a malicious host, causing email links to point to an attacker-controlled domain. This enables phishing, token theft, or password-reset poisoning. Mutating `ActionMailer::Base` globally per request can also leak host values across concurrent requests.

### [MEDIUM] No-op CSS/font sanitization helper
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The helper is exposed to views via `helper_method` but performs no sanitization. If used to render user-controlled CSS or font-related data, it allows CSS injection and can lead to XSS, data exfiltration, or UI redressing.

## app/controllers/benefit_forms_controller.rb



## app/controllers/password_resets_controller.rb



### CRITICAL Insecure deserialization of untrusted user input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
      user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The unauthenticated action deserializes a client-supplied `user` parameter with `Marshal.load`. An attacker can send a malicious serialized Ruby object that executes code during deserialization, leading to remote code execution.

### CRITICAL Predictable password reset token
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-640
- **Evidence**:
```
    def generate_token(id, email)
      hash = Digest::MD5.hexdigest(email)
      "#{id}-#{hash}"
    end
```
- **Explanation**: The reset token is deterministic from the user ID and MD5 of the email, with no secret, randomness, expiration, or single-use enforcement. An attacker who knows or guesses the target email and user ID can compute a valid token, call `confirm_token`, and reset the password, resulting in account takeover.

### HIGH Broken access control in password reset
- **File**: `app/controllers/password_resets_controller.rb:5`
- **CWE**: CWE-863
- **Evidence**:
```
    def reset_password
      user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?

      if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
        user.password = params[:password]
        user.save!
```
- **Explanation**: The reset action never validates a password reset token; it trusts the client-supplied serialized `user` object to determine which account to update. An attacker who obtains or forges a serialized user object can reset an arbitrary account's password without possessing a valid token.

### MEDIUM Reflected cross-site scripting via unsafe flash message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: User-controlled `params[:email]` is interpolated into a flash message and marked `html_safe`. When the flash is rendered, the value is not escaped, allowing an attacker to inject HTML/JavaScript (e.g., `<script>`) that executes in another user's browser, enabling session theft or malicious actions.

### LOW User enumeration via password reset responses
- **File**: `app/controllers/password_resets_controller.rb:33`
- **CWE**: CWE-204
- **Evidence**:
```
        flash[:success] = "Password reset email sent to #{params[:email]}"
```
- **Explanation**: The controller returns a distinct success message when the submitted email exists and a different error message when it does not. An attacker can enumerate valid account emails, facilitating targeted password resets, credential stuffing, or phishing.

## app/controllers/pay_controller.rb



### [HIGH] Broken access control allows deletion of any Pay record
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
      pay = Pay.find_by_id(params[:id])
      if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action does not verify that the `Pay` record belongs to `current_user` before destroying it. An authenticated attacker can supply another user's `Pay` record ID and delete that user's direct deposit/payment configuration, causing data loss or disruption.

### [HIGH] Missing authorization on sensitive value decryption endpoint
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-639
- **Evidence**:
```
      decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
      respond_to do |format|
        format.json { render json: {account_num: decrypted || "No Data" } }
      end
```
- **Explanation**: The `decrypted_bank_acct_num` action decrypts and returns a bank account number from an arbitrary caller-supplied ciphertext without checking ownership or authorization. If an attacker obtains ciphertexts for other users' bank account numbers (for example from logs, backups, or another endpoint), they can submit them here to recover plaintext sensitive financial data.

## app/controllers/sessions_controller.rb



### [MEDIUM] Open redirect via unvalidated URL parameter
- **File**: `app/controllers/sessions_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```
path = params[:url].present? ? params[:url] : home_dashboard_index_path
        redirect_to path
```
- **Explanation**: `path` is taken directly from user-controlled `params[:url]` and passed to `redirect_to` without validation. An attacker can craft a login link such as `/sessions?url=https://evil.example` or `/sessions?url=//evil.example`. After the victim successfully authenticates, the application redirects them to the attacker-controlled destination, enabling phishing, credential/token harvesting, or other social-engineering attacks.

### [LOW] Exception message disclosure in login error handling
- **File**: `app/controllers/sessions_controller.rb:28`
- **CWE**: CWE-209
- **Evidence**:
```
        flash[:error] = e.message
```
- **Explanation**: If `User.authenticate` raises a `RuntimeError`, the exception message is passed to the client via `flash[:error]`. Depending on the message content, this can disclose internal implementation details or enable user enumeration, for example by revealing whether an email address exists versus whether the password is incorrect. An attacker can trigger this by submitting crafted login requests.

## app/controllers/tutorials_controller.rb



## app/controllers/users_controller.rb



### [CRITICAL] SQL injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: An authenticated attacker can supply a malicious `params[:user][:id]` value such as `' UNION SELECT ... --` to alter the generated SQL query. This can expose arbitrary database contents, bypass data boundaries, or in some configurations enable further data manipulation. The lookup should use a parameterized condition such as `User.where(id: params[:user][:id])` or `User.find`.

### [CRITICAL] Broken access control / IDOR in user update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]

if user
  user.update(user_params_without_password)
  if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
    user.password = params[:user][:password]
  end
  message = true if user.save!
```
- **Explanation**: The action does not verify that the requested user is the authenticated `current_user`. Any authenticated user can set `params[:user][:id]` to another user's ID, update that user's email/name/admin flag, and change the target's password without knowledge of the current password. This enables account takeover and privilege escalation.

### [CRITICAL] Mass assignment via permit! in user creation
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `user_params` is used in `create` to build a new `User`. `permit!` disables strong parameters, allowing an attacker to include arbitrary attributes such as `admin=true` or other privileged fields in the signup request. If the `User` model exposes those attributes, the attacker can create an account with elevated privileges.

### [HIGH] Mass assignment of admin attribute in update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
params.require(:user).permit(:email, :admin, :first_name, :last_name)
```
- **Explanation**: The update action permits the `admin` attribute for any authenticated user. Even if the IDOR were fixed to only update `current_user`, a user could set `user[admin]=true` to grant themselves administrative privileges. This is a direct privilege escalation weakness.

## app/controllers/work_info_controller.rb



### HIGH Missing authorization check for user-specific resource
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
- **Explanation**: The action loads a user from a user-controlled `user_id` and then assigns `@user` without verifying that the current user is allowed to view that user’s work information. Any authenticated user can supply another non-admin user’s ID and access the resulting view, enabling unauthorized disclosure of user-specific data.

## app/models/benefits.rb



### [HIGH] Path traversal via unsanitized uploaded filename
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
```
- **Explanation**: The client-controlled `file.original_filename` is used directly to build a filesystem path. An attacker can supply a filename containing path traversal sequences such as `../` to write the uploaded file outside the intended `public/data` directory. This can overwrite application files or create malicious files, potentially leading to remote code execution or data integrity compromise.

### [CRITICAL] Command injection in backup command
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `system` call is invoked with a single interpolated string, so the shell interprets metacharacters in the user-controlled `file.original_filename`. An attacker can provide a filename containing shell metacharacters such as `;`, `|`, or backticks to execute arbitrary commands as the Rails process user, resulting in full remote code execution.

## app/models/user.rb



### [HIGH] Weak password hashing with unsalted MD5
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-328
- **Evidence**:
```
      if will_save_change_to_password?
        self.password = Digest::MD5.hexdigest(self.password)
      end
```
- **Explanation**: Passwords are stored as unsalted MD5 digests, and authentication compares MD5 digests at line 45. MD5 is fast and cryptographically broken, so an attacker who obtains password hashes can crack them with rainbow tables or brute force, and online brute-force attacks are also easier.

### [LOW] User enumeration via authentication error messages
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
      raise "#{email} doesn't exist!" if !(user)
      if user.password == Digest::MD5.hexdigest(password)
        auth = user
      else
        raise "Incorrect Password!"
      end
```
- **Explanation**: The method raises different exceptions for nonexistent users and incorrect passwords. If these exceptions or their messages are exposed to the client or logs, an attacker can enumerate valid email addresses, enabling targeted phishing or credential stuffing.

## app/models/work_info.rb



### [MEDIUM] Unauthenticated AES-CBC encryption
- **File**: `app/models/work_info.rb:21`
- **CWE**: CWE-327
- **Evidence**:
```
def decrypt_ssn
  aes = OpenSSL::Cipher.new(cipher_type)
  aes.decrypt
  aes.key = key[0..31]
  aes.iv = iv if iv != nil
  aes.update(self.encrypted_ssn) + aes.final
end
```
- **Explanation**: AES-CBC provides confidentiality but no integrity. An attacker who can modify `encrypted_ssn` can perform bit-flipping to change the decrypted SSN, or, if decryption errors or timing are observable, exploit a padding oracle. Use an authenticated cipher such as AES-256-GCM or add an HMAC over the ciphertext.

### [LOW] CBC IV reuse because the IV is stored and not regenerated
- **File**: `app/models/work_info.rb:16`
- **CWE**: CWE-323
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

def iv
  raise "No IV for this User" unless self.key_management.try(:iv).present?
  self.key_management.iv
end
```
- **Explanation**: The IV is read from `key_management` and is not regenerated for each encryption. If `encrypt_ssn` is invoked more than once for the same key, the same IV is reused. In CBC, IV reuse can leak plaintext equality and weaken confidentiality. Generate a fresh random IV for each encryption and store it with the ciphertext.

## app/views/layouts/shared/_header.html.erb



### HIGH Stored XSS via `html_safe` on user-controlled profile field
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-controllable profile data, but `html_safe` marks it as safe and disables Rails ERB escaping. An attacker can set a malicious value such as `<img src=x onerror=alert(1)>` in their first name. When the header is rendered, the injected markup/script is executed in the victim’s browser, enabling session theft, CSRF actions, or other client-side attacks.

## app/views/sessions/new.html.erb



### HIGH DOM-based Cross-Site Scripting (XSS) via URL hash parameter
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
- **Explanation**: An attacker can craft a URL with a malicious fragment, such as `https://app.example.com/sessions/new#x=<script>/* payload */</script>` or `#x=<img src=x onerror=...>`. When a victim visits the link, the script reads `location.hash`, decodes the attacker-controlled value, and passes it directly to `document.write()`, injecting arbitrary HTML/JavaScript into the login page. This allows same-origin script execution, which can be used to steal credentials, hijack sessions, perform actions on behalf of the user, or deface the application.

## config/initializers/constants.rb



### HIGH Hardcoded encryption initialization vector
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-323
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed IV reused across encryption operations can reveal relationships between plaintexts and weaken confidentiality; IVs must be randomly generated for each encryption operation and stored with the ciphertext.

### MEDIUM Hardcoded access token salt
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-323
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: A fixed salt used for access token derivation makes token generation deterministic across users/instances and can enable offline guessing or precomputation if token hashes are exposed; use a unique random salt per token/user or a strong secret managed outside source control.

## config/initializers/key.rb



### [HIGH] Hardcoded cryptographic key
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```ruby
KEY = "123456789101112123456789101112123456789101112"
```
- **Explanation**: A cryptographic key is hardcoded in source code. Anyone with access to the repository, build artifacts, or a non-production deployment can extract the key and use it to decrypt, forge, or tamper with protected data. Secrets should be supplied securely via environment variables, a secrets manager, or encrypted credentials.

## config/initializers/session_store.rb



### MEDIUM Session cookie missing HttpOnly flag
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is configured with `httponly: false`, which allows client-side JavaScript to read the session cookie via `document.cookie`. If an attacker can execute JavaScript in the victim's browser through an XSS vulnerability, they can steal the session cookie and hijack the victim's authenticated session.

## openshift-configs/Dockerfile



### [HIGH] Outdated End-of-Life Base Image
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: The image is built from an old, end-of-life Ruby base image. Ruby 2.6.5 and the system packages included in that base image are no longer maintained and are likely to contain known, unpatched vulnerabilities. An attacker who can reach the application or exploit a vulnerable dependency can use these outdated components to achieve code execution, privilege escalation, or disclosure of sensitive data inside the container.

### [MEDIUM] Container Runs as Root by Default
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
RUN mkdir /myapp
WORKDIR /myapp
ADD Gemfile /myapp/Gemfile
ADD Gemfile.lock /myapp/Gemfile.lock
RUN bundle install --with=openshift
ADD . /myapp
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The Dockerfile never defines a `USER` instruction, so the container process starts as root by default. If an attacker compromises the application or a dependency, they inherit root privileges inside the container, which increases the likelihood of successful tampering, secret access, container breakout attempts, or lateral movement.

### [LOW] Group-Writable Application Files
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: This grants group write permissions to the entire application directory. Any process running with group `0` can modify application code, configuration, or installed gems. While this pattern is sometimes used for OpenShift arbitrary-UID deployments, it is still an unnecessarily broad permission and can allow a compromised process or co-tenant to tamper with the application in a way that enables persistent compromise or privilege escalation.
