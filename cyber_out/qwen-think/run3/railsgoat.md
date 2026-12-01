
## Dockerfile



No vulnerabilities found.

## app/controllers/admin_controller.rb



### [CRITICAL] Broken access control via conditional admin authorization bypass
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]

def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The admin authorization filter `administrative` only runs when `admin_param` returns true. Because `admin_param` returns false when `params[:admin_id] == "1"`, an attacker can bypass the admin authorization check on all non-`get_user` actions by supplying `admin_id=1`. This exposes admin functionality such as `update_user`, `delete_user`, `get_all_users`, `analytics`, and `dashboard` to unauthorized users. Additionally, `get_user` is always excluded from `administrative`, allowing access to that action without admin authorization.

### [CRITICAL] Mass assignment allows privilege escalation and account takeover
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
- **Explanation**: `params[:user]` is converted with `to_unsafe_h` and passed directly to `user.update`, bypassing Rails strong parameters. The only filtering rejects blank password fields, so an attacker can submit arbitrary user attributes such as `user[admin]=true`, `user[password]=...`, or `user[email]=...`. Combined with the authorization bypass above, an unprivileged attacker can update the target user identified by `admin_id` and potentially take over an admin account or escalate privileges.

## app/controllers/api/v1/mobile_controller.rb



### [CRITICAL] Authentication Bypass via Missing Authentication and User-Agent Gate
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```
skip_before_action :authenticated
before_action :mobile_request?

def mobile_request?
  if session[:mobile_param]
    session[:mobile_param] == "1"
  else
    request.user_agent =~ /ios|android/i
  end
end
```
- **Explanation**: The controller explicitly skips the application's authentication filter. The only remaining access check is `mobile_request?`, which either trusts a session flag or merely checks the HTTP `User-Agent` header for `ios` or `android`. An attacker can bypass this by sending a request with `User-Agent: iOS` or `User-Agent: Android`, gaining access to the controller actions without being authenticated.

### [CRITICAL] Broken Access Control / Insecure Direct Object Reference via User-Controlled Model and ID
- **File**: `app/controllers/api/v1/mobile_controller.rb:9`
- **CWE**: CWE-862
- **Evidence**:
```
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
  else
    respond_with nil.to_json
  end
end
```
- **Explanation**: The `class` and `id` parameters are fully attacker-controlled. `params[:class].classify.constantize` resolves an arbitrary ActiveRecord model, and the controller then returns either a single record or all records from that model. There are no ownership, role, or scope checks. An attacker can request, for example, `/api/v1/mobile?class=user&id=1` to retrieve a specific user or `/api/v1/mobile?class=user` to dump every user record. Since the endpoints are also unauthenticated, this can expose sensitive data such as personal information, password hashes, tokens, or other secrets serialized by `to_json`.

## app/controllers/application_controller.rb



### [HIGH] Cross-Site Request Forgery (CSRF) protection disabled
- **File**: `app/controllers/application_controller.rb`:9
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: Rails CSRF protection is commented out for the base controller, so all actions inherit no CSRF protection. Because authentication is cookie/session-based, an attacker can craft a malicious page that causes a victim’s browser to submit state-changing requests as the victim, potentially modifying account data, triggering actions, or performing administrative operations.

### [MEDIUM] Host header injection in mailer URL options
- **File**: `app/controllers/application_controller.rb`:14
- **CWE**: CWE-601
- **Evidence**:
```
    ActionMailer::Base.default_url_options[:protocol] = request.protocol
    ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: The application mutates global `ActionMailer::Base.default_url_options` using attacker-controlled request data (`Host` header). An attacker can send requests with a malicious `Host` header to poison generated email URLs, causing emails to contain links to attacker-controlled domains. Because the setting is global and not scoped to the request, concurrent requests can also poison emails generated for other users, enabling phishing or credential/account takeover if the poisoned links are used for authentication or password reset flows.

### [MEDIUM] Broken CSS sanitizer enabling CSS injection/XSS
- **File**: `app/controllers/application_controller.rb`:58
- **CWE**: CWE-79
- **Evidence**:
```
  def sanitize_font(css)
    css
  end
```
- **Explanation**: `sanitize_font` is exposed as a view helper but returns the input unchanged, providing no sanitization. Any view that uses this helper to sanitize user-controlled CSS before rendering it will emit attacker-controlled CSS. Depending on how the CSS is inserted, this can enable CSS injection, UI redressing, data exfiltration, or XSS in contexts where CSS can influence scriptable behavior or load malicious resources.

## app/controllers/benefit_forms_controller.rb



### [CRITICAL] Path traversal / arbitrary file read in download
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
    path = params[:name]
    file = params[:type].constantize.new(path)
    send_file file, disposition: "attachment"
```
- **Explanation**: The attacker controls both `params[:type]` and `params[:name]`. By setting `type=String`, the code executes `String.new(params[:name])`, producing a plain string path that is passed directly to `send_file`. An attacker can request `name=/etc/passwd`, `name=config/database.yml`, or a traversal path such as `name=../../etc/passwd`, causing the application to return arbitrary files readable by the Rails process. This can expose source code, credentials, configuration files, and sensitive application data. The broad `rescue` may hide failed attempts but does not prevent successful file disclosure.

### [HIGH] Unsafe reflection through params[:type].constantize.new
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```
    file = params[:type].constantize.new(path)
    send_file file, disposition: "attachment"
```
- **Explanation**: `params[:type]` is attacker-controlled and passed to Ruby’s `constantize`, which resolves arbitrary Ruby classes or modules from the application’s constant namespace. The resolved class is then instantiated with attacker-controlled input via `.new(path)`. This allows an attacker to instantiate arbitrary classes available in the runtime, triggering constructors with user-controlled arguments. Depending on the available classes, this can cause information disclosure, denial of service through expensive or side-effectful constructors, and in this controller directly enables the arbitrary file read above when `type=String`.

### [HIGH] User-uploaded files stored in public directory
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-552
- **Evidence**:
```
    data_path = Rails.root.join("public", "data")
    @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: The controller treats files under `Rails.root.join("public", "data")` as the uploaded files location. In Rails, anything under `public` is typically served as a static asset by the web server or Rails static file handler, bypassing controller-level authentication and authorization. If uploaded benefit forms are stored there, they can be accessed directly by unauthenticated users via URLs such as `/data/<filename>`. The `load_uploaded_files` method also exposes filenames, sizes, and modification times to any user who can reach the index action, which can help attackers locate sensitive uploaded documents.

## app/controllers/password_resets_controller.rb



### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
  user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The application deserializes attacker-controlled input using Ruby's `Marshal.load`. `Marshal` is not safe for untrusted data because it can instantiate arbitrary objects. In a Rails application, depending on loaded gems and available classes, this can lead to remote code execution through gadget chains. Even without RCE, an attacker can craft a serialized `User` object and submit it to `reset_password`, changing the target user's password and taking over the account.

### [HIGH] Reflected XSS via html_safe Flash Message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
      flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The error flash message interpolates `params[:email]` and then marks the entire string as `html_safe`. This prevents Rails from escaping the user-supplied email value. An attacker can submit a crafted email parameter containing JavaScript, and when the victim sees the flash message, the script executes in the victim's browser. This can be used to steal session cookies, perform actions as the victim, or redirect the victim to malicious sites.

### [HIGH] Predictable Password Reset Token
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-640
- **Evidence**:
```
  def generate_token(id, email)
    hash = Digest::MD5.hexdigest(email)
    "#{id}-#{hash}"
  end
```
- **Explanation**: The password reset token is deterministic and does not contain any secret or random component. It is simply the user ID concatenated with the MD5 hash of the user's email address. An attacker who knows a victim's email address and user ID can compute a valid token. The token is also not bound to a session, not single-use, and has no expiration. This allows an attacker to confirm the token and reset the victim's password.

### [HIGH] Missing Password Reset Token Validation in reset_password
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
- **Explanation**: The `reset_password` action is publicly accessible and trusts a client-supplied serialized user object. It does not validate that a password reset token was previously confirmed, does not bind the request to a session, and does not verify that the submitted user corresponds to the reset flow. An attacker who can supply a valid serialized user object, either directly or by obtaining one through the reset form, can change that user's password without proper authorization.

## app/controllers/pay_controller.rb



### [HIGH] Broken access control in payment record deletion
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action looks up a `Pay` record by a user-supplied `id` and deletes it without verifying that the record belongs to `current_user`. Any authenticated user can enumerate IDs and delete other users’ payment/direct-deposit records, causing unauthorized data deletion and denial of service.

### [CRITICAL] Decryption oracle exposes sensitive bank account data
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-862
- **Evidence**:
```
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
```
- **Explanation**: The endpoint decrypts an arbitrary attacker-supplied ciphertext and returns the plaintext. It does not verify that the encrypted value belongs to `current_user` or is otherwise authorized. If an attacker obtains any encrypted bank account value (for example from logs, a database leak, or another exposed response), they can submit it to this endpoint and recover the plaintext account number, bypassing access controls and exposing sensitive financial data.

## app/controllers/sessions_controller.rb



### [HIGH] Open redirect after authentication
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
- **Explanation**: The controller uses the attacker-controlled `params[:url]` directly as the post-login redirect target. An attacker can supply an external URL such as `https://evil.example` or `//evil.example`, causing the application to redirect the authenticated user to an attacker-controlled site after login. This can be used for phishing, bypassing user trust in the login flow, and leaking sensitive information through `Referer` headers or query strings.

## app/controllers/tutorials_controller.rb



## app/controllers/users_controller.rb



### [CRITICAL] SQL Injection
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
    user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `user[id]` parameter is interpolated directly into a raw SQL string. An attacker can supply crafted SQL to alter the query, bypass the intended lookup, read or modify database records, and potentially execute further database operations.

### [CRITICAL] Mass Assignment Privilege Escalation During Signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
    params.require(:user).permit!
```
- **Explanation**: `permit!` allows all submitted user parameters to be assigned to the `User` model during `create`. Since signup is unauthenticated (`skip_before_action :authenticated`), an attacker can include sensitive attributes such as `admin` and create an administrative account, leading to privilege escalation.

### [CRITICAL] Broken Access Control / IDOR in Account Update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
    user = User.where("id = '#{params[:user][:id]}'")[0]

    if user
      user.update(user_params_without_password)
```
- **Explanation**: The update action loads and modifies the user identified by the attacker-controlled `user[id]` parameter without verifying that it belongs to `current_user`. Any authenticated user can change another account's email or other permitted fields, and can also change its password through the direct password assignment later in the action, resulting in account takeover.

### [HIGH] Mass Assignment Privilege Escalation via Admin Attribute
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
    params.require(:user).permit(:email, :admin, :first_name, :last_name)
```
- **Explanation**: The `admin` attribute is explicitly permitted for updates. An attacker can submit `user[admin]=true` to elevate privileges. Combined with the IDOR weakness, this allows privilege escalation on arbitrary accounts; even without IDOR, it allows self-escalation if the application does not separately restrict admin changes.

## app/controllers/work_info_controller.rb



### [HIGH] Missing Authorization / Insecure Direct Object Reference
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```
@user = User.find_by(id: params[:user_id])
if !(@user) || @user.admin
```
- **Explanation**: The action fetches a user based on a user-controlled `params[:user_id]` and only rejects requests where the user does not exist or is an admin. It never verifies that the currently authenticated user is authorized to view that user’s work information. An attacker can request another user’s `work_info` page by supplying a valid non-admin `user_id`, potentially exposing sensitive personal or employment data.

## app/models/benefits.rb



### [CRITICAL] OS command injection in backup command
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
    silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The uploaded file’s `original_filename` is interpolated directly into a shell command executed with `Kernel#system`. An attacker who controls the uploaded filename can include shell metacharacters such as `;`, `|`, backticks, or `$()` to execute arbitrary OS commands as the application user. For example, a filename like `foo; touch /tmp/pwned` would cause the injected command to run. This leads to remote code execution and full compromise of the host if the process has sufficient privileges.

### [HIGH] Path traversal in uploaded file destination
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
    full_file_name = "#{data_path}/#{file.original_filename}"
    f = File.open(full_file_name, "wb+")
    f.write file.read
```
- **Explanation**: The destination path is built by directly interpolating the attacker-controlled `file.original_filename` into a filesystem path without sanitization or basename enforcement. A filename containing path traversal sequences such as `../../config/secrets.yml` or `../../public/index.html` can cause the uploaded file content to be written outside the intended `public/data` directory. Depending on filesystem permissions, this can allow overwriting application files, configuration files, or publicly served assets, leading to stored XSS, application corruption, or potential code execution.

## app/models/user.rb



### [HIGH] Weak Password Hashing (MD5)
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327
- **Evidence**:
```
  def hash_password
    if will_save_change_to_password?
      self.password = Digest::MD5.hexdigest(self.password)
    end
  end
```
- **Explanation**: Passwords are stored as unsalted MD5 digests, and `authenticate` also compares against `Digest::MD5.hexdigest(password)`. MD5 is fast and cryptographically broken, so if the password database is exposed, attackers can rapidly crack passwords offline or use rainbow tables, leading to account takeover.

### [LOW] User Enumeration via Distinct Authentication Errors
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
- **Explanation**: The authentication path raises different exceptions for an unknown email address versus an incorrect password. If these messages are surfaced to clients, logged in a visible debug context, or rendered by controllers, an attacker can enumerate valid email addresses, aiding phishing and credential-stuffing attacks.

## app/models/work_info.rb



### [MEDIUM] Sensitive data encryption not enforced
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-311
- **Evidence**:
```
  #before_save :encrypt_ssn
```
- **Explanation**: The model's only ActiveRecord callback that would encrypt the SSN before persistence is commented out, and no other callback is present. If `WorkInfo` is saved through normal ActiveRecord paths without an explicit manual call to `encrypt_ssn`, the SSN value is not encrypted, exposing sensitive PII to database readers, backups, logs, or other data-flow leaks.

### [MEDIUM] CBC encryption without authentication
- **File**: `app/models/work_info.rb:13`
- **CWE**: CWE-327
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

  def decrypt_ssn
    aes = OpenSSL::Cipher.new(cipher_type)
    aes.decrypt
    aes.key = key[0..31]
    aes.iv = iv if iv != nil
    aes.update(self.encrypted_ssn) + aes.final
  end
```
- **Explanation**: AES-256-CBC is used without an HMAC or authenticated encryption mode. An attacker who can modify `encrypted_ssn` can alter ciphertext without detection; depending on how decryption failures are surfaced, this can also enable padding-oracle style plaintext recovery. Sensitive SSNs require integrity protection.

### [MEDIUM] CBC IV reuse/static IV
- **File**: `app/models/work_info.rb:36`
- **CWE**: CWE-329
- **Evidence**:
```
  def iv
    raise "No IV for this User" unless self.key_management.try(:iv).present?
    self.key_management.iv
  end
```
- **Explanation**: The IV is fetched from a per-user `key_management` record and reused for every encryption/decryption instead of being generated randomly and uniquely for each encryption. CBC mode requires a unique IV per encryption; reuse makes encryption deterministic for a given key, leaks equality of plaintext values, and weakens CBC against block-level attacks.

## app/views/layouts/shared/_header.html.erb



### [HIGH] Stored Cross-Site Scripting via html_safe
- **File**: `app/views/layouts/shared/_header.html.erb`:47
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-controlled data, but calling `html_safe` tells Rails to render it without HTML escaping. If an attacker can control the `first_name` value (for example through registration, profile updates, imports, or admin-controlled fields), they can inject malicious HTML/JavaScript such as `<script>` or event handlers. When the header is rendered, the injected payload executes in the victim’s browser, enabling session hijacking, CSRF token theft, account actions, or other client-side attacks.

## app/views/sessions/new.html.erb



### [HIGH] DOM-based Cross-Site Scripting via URL hash parameter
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
- **Explanation**: The script reads attacker-controlled input from `location.hash` and writes it directly into the page with `document.write` without HTML or JavaScript escaping. An attacker can craft a malicious URL fragment such as `#/x=<img src=x onerror=alert(document.cookie)>` and lure a victim to the login page. When the page loads, the injected HTML/JavaScript executes in the victim’s browser. This can be used to steal login credentials, hijack authenticated sessions, perform actions on behalf of the victim, or redirect the user to attacker-controlled pages.

## config/initializers/constants.rb



### [HIGH] Hardcoded cryptographic salt
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The access token salt is embedded directly in source code. Anyone with access to the repository, backups, logs, or source disclosure can recover it, potentially enabling token derivation, forgery, replay, or offline attacks depending on how it is used. The salt should be generated securely and stored in a secret manager or environment-specific secure configuration, not hardcoded.

### [MEDIUM] Hardcoded initialization vector
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed initialization vector is defined as a constant. If this value is used with encryption schemes such as block cipher modes (for example CBC), a predictable IV can expose plaintext patterns and enable known-plaintext or chosen-plaintext attacks. IVs should be randomly generated per encryption operation and stored or transmitted alongside the ciphertext as required.

## config/initializers/key.rb



### [HIGH] Hardcoded cryptographic key
- **File**: `config/initializers/key.rb`:16
- **CWE**: CWE-798
- **Evidence**:
```
KEY = "123456789101112123456789101112123456789101112"
```
- Explanation: The application hardcodes a secret key in source code for non-production environments. Anyone with access to the repository or a built artifact can obtain the key and use it to decrypt protected data, forge signed values, or bypass authentication/authorization mechanisms that rely on this key. If the same key is reused across environments or if the environment is misconfigured as non-production, the impact extends to real data.

## config/initializers/session_store.rb



### [MEDIUM] Session Cookie Missing HttpOnly Flag
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The Rails session cookie is explicitly configured with `httponly: false`, allowing client-side JavaScript to read the `_railsgoat_session` cookie. If the application has any XSS vulnerability, an attacker can steal the session cookie and hijack the victim’s authenticated session, leading to account takeover or unauthorized access to user-specific functionality.

## openshift-configs/Dockerfile


