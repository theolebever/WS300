
## Dockerfile



### [LOW] Container runs as root by default
- **File**: `Dockerfile:1`
- **CWE**: CWE-269
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: The Dockerfile never defines a non-root `USER`, so the container runs as root by default. If an attacker compromises the Ruby application or a dependency, they can execute commands with root privileges inside the container, read environment variables or secrets, modify application files, and increase the likelihood of container escape or persistence.

## app/controllers/admin_controller.rb



### CRITICAL Missing authorization on get_user action
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862
- **Evidence**:
```
    before_action :administrative, if: :admin_param, except: [:get_user]
```
- **Explanation**: The `get_user` action is explicitly excluded from the `administrative` authorization filter. Any authenticated user can call this action with an arbitrary `admin_id`, retrieve the corresponding `User` object, and expose user data or administrative status without an admin check.

### CRITICAL Authorization bypass via admin_id parameter
- **File**: `app/controllers/admin_controller.rb:75`
- **CWE**: CWE-862
- **Evidence**:
```
    def admin_param
      params[:admin_id] != "1"
    end
```
- **Explanation**: The `administrative` before-action is only run when `admin_param` returns true. Because `admin_param` returns false when `params[:admin_id]` is `"1"`, a non-admin can bypass the admin authorization check by sending `admin_id=1` to actions such as `get_all_users`, `analytics`, `update_user`, or `delete_user`. This allows unauthorized access to admin functionality, privilege escalation, or destructive actions.

### CRITICAL Mass assignment of User attributes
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
- **Explanation**: The controller converts `params[:user]` to an unsafe hash and passes it directly to `user.update`, bypassing strong parameters. An attacker who can reach `update_user` can set arbitrary `User` attributes, such as `admin=true`, `password`, or `email`, enabling privilege escalation, account takeover, or unauthorized account modification.

## app/controllers/api/v1/mobile_controller.rb



### CRITICAL Missing authentication on data-exposing mobile API
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```
skip_before_action :authenticated
```
- **Explanation**: The controller disables the application's authentication filter while exposing `show` and `index` actions that return model data. Any unauthenticated client that passes the mobile request check can request records, and because the actions also resolve user-supplied model names, this enables unauthorized data access.

### CRITICAL User-controlled constantization enables arbitrary model data disclosure
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-862
- **Evidence**:
```
model = params[:class].classify.constantize
respond_with model.find(params[:id]).to_json
```
- **Explanation**: `params[:class]` is attacker-controlled and is converted to a Ruby constant without an allowlist. An attacker can set `class=User`, `class=Admin`, `class=ApiToken`, etc., to retrieve a single record by `id` or, via `index`, all records of that model. There is no authorization check for the requested model or record, leading to bulk sensitive data disclosure and potential denial of service from unbounded queries.

### MEDIUM User-Agent-based access control can be spoofed
- **File**: `app/controllers/api/v1/mobile_controller.rb:30`
- **CWE**: CWE-290
- **Evidence**:
```
request.user_agent =~ /ios|android/i
```
- **Explanation**: The `before_action` gate allows requests based on a client-supplied `User-Agent` header. An attacker can send any request with a User-Agent containing `ios` or `android` to satisfy the mobile-only check, bypassing the intended client restriction and reaching the unauthenticated data endpoints.

## app/controllers/application_controller.rb



## app/controllers/benefit_forms_controller.rb



### CRITICAL Arbitrary file read via path traversal
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: The `download` action accepts both `type` and `name` from user input. An attacker can set `type=File` (or `type=String`) and supply an arbitrary path such as `/etc/passwd`, `/proc/self/environ`, or `../../config/database.yml`. `constantize` instantiates the class with the attacker-controlled path, and `send_file` returns the resulting file. This allows unauthorized disclosure of sensitive server files, credentials, environment variables, and source code, and can lead to full application compromise.

### HIGH Insecure storage of uploaded files in public web root
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-284
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
```
- **Explanation**: Uploaded files are referenced from `public/data`, a directory that is normally served directly by the web server or Rails static file handler. This bypasses the controller’s `download` authorization and any per-user access control. An attacker can request `/data/<filename>` directly, or enumerate filenames from the unscoped listing, to obtain private benefit forms without authentication or authorization.

## app/controllers/password_resets_controller.rb



### CRITICAL Insecure deserialization of user-controlled data
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
      user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: An unauthenticated attacker can supply an attacker-controlled Base64-encoded `user` parameter, which is deserialized with `Marshal.load`. Ruby `Marshal` deserialization can instantiate arbitrary objects and is a well-known path to remote code execution or denial of service. This allows full compromise of the application.

### CRITICAL Predictable password reset token
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-330
- **Evidence**:
```
    def generate_token(id, email)
      hash = Digest::MD5.hexdigest(email)
      "#{id}-#{hash}"
    end
```
- **Explanation**: The password reset token is deterministic and contains no secret, randomness, signature, or expiration. An attacker who knows or can enumerate a user ID and email address can forge a valid reset token, pass `confirm_token`, and take over the account.

### HIGH Missing password reset token validation
- **File**: `app/controllers/password_resets_controller.rb:5`
- **CWE**: CWE-862
- **Evidence**:
```
    def reset_password
      user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?

      if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
        user.password = params[:password]
        user.save!
```
- **Explanation**: The `reset_password` action changes a user's password without validating a password reset token or any other proof of authorization. An attacker who can supply or obtain a serialized `User` object can reset the password for that user without a valid token.

### MEDIUM Reflected cross-site scripting via unsafe flash
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The untrusted `params[:email]` value is interpolated into a flash message and marked as safe with `.html_safe`. If the flash is rendered in a view, an attacker can inject HTML or JavaScript by supplying a malicious email value, leading to reflected cross-site scripting.

### MEDIUM User enumeration in forgot-password flow
- **File**: `app/controllers/password_resets_controller.rb:32`
- **CWE**: CWE-204
- **Evidence**:
```
      if @user && password_reset_mailer(@user)
        flash[:success] = "Password reset email sent to #{params[:email]}"
        redirect_to :login
      else
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
      end
```
- **Explanation**: The controller returns different flash messages depending on whether the supplied email exists in the database. This lets an attacker enumerate valid account email addresses, which can be used to target password reset attacks.

### LOW Non-constant-time comparison of token hash
- **File**: `app/controllers/password_resets_controller.rb:60`
- **CWE**: CWE-208
- **Evidence**:
```
        return true if email == $~[:email_hash]
```
- **Explanation**: The token hash is compared using normal string equality, which may short-circuit and leak timing information. A constant-time comparison such as `ActiveSupport::SecurityUtils.secure_compare` should be used to reduce the risk of timing-based attacks.

## app/controllers/pay_controller.rb



### [HIGH] Insecure direct object reference allowing deletion of other users' pay records
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action looks up a `Pay` record by a user-supplied `id` and destroys it without verifying that the record belongs to `current_user`. An authenticated attacker can enumerate or guess `Pay` record IDs and delete other users' payment/direct-deposit records, causing data loss and potential financial or operational impact.

### [HIGH] Missing authorization on sensitive decryption endpoint
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-862
- **Evidence**:
```
decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
respond_to do |format|
  format.json { render json: {account_num: decrypted || "No Data" } }
end
```
- **Explanation**: The endpoint accepts an arbitrary ciphertext from the client and returns the decrypted bank account number without checking that the ciphertext belongs to the current user. Any authenticated user can use the server as a decryption oracle for any ciphertext they can obtain, potentially exposing other users' sensitive bank account numbers if encrypted values are leaked through logs, backups, database access, or other endpoints.

## app/controllers/sessions_controller.rb



### [MEDIUM] Open redirect via user-controlled URL parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
path = params[:url].present? ? params[:url] : home_dashboard_index_path
```
- **Explanation**: An attacker can craft a login URL with `url=https://attacker.example` or `url=//attacker.example`. After the victim successfully authenticates, the controller executes `redirect_to path` on line 26 and sends the victim to the attacker-controlled external URL, enabling phishing or credential harvesting.

### [LOW] Sensitive authentication cookie lacks Secure attribute
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614
- **Evidence**:
```
cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: The persistent `auth_token` cookie is set without `secure: true`. If the application is accessible over unencrypted HTTP, a network attacker can capture the authentication token and use it to impersonate the user. The cookie should be restricted to HTTPS.

### [LOW] Sensitive information disclosure via exception message
- **File**: `app/controllers/sessions_controller.rb:28`
- **CWE**: CWE-209
- **Evidence**:
```
flash[:error] = e.message
```
- **Explanation**: If `User.authenticate` raises a `RuntimeError`, the raw exception message is reflected to the client. This can disclose internal implementation details, database errors, or distinguish nonexistent users from invalid passwords, aiding reconnaissance or user enumeration.

## app/controllers/tutorials_controller.rb



## app/controllers/users_controller.rb



### [CRITICAL] SQL Injection in user update lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `params[:user][:id]` value is interpolated directly into a SQL query. An authenticated attacker can supply a malicious value such as `1 OR 1=1` or a boolean-based payload to control which user record is selected. Because the selected record is then updated and saved, this can lead to unauthorized data access, modification of arbitrary user records, or further database compromise depending on the database engine.

### [CRITICAL] Broken Access Control / IDOR in user update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]

if user
  user.update(user_params_without_password)
```
- **Explanation**: The `update` action selects a user based on a user-controlled `id` without verifying that the requested user is the currently authenticated user. Any authenticated user can therefore update another user's profile fields, including `email`, and also the `admin` flag because `user_params_without_password` permits `:admin`. This allows horizontal privilege escalation, account takeover via email change, and vertical privilege escalation to admin.

### [CRITICAL] Mass Assignment in user creation
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: The `create` action uses `permit!`, which permits all user parameters. During signup, an unauthenticated attacker can supply arbitrary writable attributes on the `User` model, such as `admin`, if that column exists. The update action explicitly permits `:admin`, indicating that an admin attribute is present, so a new user can likely create an account with `admin=true` and gain privileged access immediately.

### [CRITICAL] Mass Assignment allows privilege escalation in update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
params.require(:user).permit(:email, :admin, :first_name, :last_name)
```
- **Explanation**: The update action explicitly permits the `admin` attribute. Even if the IDOR issue were fixed so users can only update themselves, any authenticated user could set `params[:user][:admin] = true` and promote their own account to administrator. This is a direct privilege escalation vulnerability.

## app/controllers/work_info_controller.rb



### HIGH Broken access control via user-controlled user_id
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```
@user = User.find_by(id: params[:user_id])
```
- **Explanation**: The action loads an arbitrary user based on the user-controlled `params[:user_id]` without verifying that the current user is authorized to view that user’s work information. An attacker can change `user_id` to access another non-admin user’s data, resulting in unauthorized disclosure or enumeration of user accounts.

## app/models/benefits.rb



### CRITICAL OS command injection via shell interpolation
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: `file.original_filename` is attacker-controlled and is interpolated directly into a shell command executed by `system`. A crafted filename containing shell metacharacters, such as `a; id`, can allow arbitrary command execution as the application user, leading to full compromise of the server.

### CRITICAL Path traversal leading to arbitrary file write
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: The uploaded filename is concatenated into a filesystem path without sanitization. A filename such as `../../app/models/evil.rb` or `../../cron/evil` can write attacker-controlled content outside the intended `public/data` directory, potentially overwriting application files or creating executable/config files for remote code execution.

## app/models/user.rb



### [HIGH] Weak password hashing with unsalted MD5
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
- **Explanation**: Passwords are stored using fast, unsalted MD5, and `authenticate` also verifies passwords by recomputing MD5 at line 45. If the database is compromised, an attacker can crack the stored password hashes offline using rainbow tables, dictionary attacks, or brute force, leading to account takeover.

### [LOW] User enumeration via distinguishable authentication errors
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
      raise "#{email} doesn't exist!" if !(user)
```
- **Explanation**: The authentication method raises different errors for an unknown email versus an incorrect password. If these exception messages are exposed to clients, an attacker can enumerate valid email addresses and target them with phishing, credential stuffing, or password attacks.

## app/models/work_info.rb



### [HIGH] Missing encryption of sensitive SSN on save
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-311
- **Evidence**:
```
#before_save :encrypt_ssn
```
- **Explanation**: The model defines `encrypt_ssn` to move the sensitive `SSN` value into `encrypted_ssn`, but the `before_save` callback that would invoke it is commented out. If a `WorkInfo` record is saved with `SSN` populated, the value remains in the plaintext `SSN` column. An attacker who gains database access, reads backups, or obtains exposed application data can then recover full SSNs, causing sensitive PII disclosure.

### [MEDIUM] Unauthenticated CBC encryption of SSN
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
- **Explanation**: The code uses AES-256-CBC without any integrity protection such as a MAC or AEAD mode. CBC provides confidentiality only, so an attacker who can modify `encrypted_ssn` can tamper with the decrypted SSN. If decryption errors are observable through application responses, this can also enable a padding oracle attack to recover plaintext. Use an authenticated cipher such as AES-GCM or encrypt-then-MAC.

## app/views/layouts/shared/_header.html.erb



### HIGH Stored Cross-Site Scripting
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The template marks `current_user.first_name` as `html_safe`, disabling Rails' automatic HTML escaping. If `first_name` is user-controllable, an attacker can store malicious markup such as `<img src=x onerror=...>` or `<script>...</script>`. When the header is rendered, the browser executes the attacker-controlled script in the context of the application, enabling session hijacking, account takeover, or data exfiltration.

## app/views/sessions/new.html.erb



### HIGH DOM-based cross-site scripting via URL fragment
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
- **Explanation**: The page takes attacker-controlled data from the URL fragment, decodes it, and writes it directly into the DOM with `document.write` without any sanitization or encoding. An attacker can craft a URL such as `https://app.example.com/sessions/new#x=<img src=x onerror=alert(document.cookie)>` and trick a user into clicking it. Because the script runs in the application’s origin, the attacker can execute arbitrary JavaScript, deface the login page, alter the login form to exfiltrate credentials, or perform other client-side attacks.

## config/initializers/constants.rb



### [MEDIUM] Hardcoded cryptographic salt
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-331
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The access-token salt is fixed in source. If it is used to derive or validate access tokens, every deployment uses the same value, reducing entropy/uniqueness and allowing attackers who obtain the source to predict or precompute derived token material. It should be generated securely per deployment/user/token and kept outside the repository.

### [HIGH] Hardcoded initialization vector
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed IV is a cryptographic misuse when used for block cipher modes such as CBC or CTR, or as a GCM nonce. Reusing the same IV with the same key can reveal plaintext patterns and enable chosen-plaintext attacks. IVs/nonces must be randomly generated and unique per encryption operation and should not be hardcoded.

## config/initializers/key.rb



### MEDIUM Hard-coded cryptographic key
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-321
- **Evidence**:
```
KEY = "123456789101112123456789101112123456789101112"
```
- **Explanation**: The cryptographic key is embedded directly in source code instead of being loaded from a secure secret store, environment variable, or encrypted credentials file. Anyone with read access to the repository, source code, build artifacts, or non-production environment can extract the key and use it to decrypt, forge, or tamper with protected data. Even though this assignment is guarded by a non-production check, hardcoding secrets in code is an insecure practice and can be accidentally exposed or deployed.

## config/initializers/session_store.rb



### [MEDIUM] Session cookie missing HttpOnly flag
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is explicitly configured with `httponly: false`, making it readable by client-side JavaScript. If an attacker can execute arbitrary JavaScript in the application (for example, through a cross-site scripting vulnerability), they can read `document.cookie` and steal the `_railsgoat_session` cookie, enabling session hijacking.

## openshift-configs/Dockerfile



### [MEDIUM] Use of Unmaintained Third Party Components
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: The image is built from an old, end-of-life Ruby base image. Because this base image and its bundled system libraries are no longer maintained, known vulnerabilities in Ruby, OpenSSL, glibc, or other OS packages may remain unpatched. An attacker who can exploit a vulnerable service or library in the container could achieve code execution, data disclosure, privilege escalation, or further compromise of the host or cluster depending on the underlying vulnerability.
