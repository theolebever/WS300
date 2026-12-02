
## Dockerfile

### [MEDIUM] Insecure Configuration: Running as Root User
- **File**: `Dockerfile`:1
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: The Dockerfile does not create a non-root user or switch to one using the `USER` directive. By default, the container runs as the root user. If an attacker manages to exploit a vulnerability in the application (e.g., Remote Code Execution), they will have root privileges within the container. This increases the potential impact of a breach, as it may facilitate container escape attacks or allow modification of the container's filesystem and configuration. Best practice is to create a dedicated user and group and switch to it before running the application.

## app/controllers/admin_controller.rb

### [CRITICAL] Mass Assignment Vulnerability in User Update
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915
- **Evidence**:
```ruby
        user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
        user_params ||= params[:user]

        # Filter out password fields if blank to avoid validation errors
        filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

        user.update(filtered_params)
```
- **Explanation**: The `update_user` action uses `params[:user].to_unsafe_h` to bypass Rails' strong parameters protection. This allows an attacker to inject arbitrary attributes into the `User` model update. Specifically, an attacker can set `admin=true` (or any other sensitive attribute) in the request payload, leading to privilege escalation and full administrative control over the application. The code explicitly filters only blank password fields, leaving all other attributes unprotected.

### [HIGH] Broken Access Control via Logic Flaw in Authentication Check
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863
- **Evidence**:
```ruby
  before_action :administrative, if: :admin_param, except: [:get_user]
```
- **Explanation**: The `before_action :administrative` filter is conditionally applied based on `admin_param`. The `admin_param` method returns `true` only if `params[:admin_id] != "1"`. This means that if an attacker accesses any admin action (e.g., `dashboard`, `analytics`, `get_all_users`, `update_user`, `delete_user`) with `admin_id=1` in the parameters, the `administrative` check is skipped entirely. This allows unauthenticated or non-admin users to access sensitive admin functionalities and perform actions like deleting users or viewing analytics, provided they include `admin_id=1` in the request.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Insecure Deserialization / Remote Code Execution via `constantize`
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-502
- **Evidence**:
```ruby
  def show
    if params[:class]
      model = params[:class].classify.constantize
      respond_with model.find(params[:id]).to_json
    end
  end
```
- **Explanation**: The application takes user-controlled input from `params[:class]`, processes it with `.classify`, and passes it directly to `.constantize`. In Ruby on Rails, `constantize` resolves a string to a Ruby constant (class or module). If an attacker provides a string that resolves to a dangerous class or module (e.g., `Kernel`, `Object`, or a class with dangerous class methods), they can potentially execute arbitrary code or access sensitive internal application state. Even if direct RCE is mitigated by Rails' autoloading restrictions, this pattern allows attackers to instantiate arbitrary classes, leading to potential Denial of Service (DoS) via resource exhaustion, information disclosure, or bypassing security controls by accessing internal models not intended for public API exposure.

### [HIGH] Broken Access Control / Information Disclosure via Arbitrary Model Access
- **File**: `app/controllers/api/v1/mobile_controller.rb:17`
- **CWE**: CWE-200
- **Evidence**:
```ruby
  def index
    if params[:class]
      model = params[:class].classify.constantize
      respond_with model.all.to_json
    else
      respond_with nil.to_json
    end
  end
```
- **Explanation**: The `index` action allows any authenticated (or unauthenticated, due to `skip_before_action :authenticated`) user to specify any model class via the `class` parameter. The controller then calls `.all` on that model and returns the entire dataset as JSON. This allows an attacker to enumerate and download all records from any ActiveRecord model in the application, including sensitive models like `User`, `Admin`, `Payment`, or `InternalConfig`, leading to massive data breaches. The `skip_before_action :authenticated` on line 3 exacerbates this by making the endpoint publicly accessible.

### [MEDIUM] Authentication Bypass
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-287
- **Evidence**:
```ruby
  skip_before_action :authenticated
```
- **Explanation**: The controller explicitly skips the `authenticated` before-action filter. Combined with the lack of other authorization checks in the `show` and `index` actions, this means the endpoints are accessible to unauthenticated users. This allows anonymous attackers to exploit the arbitrary model access and data disclosure vulnerabilities described above without needing any credentials.

## app/controllers/application_controller.rb

### [CRITICAL] CSRF Protection Disabled
- **File**: `app/controllers/application_controller.rb`:9
- **CWE**: CWE-352
- **Evidence**:
```
   9    #protect_from_forgery with: :exception
```
- **Explanation**: The `protect_from_forgery` method, which is the standard mechanism in Ruby on Rails to prevent Cross-Site Request Forgery (CSRF) attacks, is commented out. Without this protection, an attacker can craft a malicious webpage that submits forms to the application on behalf of an authenticated user. This allows the attacker to perform state-changing actions (such as changing passwords, updating profile information, or performing administrative tasks) without the user's consent, leading to account takeover or data manipulation.

### [HIGH] Insecure Direct Object Reference / Broken Access Control via `is_admin?`
- **File**: `app/controllers/application_controller.rb`:30-32
- **CWE**: CWE-862
- **Evidence**:
```
  30    def is_admin?
  31      current_user.admin if current_user
  32    end
```
- **Explanation**: The `is_admin?` method returns `nil` if `current_user` is `nil` (due to the `if current_user` modifier). In Ruby, `nil` is falsy, so this might seem safe. However, if `current_user` exists but `current_user.admin` is `false` or `nil`, it returns `false` or `nil`. The critical issue is how this is used in `administrative` (line 34-38). If `is_admin?` returns `nil` (e.g., if `current_user` is nil, though `authenticated` should prevent this, or if `admin` attribute is nil), the condition `if !is_admin?` evaluates to `true` (since `!nil` is `true`), redirecting the user. This specific implementation seems to fail closed. However, a more subtle issue is that `is_admin?` is exposed as a `helper_method` (line 4). If views use `is_admin?` to conditionally render sensitive UI elements or links, and if the logic in views is flawed (e.g., checking for truthiness incorrectly), it could leak information. More importantly, the `administrative` filter (line 34) is defined but **not** applied as a `before_action` in this controller. It is up to individual controllers to call it. If a developer forgets to add `before_action :administrative` to an admin-only controller, the access control is completely bypassed. This is a common pattern error. Additionally, the `authenticated` filter (line 25) redirects to `root_url` with a `url` parameter. If the root controller or any subsequent redirect logic trusts this `url` parameter without validation, it could lead to an Open Redirect.

### [MEDIUM] Open Redirect in Authentication Flow
- **File**: `app/controllers/application_controller.rb`:26-27
- **CWE**: CWE-601
- **Evidence**:
```
  26       path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
  27       redirect_to path and reset_session if !current_user
```
- **Explanation**: When an unauthenticated user tries to access a protected page, they are redirected to the root URL with the original requested path appended as a `url` query parameter (`root_url(url: request.fullpath)`). If the root controller or any subsequent logic uses this `url` parameter to perform a redirect after login (a common pattern for "return to original page" functionality), and if that logic does not strictly validate that the `url` is a local path, an attacker can craft a URL like `/login?url=https://evil.com`. After the user logs in, they might be redirected to the external site, facilitating phishing attacks. Even if the root controller doesn't redirect, exposing the full path in the URL can leak internal URL structures.

### [LOW] Information Disclosure via Analytics Logging
- **File**: `app/controllers/application_controller.rb`:54-56
- **CWE**: CWE-200
- **Evidence**:
```
  54    def create_analytic
  55      Analytics.create({ ip_address: request.remote_ip, referrer: request.referrer, user_agent: request.user_agent})
  56    end
```
- **Explanation**: The application logs the user's IP address, referrer, and user agent for every request. While this is common for analytics, storing this data without proper anonymization or consent mechanisms can be a privacy violation (GDPR/CCPA). More critically, if the `Analytics` model or the database is compromised, this data can be used to track users across sessions or correlate activities. The `request.referrer` can also leak sensitive information if the user comes from a private page.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary Code Execution via Unsafe Constantize
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94 (Improper Control of Generation of Code ('Code Injection'))
- **Evidence**:
```ruby
file = params[:type].constantize.new(path)
```
- **Explanation**: The `download` action takes user-controlled input from `params[:type]` and passes it directly to `String#constantize`. In Ruby on Rails, `constantize` resolves a string to a Ruby class or module. An attacker can supply a valid Ruby class name (e.g., `Kernel`, `Object`, or any loaded class) or potentially chain methods if the context allows, leading to arbitrary object instantiation. While `new` is called, if the resolved class has a constructor that performs dangerous operations or if the attacker can find a class that executes code upon instantiation (or via method chaining if the return value is used unsafely elsewhere, though here it's passed to `send_file`), this is a severe vulnerability. More critically, `constantize` itself can be used to access sensitive classes. If an attacker provides a class name that has a `new` method with side effects or if they can manipulate the `path` parameter in conjunction with the instantiated object's behavior (e.g., if the object's `to_path` or similar is used by `send_file`), it can lead to Local File Inclusion (LFI) or Remote Code Execution (RCE) depending on the specific classes available in the environment. Even without RCE, it allows bypassing intended file type restrictions and accessing arbitrary files if the instantiated object's path handling is flawed.

### [HIGH] Path Traversal / Arbitrary File Read
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal'))
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: The `path` variable is taken directly from `params[:name]` without any sanitization or validation. It is then passed to the constructor of the class resolved by `params[:type]`. If the resolved class (e.g., a custom file handler or even a standard Ruby class like `File` if `type` is manipulated to resolve to something that accepts a path) uses this path to locate a file, an attacker can use path traversal sequences (e.g., `../../etc/passwd`) to read arbitrary files from the server's filesystem. The `send_file` method will then serve the contents of the targeted file to the attacker. This is a critical information disclosure vulnerability.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The application deserializes user-supplied data using `Marshal.load`. In Ruby, `Marshal.load` is unsafe when handling untrusted input because it can instantiate arbitrary objects. An attacker can craft a malicious serialized payload (often using gadgets like `Gem::Installer` or `ActiveRecord` associations if available in the environment) to achieve Remote Code Execution (RCE) on the server.

### [HIGH] Broken Authentication / Account Takeover via Weak Token Generation
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-640 (Weak Password Recovery Mechanism for Forgotten Password)
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The password reset token is generated deterministically using the user's ID and the MD5 hash of their email address. Since email addresses are often public or guessable, and MD5 is a fast, non-salted hash, an attacker can easily compute valid reset tokens for any user if they know the email and ID. This allows an attacker to bypass the email verification step entirely and reset any user's password, leading to full account takeover.

### [MEDIUM] Cross-Site Scripting (XSS) via html_safe
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The application explicitly marks the flash message as `html_safe`, which disables Rails' automatic HTML escaping. The message includes `params[:email]`, which is directly controlled by the user. An attacker can inject malicious JavaScript into the email parameter (e.g., `test@example.com<script>alert(1)</script>`), which will be executed in the victim's browser when the error message is rendered.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference (IDOR) in `destroy` action
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
   29      pay = Pay.find_by_id(params[:id])
   30      if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action retrieves a `Pay` record using an ID provided directly by the user (`params[:id]`) without verifying that the record belongs to the `current_user`. An attacker can modify the `id` parameter to delete payment information belonging to other users, leading to unauthorized data destruction and potential denial of service for legitimate users.

### [HIGH] Insecure Direct Object Reference (IDOR) / Information Disclosure in `decrypted_bank_acct_num`
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-639
- **Evidence**:
```ruby
   39      decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
   40      respond_to do |format|
   41        format.json { render json: {account_num: decrypted || "No Data" } }
   42      end
```
- **Explanation**: The `decrypted_bank_acct_num` action accepts an encrypted value (`params[:value_to_decrypt]`) and returns the decrypted sensitive data (bank account number) without verifying that the encrypted value corresponds to the `current_user`'s data. If an attacker obtains an encrypted bank account number belonging to another user (e.g., via logs, network sniffing, or another vulnerability), they can use this endpoint to decrypt and view the sensitive information, resulting in a severe privacy breach.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect
- **File**: `app/controllers/sessions_controller.rb`:12
- **CWE**: CWE-601
- **Evidence**:
```ruby
    path = params[:url].present? ? params[:url] : home_dashboard_index_path
    # ...
    redirect_to path
```
- **Explanation**: The application uses the `url` parameter directly as the destination for `redirect_to` after a successful login. An attacker can craft a malicious link (e.g., `https://example.com/login?url=https://evil.com`) that, when clicked by a victim, will authenticate them and then redirect them to an attacker-controlled site. This can be used for phishing attacks or to bypass security checks that rely on the redirect destination.

### [MEDIUM] Information Exposure Through Error Message
- **File**: `app/controllers/sessions_controller.rb`:28
- **CWE**: CWE-209
- **Evidence**:
```ruby
    rescue RuntimeError => e
      # don't do ANYTHING
    end

    if user
      # ...
    else
      flash[:error] = e.message
      render "sessions/new"
    end
```
- **Explanation**: If `User.authenticate` raises a `RuntimeError`, the exception message (`e.message`) is displayed to the user via the flash error. Depending on the implementation of `User.authenticate`, this could leak internal details about the authentication logic, user existence, or system state, aiding an attacker in reconnaissance or brute-force attacks.

## app/controllers/tutorials_controller.rb

### [HIGH] Regular Expression Denial of Service (ReDoS) in Email Validation
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
    # VULNERABLE: Complex email regex with nested quantifiers
    # This pattern is susceptible to catastrophic backtracking
    email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The regular expression used for email validation contains nested quantifiers and alternations that can cause catastrophic backtracking when processing specially crafted malicious input. Although Ruby 3.2+ (used in Rails 8) has a default `Regexp.timeout` of 1 second, an attacker can still trigger this timeout repeatedly. This consumes server resources (CPU and worker threads) for the duration of the timeout, leading to a Denial of Service (DoS) condition where legitimate requests are delayed or dropped.

### [HIGH] Regular Expression Denial of Service (ReDoS) in Username Validation
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
    # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
    # This is the canonical ReDoS example
    username_pattern = /^(a+)+$/
```
- **Explanation**: The pattern `/^(a+)+$/` is a classic example of a vulnerable regular expression susceptible to catastrophic backtracking. When an attacker provides a string of 'a's followed by a non-matching character (e.g., `aaaaaaaaaaaaaaaaaaaaaaaaaaaaab`), the regex engine attempts to match the string in exponentially increasing ways. While the `Regexp.timeout` prevents an infinite hang, it allows an attacker to force the server to spend 1 second of CPU time per request, effectively enabling a low-cost DoS attack against the application's availability.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in User Update
- **File**: `app/controllers/users_controller.rb`:29
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The code directly interpolates user-supplied input (`params[:user][:id]`) into a raw SQL string without sanitization or parameterization. An attacker can manipulate the `id` parameter to inject arbitrary SQL commands. This allows for data exfiltration, modification, or deletion of database records, and potentially bypassing authentication or authorization checks if the injected SQL alters the query logic.

### [HIGH] Mass Assignment Vulnerability
- **File**: `app/controllers/users_controller.rb`:50
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: The `permit!` method allows all attributes in the `params[:user]` hash to be assigned to the `User` model. This enables a Mass Assignment attack where an attacker can set sensitive attributes that should not be user-modifiable, such as `admin`, `role`, `id`, or `password` (if not handled separately). In the `create` action, this allows a new user to register with admin privileges. In the `update` action, although `user_params_without_password` is used for most fields, the `create` action is fully exposed.

### [HIGH] Broken Access Control / IDOR
- **File**: `app/controllers/users_controller.rb`:29
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `update` action retrieves the user to be updated based on `params[:user][:id]` provided by the client, rather than using the `current_user`'s ID. This allows any authenticated user to update the account details (including email, name, and potentially admin status via mass assignment in other contexts or if `user_params` were used) of any other user by simply changing the `id` parameter in the request. The code does not verify that the `current_user` has permission to modify the user identified by `params[:user][:id]`.

## app/controllers/work_info_controller.rb

### [HIGH] Broken Access Control (IDOR)
- **File**: `app/controllers/work_info_controller.rb`:4
- **CWE**: CWE-639
- **Evidence**:
```ruby
@user = User.find_by(id: params[:user_id])
```
- **Explanation**: The controller retrieves a user object directly from the `params[:user_id]` without verifying that the currently authenticated user is authorized to view this specific user's information. While the code prevents access to admin users, it allows any authenticated user to access the work information of any other non-admin user by simply changing the `user_id` parameter in the request. This is a classic Insecure Direct Object Reference (IDOR) vulnerability, leading to unauthorized disclosure of sensitive user data.

## app/models/benefits.rb

### [CRITICAL] Command Injection via Unsanitized Filename in System Call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78 (OS Command Injection)
- **Evidence**:
```ruby
      silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `make_backup` method constructs a shell command string using `system` with unsanitized user-controlled input (`file.original_filename`). An attacker can upload a file with a malicious filename containing shell metacharacters (e.g., `; rm -rf /` or `$(malicious_command)`). When the backup process is triggered, the Ruby `system` call executes the constructed string in a shell, allowing arbitrary command execution on the server with the privileges of the web application process.

### [HIGH] Path Traversal and Arbitrary File Write
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22 (Path Traversal)
- **Evidence**:
```ruby
    full_file_name = "#{data_path}/#{file.original_filename}"
    f = File.open(full_file_name, "wb+")
    f.write file.read
```
- **Explanation**: The application directly concatenates the user-supplied `file.original_filename` with the base path without sanitization or validation. An attacker can provide a filename containing directory traversal sequences (e.g., `../../etc/passwd` or `../config/database.yml`). This allows the application to write uploaded content to arbitrary locations on the filesystem outside the intended `public/data` directory, potentially leading to remote code execution (e.g., writing a `.php` or `.rb` file in a web-accessible directory) or overwriting critical system/application files.

## app/models/user.rb

### [CRITICAL] Use of Weak Cryptographic Hash (MD5) for Password Storage
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```ruby
   45      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: The application uses MD5 to hash user passwords. MD5 is cryptographically broken and extremely fast to compute, making it highly susceptible to brute-force and rainbow table attacks. If the database is compromised, attackers can easily recover plaintext passwords. Modern standards require slow, salted hashing algorithms like bcrypt, scrypt, or Argon2.

### [HIGH] Use of Weak Cryptographic Hash (MD5) for Password Storage
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
- **Evidence**:
```ruby
   55        self.password = Digest::MD5.hexdigest(self.password)
```
- **Explanation**: The `hash_password` method stores the MD5 hash of the password directly in the database. This confirms the vulnerability described above. The lack of a salt means identical passwords result in identical hashes, further aiding attackers in batch cracking.

### [MEDIUM] Predictable Authentication Token Generation
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```ruby
   61        self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The authentication token is generated by encrypting the user's ID (`self.id`). If the encryption key is static or if the encryption algorithm is deterministic (e.g., AES-ECB or a simple XOR with a static key), the token becomes predictable. An attacker who knows or guesses a user's ID can potentially forge valid authentication tokens for that user, leading to account takeover. Tokens should be generated using a cryptographically secure random number generator (e.g., `SecureRandom.hex`).

## app/models/work_info.rb

### [HIGH] Use of Static Initialization Vector (IV) in CBC Mode
- **File**: `app/models/work_info.rb`:34
- **CWE**: CWE-329 (Generation of Predictable IV with CBC Mode)
- **Evidence**:
```ruby
  def iv
    raise "No IV for this User" unless self.key_management.try(:iv).present?
    self.key_management.iv
  end
```
- **Explanation**: The code retrieves a static IV from the `key_management` association and uses it for every encryption and decryption operation (`aes.iv = iv`). In CBC mode, the IV must be unique and unpredictable for every encryption operation. Reusing the same IV with the same key for multiple messages leaks information about the plaintext (specifically, it reveals if the first block of plaintext is identical across messages) and makes the encryption deterministic, which is a significant cryptographic weakness. An attacker who can observe multiple encrypted SSNs for the same user can determine if the SSNs are identical or share common prefixes.

### [MEDIUM] Missing Authentication/Authorization Check for Key Access
- **File**: `app/models/work_info.rb`:29
- **CWE**: CWE-284 (Improper Access Control)
- **Evidence**:
```ruby
  def key
    raise "Key Missing" unless KEY.present?
    KEY
  end
```
- **Explanation**: The `key` method returns a global constant `KEY` without verifying if the current user or context is authorized to access it. If `KEY` is a shared secret used for all users (which is implied by the lack of user-specific key derivation), a compromise of this constant allows an attacker to decrypt all SSNs in the database. Furthermore, if this model is exposed via an API or view that allows calling `decrypt_ssn` or `last_four` without proper authorization checks, any user could potentially decrypt another user's SSN if they can trigger the method execution. The security of the encryption relies entirely on the secrecy of this global constant, which is a poor key management practice.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Cross-Site Scripting (XSS) via `html_safe`
- **File**: `app/views/layouts/shared/_header.html.erb`:47
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The application explicitly disables Rails' automatic HTML escaping by calling `.html_safe` on `current_user.first_name`. If an attacker can control their first name (e.g., via a registration form or profile update that lacks proper sanitization), they can inject arbitrary JavaScript or HTML. This leads to Cross-Site Scripting (XSS), allowing session hijacking, defacement, or redirection to malicious sites when the victim views the header.

## app/views/sessions/new.html.erb

### [HIGH] DOM-based Cross-Site Scripting (XSS) via `document.write`
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
    // VULNERABLE: Directly writing user input to DOM
    document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
```
- **Explanation**: The script extracts a value from the URL fragment (`location.hash`) and directly writes it to the DOM using `document.write` without any sanitization or encoding. An attacker can craft a malicious URL (e.g., `http://example.com/login#lang=<script>alert('XSS')</script>`) that, when visited by a victim, executes arbitrary JavaScript in the context of the victim's session. This can lead to session hijacking, credential theft, or defacement.

## config/initializers/constants.rb

### [CRITICAL] Hardcoded Cryptographic Secrets
- **File**: `config/initializers/constants.rb`:2
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The application defines a cryptographic salt (`ACCESS_TOKEN_SALT`) and an initialization vector (`RG_IV`) as hardcoded string constants within the source code. These secrets are likely used for token generation or encryption. If the source code is exposed (e.g., via a public repository, leaked backup, or insider threat), attackers can use these known values to forge valid access tokens or decrypt sensitive data, leading to complete authentication bypass or data exposure. Secrets should never be stored in source code; they must be managed via environment variables or a secure secrets management service.

## config/initializers/key.rb

### [HIGH] Hardcoded Cryptographic Key
- **File**: `config/initializers/key.rb`:16
- **CWE**: CWE-798
- **Evidence**:
```ruby
  KEY = "123456789101112123456789101112123456789101112"
```
- **Explanation**: The application defines a cryptographic key (`KEY`) as a hardcoded string literal in the source code. Although the code includes comments stating this is for educational purposes (RailsGoat), in any real-world deployment or if this code pattern is copied, the key is exposed to anyone with access to the source code repository (developers, CI/CD systems, potential attackers who gain read access to the repo). This allows attackers to decrypt sensitive data, forge signed tokens, or bypass authentication mechanisms that rely on this key. Keys should always be stored in environment variables or secure credential management systems, never in source code.

## config/initializers/session_store.rb

### [MEDIUM] Session Cookie Missing HttpOnly Flag
- **File**: `config/initializers/session_store.rb`:4
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is explicitly configured with `httponly: false`. This allows client-side JavaScript to access the session cookie. If the application is vulnerable to Cross-Site Scripting (XSS), an attacker can steal the session cookie via JavaScript, leading to session hijacking and unauthorized access to the user's account.

## openshift-configs/Dockerfile

### [MEDIUM] Use of End-of-Life Base Image with Known Vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: The Dockerfile uses `ruby:2.6.5` as the base image. Ruby 2.6 reached its End-of-Life (EOL) in March 2022. This version no longer receives security patches from the Ruby core team or the official Docker image maintainers. Consequently, the application is exposed to any vulnerabilities discovered in Ruby 2.6 or its underlying OS libraries (Debian/Ubuntu) after that date. An attacker could exploit known CVEs in the runtime environment to achieve remote code execution or privilege escalation. The image should be updated to a currently supported LTS version (e.g., Ruby 3.1, 3.2, or 3.3).
