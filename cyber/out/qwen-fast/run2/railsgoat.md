
## Dockerfile

### [MEDIUM] Insecure Dependency Installation via Unpinned Bundler Version
- **File**: `Dockerfile:7`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components) / CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)
- **Evidence**:
```
RUN gem install bundler
```
- **Explanation**: The command `gem install bundler` installs the latest available version of Bundler from RubyGems.org without pinning a specific version. This introduces supply chain risks: if a malicious or compromised version of Bundler is published, or if a breaking change in a newer version alters dependency resolution behavior, the build may become non-reproducible or vulnerable. An attacker who compromises the RubyGems repository or performs a dependency confusion attack could inject malicious code into the build process. It is best practice to pin the Bundler version (e.g., `gem install bundler -v 2.5.0`) or use `bundle config set --local version 2.5.0` and rely on `bundle install` to manage the version.

### [LOW] Inefficient Layer Caching Leading to Potential Cache Poisoning/Inconsistency
- **File**: `Dockerfile:5-9`
- **CWE**: CWE-1188 (Insecure Default Initialization of Resource)
- **Evidence**:
```
ADD Gemfile /myapp/Gemfile
ADD Gemfile.lock /myapp/Gemfile.lock
RUN gem install bundler
RUN bundle install
ADD . /myapp
```
- **Explanation**: While not a direct security vulnerability, the order of operations can lead to inconsistent builds if `Gemfile.lock` is not strictly enforced or if `bundle install` is not run with `--frozen`. More critically, `ADD . /myapp` copies the entire context, including potentially sensitive files (like `.git`, `.env`, or local development configs) into the final image if not excluded via `.dockerignore`. This can lead to information disclosure. Ensure a `.dockerignore` file exists to exclude sensitive data.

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
- **Explanation**: The `update_user` action explicitly bypasses Rails' strong parameters protection by using `to_unsafe_h` or passing raw `params[:user]` directly to `user.update`. While it attempts to filter out blank password fields, it fails to restrict other sensitive attributes. An attacker with access to this endpoint (or if the access control is flawed) can inject arbitrary attributes into the `params[:user]` hash, such as `admin: true`, `role: 'superadmin'`, or other internal flags, leading to privilege escalation or data integrity compromise.

### [HIGH] Broken Access Control via Weak Authorization Check
- **File**: `app/controllers/admin_controller.rb:75`
- **CWE**: CWE-863
- **Evidence**:
```ruby
  def admin_param
    params[:admin_id] != "1"
  end
```
- **Explanation**: The `before_action :administrative` is conditionally applied based on `admin_param`. The `admin_param` method returns `true` (triggering the `administrative` check) only if `params[:admin_id]` is NOT "1". This implies that if `params[:admin_id]` is "1", the `administrative` check is skipped. If the `administrative` method is the primary gatekeeper for admin privileges, an attacker can bypass it by setting `admin_id=1` in the request parameters. This allows unauthorized access to admin actions like `update_user` or `delete_user` for the user with ID 1, or potentially other actions if the logic is misinterpreted. Additionally, `get_user` is explicitly excluded from this check (`except: [:get_user]`), meaning `get_user` has no admin check at all, allowing any authenticated user (or unauthenticated if `has_info` is skipped) to retrieve user details by ID.

### [MEDIUM] Information Disclosure via Unprotected User Lookup
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-200
- **Evidence**:
```ruby
  before_action :administrative, if: :admin_param, except: [:get_user]
```
- **Explanation**: The `get_user` action is explicitly excluded from the `administrative` before_action. Furthermore, `skip_before_action :has_info` is applied to the entire controller. This means the `get_user` action is accessible without any admin-specific authorization checks. The action retrieves a user based on `params[:admin_id]` and exposes user data (and potentially admin status via `@admin_select`) to any user who can access this route. This allows for enumeration of user data and admin status without proper authorization.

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
- **Explanation**: The application takes user-controlled input (`params[:class]`) and passes it directly to `String#classify` and then `String#constantize`. `constantize` resolves a string to a Ruby constant (class or module). An attacker can supply arbitrary class names (e.g., `Object`, `Kernel`, or any loaded class) to instantiate objects or call methods on them. While `find` is called on the result, if the resolved constant is not an ActiveRecord model, it may raise errors, but more critically, if the attacker can chain methods or if the resolved class has dangerous class-level methods accessible via the returned object's context, this can lead to Remote Code Execution (RCE) or significant information disclosure. Even if limited to ActiveRecord models, it allows unauthorized access to any model in the application (Broken Access Control), bypassing intended API restrictions.

### [CRITICAL] Insecure Deserialization / Remote Code Execution via `constantize`
- **File**: `app/controllers/api/v1/mobile_controller.rb:17`
- **CWE**: CWE-502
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
- **Explanation**: Similar to the `show` action, the `index` action uses `params[:class].classify.constantize`. This allows an attacker to specify any class name. If the class is an ActiveRecord model, `model.all` will return all records for that model, leading to massive data leakage (Broken Access Control). If the class is not an ActiveRecord model, it may cause application errors or, in more complex scenarios involving method chaining or specific library behaviors, could potentially be leveraged for code execution or denial of service. The lack of a whitelist for allowed classes is the core vulnerability.

### [HIGH] Broken Access Control / Authentication Bypass
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-287
- **Evidence**:
```ruby
  skip_before_action :authenticated
```
- **Explanation**: The controller explicitly skips the `authenticated` before_action. Combined with the `constantize` vulnerability, this means any unauthenticated user can access any model in the application by guessing or enumerating class names. Even without RCE, this allows unauthenticated users to read data from any ActiveRecord model (e.g., `User`, `Admin`, `Payment`) via the `index` or `show` actions, completely bypassing authentication and authorization checks.

## app/controllers/application_controller.rb

### [CRITICAL] CSRF Protection Disabled
- **File**: `app/controllers/application_controller.rb`:9
- **CWE**: CWE-352
- **Evidence**:
```ruby
#protect_from_forgery with: :exception
```
- **Explanation**: The `protect_from_forgery` method, which is the standard mechanism in Ruby on Rails to prevent Cross-Site Request Forgery (CSRF) attacks, is commented out. This leaves all state-changing actions (POST, PUT, PATCH, DELETE) in the application vulnerable to CSRF attacks. An attacker can craft a malicious webpage that, when visited by an authenticated user, forces the user's browser to submit requests to the application, potentially allowing the attacker to perform actions on behalf of the user (e.g., changing passwords, transferring funds, or modifying data).

### [HIGH] Insecure Direct Object Reference / Broken Access Control via `auth_token`
- **File**: `app/controllers/application_controller.rb`:20
- **CWE**: CWE-287
- **Evidence**:
```ruby
User.find_by(auth_token: cookies[:auth_token].to_s) ||
```
- **Explanation**: The application uses a cookie named `auth_token` to authenticate users. If this token is not generated with high entropy, is not tied to the specific user session securely, or is susceptible to prediction/brute-forcing, an attacker could forge or steal this cookie to impersonate any user. More critically, if the `auth_token` is simply a user ID or a weak hash, it allows trivial authentication bypass. Even if the token is strong, relying solely on a client-side cookie for authentication without additional validation (like checking against a server-side session store or verifying token expiration/revocation status explicitly) increases the risk of session hijacking if the cookie is stolen (e.g., via XSS, which is also possible due to the lack of CSRF protection and potentially missing HttpOnly flags if not set elsewhere).

### [MEDIUM] Open Redirect
- **File**: `app/controllers/application_controller.rb`:26
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
redirect_to path and reset_session if !current_user
```
- **Explanation**: The `authenticated` method redirects unauthenticated users to `root_url` with the `url` parameter set to `request.fullpath`. If `root_url` is configured to accept a `url` parameter and redirect to it (common in login flows), an attacker can craft a URL like `http://example.com/protected_page?url=http://evil.com`. When an unauthenticated user visits this, they will be redirected to the login page, and after logging in (or if the redirect happens immediately), they might be redirected to `http://evil.com`. This can be used for phishing attacks. Even if `root_url` doesn't directly redirect, passing user-controlled input (`request.fullpath`) into a redirect URL construction is a risky pattern that often leads to open redirects if the destination controller doesn't strictly validate the `url` parameter.

### [LOW] Information Disclosure via Analytics
- **File**: `app/controllers/application_controller.rb`:55
- **CWE**: CWE-200
- **Evidence**:
```ruby
Analytics.create({ ip_address: request.remote_ip, referrer: request.referrer, user_agent: request.user_agent})
```
- **Explanation**: The application logs sensitive user data (IP address, referrer, user agent) for every request. While this is common for analytics, if the `Analytics` model or the storage backend is not properly secured, or if this data is exposed in logs or admin interfaces without proper access controls, it could lead to privacy violations. Additionally, storing raw IP addresses and user agents can be a compliance issue (e.g., GDPR) if not handled with proper consent and retention policies.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary Code Execution via Unsafe Constantize
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94 (Improper Control of Generation of Code ('Code Injection'))
- **Evidence**:
```ruby
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: The `download` action takes user-controlled input from `params[:type]` and passes it directly to Ruby's `String#constantize` method. `constantize` resolves a string to a Ruby class or module. An attacker can supply the name of any class available in the application's runtime environment (e.g., `Kernel`, `Object`, or a specific model class with dangerous side effects in its constructor). By calling `.new(path)` on an arbitrary class, the attacker can instantiate objects with controlled arguments. If the instantiated class has an `initialize` method that performs dangerous operations (such as executing system commands, reading arbitrary files, or triggering deserialization), this leads to Remote Code Execution (RCE) or arbitrary file disclosure. Even if the class doesn't immediately execute code, `send_file` expects a file path or IO object; if the instantiated object responds to `to_path` or similar methods in a way that interacts with the filesystem, it can lead to path traversal or information disclosure.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The application deserializes user-supplied data using `Marshal.load`. In Ruby, `Marshal.load` is unsafe when handling untrusted input because it can instantiate arbitrary objects. An attacker can craft a malicious serialized payload (often using gadgets like `Gem::Installer` or `ActiveRecord` associations if available) to achieve Remote Code Execution (RCE) on the server. This is a critical vulnerability allowing full system compromise.

### [HIGH] Weak Password Reset Token Generation (Predictable)
- **File**: `app/controllers/password_resets_controller.rb:47-50`
- **CWE**: CWE-330
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The password reset token is generated using the user's ID and the MD5 hash of their email address. Both the user ID and email address are often publicly available or easily guessable/enumerable. MD5 is also a weak hash function. An attacker who knows a user's email and ID can easily compute the valid reset token without needing to intercept the email, allowing them to take over any account for which they know the email and ID.

### [MEDIUM] Cross-Site Scripting (XSS) via html_safe
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The application interpolates user-supplied input (`params[:email]`) directly into a string and marks it as `html_safe`. This disables Rails' automatic HTML escaping. If an attacker submits a malicious email parameter containing JavaScript (e.g., `<script>alert(1)</script>`), it will be rendered and executed in the victim's browser when the flash message is displayed, leading to a Reflected XSS attack.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference (IDOR) in `destroy` action
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
   29      pay = Pay.find_by_id(params[:id])
   30      if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action retrieves a `Pay` record using only the `id` provided in the request parameters (`params[:id]`) without verifying that the record belongs to the `current_user`. An attacker can modify the `id` parameter to delete payment information belonging to other users, leading to unauthorized data destruction.

### [HIGH] Insecure Direct Object Reference (IDOR) / Information Disclosure in `decrypted_bank_acct_num`
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-639
- **Evidence**:
```ruby
   39      decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
   40      respond_to do |format|
   41        format.json { render json: {account_num: decrypted || "No Data" } }
```
- **Explanation**: The `decrypted_bank_acct_num` action accepts an encrypted value (`params[:value_to_decrypt]`) and returns the decrypted plaintext bank account number. There is no check to ensure that the encrypted value corresponds to the `current_user`'s data. If an attacker obtains an encrypted bank account number belonging to another user (e.g., via a different vulnerability or by guessing/brute-forcing encrypted strings if the encryption is weak/deterministic), they can use this endpoint to decrypt and view sensitive financial information of other users.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
    path = params[:url].present? ? params[:url] : home_dashboard_index_path
    # ...
    redirect_to path
```
- **Explanation**: The application uses the `url` parameter directly as the destination for `redirect_to` after a successful login. An attacker can craft a malicious link (e.g., `/login?url=https://evil.com`) that, when clicked by a victim who logs in, redirects them to an external, potentially malicious site. This can be used for phishing attacks or to bypass security controls that rely on the application's domain.

### [MEDIUM] Information Exposure Through Error Message
- **File**: `app/controllers/sessions_controller.rb:28`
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
- **Explanation**: If `User.authenticate` raises a `RuntimeError`, the exception message (`e.message`) is displayed to the user via the flash error. Depending on the implementation of `User.authenticate`, this could leak internal details about the authentication logic, database errors, or other sensitive system information that aids an attacker in reconnaissance or further exploitation.

## app/controllers/tutorials_controller.rb

### [MEDIUM] Regular Expression Denial of Service (ReDoS)
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
    # VULNERABLE: Complex email regex with nested quantifiers
    # This pattern is susceptible to catastrophic backtracking
    email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The regular expression used for email validation contains nested quantifiers and alternations that can lead to catastrophic backtracking when processing specially crafted malicious input. Although the code attempts to mitigate infinite hangs by catching `Regexp::TimeoutError` (relying on Ruby 3.2+/Rails 8 default timeout), an attacker can still force the server to consume maximum CPU resources for the duration of the timeout (e.g., 1 second per request). By sending concurrent requests with malicious payloads, an attacker can exhaust server worker threads, leading to a Denial of Service (DoS) condition.

### [MEDIUM] Regular Expression Denial of Service (ReDoS)
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
    # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
    # This is the canonical ReDoS example
    username_pattern = /^(a+)+$/
```
- **Explanation**: The pattern `/^(a+)+$/` is a classic example of a vulnerable regular expression prone to catastrophic backtracking. When provided with a string of 'a's followed by a non-matching character (e.g., `aaaaaaaaaaaaaaaaaaaaaaaaaaaaab`), the regex engine will attempt to match the string in exponentially increasing ways before failing. While the `Regexp::TimeoutError` rescue block prevents indefinite hangs, it does not prevent resource exhaustion. An attacker can easily trigger this behavior to degrade application performance or cause a Denial of Service by saturating CPU resources.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in User Update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The code directly interpolates user-supplied input (`params[:user][:id]`) into a raw SQL string without sanitization or parameterization. An attacker can manipulate the `id` parameter to inject arbitrary SQL commands. This allows for data exfiltration, modification, or deletion of database records, potentially leading to full database compromise.

### [HIGH] Mass Assignment Vulnerability
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: The `permit!` method allows all attributes in the `params[:user]` hash to be assigned to the `User` model. This enables Mass Assignment attacks. An attacker can register a new user (via the `create` action) and include sensitive attributes such as `admin: true` or `role: 'superadmin'` in the request payload, thereby escalating their privileges immediately upon account creation.

### [HIGH] Broken Access Control / IDOR
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `update` action retrieves the user object based on `params[:user][:id]` provided by the client, rather than using the `current_user` context. There is no check to verify that the authenticated user is authorized to modify the user identified by the provided ID. An attacker can modify the `id` parameter to update the details (including email, name, and potentially password if combined with other flaws) of any other user in the system.

## app/controllers/work_info_controller.rb

### [HIGH] Broken Access Control (IDOR)
- **File**: `app/controllers/work_info_controller.rb`:4
- **CWE**: CWE-639
- **Evidence**:
```ruby
@user = User.find_by(id: params[:user_id])
```
- **Explanation**: The controller retrieves a user object based directly on the `user_id` parameter provided by the client without verifying that the currently authenticated user is authorized to view this specific user's information. While it prevents access to admin users, any authenticated user can enumerate or access the `work_info` of any other non-admin user by simply changing the `user_id` in the request. This is a classic Insecure Direct Object Reference (IDOR) vulnerability leading to unauthorized information disclosure.

## app/models/benefits.rb

### [CRITICAL] Command Injection via Unsanitized Filename in System Call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
      silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: The `make_backup` method constructs a shell command string using `full_file_name` and `file.original_filename` without any sanitization or escaping. `file.original_filename` is derived from user-supplied input (the uploaded file's name). An attacker can upload a file with a malicious name containing shell metacharacters (e.g., `; rm -rf /` or `$(malicious_command)`). When the backup process is triggered, the Ruby `system` method executes the constructed string via the shell, allowing arbitrary command execution on the server with the privileges of the web application process.

### [HIGH] Path Traversal and Arbitrary File Write
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```ruby
      full_file_name = "#{data_path}/#{file.original_filename}"
      f = File.open(full_file_name, "wb+")
      f.write file.read
```
- **Explanation**: The application constructs the destination file path by directly concatenating the user-controlled `file.original_filename` with the base directory. It does not validate or sanitize the filename to prevent directory traversal sequences (e.g., `../../etc/passwd` or `../config/database.yml`). An attacker can upload a file with a crafted name to write arbitrary content to any location on the filesystem where the application has write permissions. This can lead to remote code execution (e.g., writing a `.php` or `.rb` file into a web-accessible directory) or overwriting critical configuration files.

## app/models/user.rb

### [CRITICAL] Use of Broken Cryptographic Function (MD5) for Password Hashing
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-327
- **Evidence**:
```ruby
   45      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: The application uses MD5 to hash passwords. MD5 is a broken cryptographic hash function that is extremely fast to compute, making it highly susceptible to brute-force and rainbow table attacks. If the database is compromised, attackers can easily recover user passwords. Additionally, the implementation lacks a salt, meaning identical passwords result in identical hashes, further aiding attackers. Modern standards require adaptive hashing algorithms like bcrypt, scrypt, or Argon2.

### [HIGH] Predictable Authentication Token Generation
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
- **Evidence**:
```ruby
   61        self[column] = Encryption.encrypt_sensitive_value(self.id)
```
- **Explanation**: The authentication token is generated by encrypting the user's ID (`self.id`). User IDs are typically sequential integers and are often exposed in URLs or API responses. If the encryption method is deterministic (e.g., AES-ECB or a simple symmetric cipher without a random IV) or if the key is weak/known, an attacker can predict valid authentication tokens for other users by encrypting their known IDs. This leads to session hijacking and broken access control. Tokens should be generated using a cryptographically secure random number generator (e.g., `SecureRandom.hex`).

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
- **Explanation**: The code retrieves a static IV from the `key_management` association and uses it for every encryption operation (`aes.iv = iv` in `encrypt_ssn`). In CBC mode, the IV must be unique and unpredictable for every encryption operation. Reusing the same IV with the same key for multiple messages leaks information about the plaintext (specifically, whether the first blocks of plaintext are identical) and can lead to further vulnerabilities like chosen-plaintext attacks. The IV should be generated randomly for each encryption and stored alongside the ciphertext.

### [MEDIUM] Lack of Authentication/Integrity Check (No MAC)
- **File**: `app/models/work_info.rb`:12
- **CWE**: CWE-310 (Cryptographic Issues) / CWE-353 (Missing Support for Integrity Check)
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
```
- **Explanation**: The implementation uses AES-256-CBC without a Message Authentication Code (MAC) or authenticated encryption mode (like GCM). This means the ciphertext is not integrity-protected. An attacker who can modify the stored `encrypted_ssn` can perform a Padding Oracle Attack or bit-flipping attacks to manipulate the decrypted plaintext, potentially leading to data corruption or information disclosure.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Cross-Site Scripting (XSS) via `html_safe`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: The code explicitly disables Rails' automatic HTML escaping by calling `.html_safe` on `current_user.first_name`. If an attacker can control their first name (e.g., via a registration form or profile update that lacks proper sanitization), they can inject arbitrary JavaScript or HTML. This leads to Stored XSS, allowing session hijacking, defacement, or redirection to malicious sites when the header is rendered for any user viewing the page (including admins or other users if the name is displayed in shared contexts).

## app/views/sessions/new.html.erb

### [HIGH] DOM-based Cross-Site Scripting (XSS) via `document.write`
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```javascript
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
```
- **Explanation**: The application extracts a value from the URL fragment (`location.hash`) and directly injects it into the DOM using `document.write` without any sanitization or encoding. An attacker can craft a malicious URL (e.g., `http://target.com/login#lang=<script>alert(1)</script>`) that, when visited by a victim, executes arbitrary JavaScript in the context of the victim's session. This can lead to session hijacking, credential theft, or defacement.

## config/initializers/constants.rb

### [CRITICAL] Hardcoded Cryptographic Secrets
- **File**: `config/initializers/constants.rb`:2
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The application defines a cryptographic salt (`ACCESS_TOKEN_SALT`) and an initialization vector (`RG_IV`) as hardcoded constants within the source code. If this code is committed to a version control system (even a private one), these secrets are exposed to anyone with repository access. Furthermore, if the application is distributed or the source code is leaked, attackers can use these known values to forge access tokens, decrypt sensitive data, or bypass authentication mechanisms that rely on these specific cryptographic parameters. Secrets should always be stored in environment variables or a secure secrets management service, never in source code.

## config/initializers/key.rb

### [HIGH] Hardcoded Cryptographic Key
- **File**: `config/initializers/key.rb`:16
- **CWE**: CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
  KEY = "123456789101112123456789101112123456789101112"
```
- **Explanation**: The application defines a static, hardcoded cryptographic key (`KEY`) in the source code. Although the code comments indicate this is for educational purposes (RailsGoat), in any real-world deployment or if this code pattern is copied, the key is exposed to anyone with access to the source code repository (developers, CI/CD systems, potential attackers who gain read access to the repo). If this key is used for encryption, signing, or session management, an attacker can decrypt sensitive data, forge tokens, or bypass authentication mechanisms. The key should be retrieved from a secure environment variable or a secrets management service, not hardcoded.

## config/initializers/session_store.rb

### [MEDIUM] Session Cookie Missing HttpOnly Flag
- **File**: `config/initializers/session_store.rb`:4
- **CWE**: CWE-1004
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The `httponly` attribute is explicitly set to `false` for the session cookie. This allows client-side JavaScript to access the session cookie via `document.cookie`. If the application is vulnerable to Cross-Site Scripting (XSS), an attacker can steal the session cookie and hijack the user's session. The `httponly` flag should be set to `true` (or omitted, as it defaults to true in Rails) to prevent this.

## openshift-configs/Dockerfile

### [MEDIUM] Use of End-of-Life Base Image with Known Vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6 reached its End-of-Life (EOL) in March 2022. This version no longer receives security patches or bug fixes from the Ruby core team. Consequently, the base image contains known, unpatched vulnerabilities (including potential remote code execution or privilege escalation flaws in the Ruby interpreter or standard library). An attacker could exploit these known vulnerabilities to compromise the container or the underlying host. The application should be migrated to a supported Ruby version (e.g., 3.1, 3.2, or 3.3).
