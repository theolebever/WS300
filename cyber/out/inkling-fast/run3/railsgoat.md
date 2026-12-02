
## Dockerfile

### [HIGH] Build context copied into image can leak secrets and source
- **File**: `Dockerfile:9`
- **CWE**: CWE-538 (Insertion of Sensitive Information into Log File / more generally sensitive data exposure via build context)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire local build context into the image. Unless a `.dockerignore` is present and correctly excludes it, this includes `.env`, credentials, private keys, `.git` history, CI tokens, and other sensitive files. Anyone who pulls or inspects the image (or the registry layer) can recover those secrets.

### [MEDIUM] Container runs as root
- **File**: `Dockerfile:1`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
...
ADD . /myapp
```
- **Explanation**: No `USER` directive is set, so the container runs as the default root user from the base image. A compromise of the application process yields root inside the container, increasing impact of any exploitable flaw and weakening isolation.

### [LOW] Base image and tooling are not pinned
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained/Unpinned Dependency)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
```
RUN gem install bundler
```
- **Explanation**: The base image is referenced by mutable tag rather than a digest, and `bundler` is installed unpinned. This makes builds non-reproducible and exposes the build to upstream tag/package changes, weakening supply-chain integrity.

## app/controllers/admin_controller.rb

### [CRITICAL] Authorization bypass via `admin_param` condition (admin check skipped when `admin_id == "1"`)
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` check only runs when `params[:admin_id] != "1"`. An attacker who supplies `admin_id=1` (e.g., `?admin_id=1`) causes the condition to be false, so the admin authorization check is skipped entirely. Combined with `skip_before_action :has_info` (line 4), which removes the authentication filter, unauthenticated/non-admin users can reach `dashboard`, `analytics`, `get_all_users`, `update_user`, and `delete_user`. This is a complete broken access control flaw.

### [CRITICAL] Mass assignment of user attributes including `admin` role
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]
...
user.update(filtered_params)
```
- **Explanation**: `params[:user]` is passed straight to `user.update` with no strong parameters or attribute whitelist (only blank password fields are filtered). An attacker can submit `user[admin]=true` (or any other attribute) to escalate their own or another account's privileges. Combined with the `admin_param` bypass above, this is exploitable without admin credentials.

### [HIGH] IDOR / unauthenticated user enumeration in `get_user`
- **File**: `app/controllers/admin_controller.rb:27`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: `get_user` is explicitly excluded from the `administrative` before_action (`except: [:get_user]`) and `has_info` is skipped, so any unauthenticated request can pass any `admin_id` and read that user's record (including admin status). There is no ownership or role check.

### [HIGH] SQL injection risk via user-controlled column names in `analytics`
- **File**: `app/controllers/admin_controller.rb:13`
- **CWE**: CWE-89 (SQL Injection)
- **Evidence**:
```
fields = custom_fields.join(",")
...
@analytics = Analytics.hits_by_ip(params[:ip], fields)
...
def custom_fields
  params.require(:field).keys
end
```
- **Explanation**: `params[:field]` keys are joined into a string and passed to `Analytics.hits_by_ip` as the column list. If that method interpolates the string into a query (the natural reading of the code), an attacker can inject arbitrary SQL via crafted field names (e.g., `field[x]=...`). The `params[:ip]` value is also passed unsanitized. This should be verified against the `Analytics` implementation, but the design (raw user-controlled identifiers concatenated into a query) is unsafe.

### [MEDIUM] Authenticated-only filter skipped for the whole controller
- **File**: `app/controllers/admin_controller.rb:4`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
skip_before_action :has_info
```
- **Explanation**: `has_info` (presumably the authentication/session filter) is skipped for every action in this controller, so all admin endpoints are reachable without a valid session. This compounds the access-control flaws above.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Arbitrary class constantization leading to unauthenticated access to any model
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-94 (Code Injection) / CWE-284 (Improper Access Control)
- **Evidence**:
```
if params[:class]
  model = params[:class].classify.constantize
  respond_with model.find(params[:id]).to_json
end
```
- **Explanation**: `params[:class]` is attacker-controlled and is passed through `.classify.constantize`, which resolves and loads an arbitrary class from the application's constant namespace. Combined with `skip_before_action :authenticated` (line 3) and the `mobile_request?` check (line 4) being only a user-agent/session heuristic, an unauthenticated attacker can pass any model name (e.g. `?class=user`, `?class=admin`, `?class=payment`, or any other ActiveRecord model) and read records via `find`/`all`, exposing arbitrary data (PII, credentials, tokens) as JSON. The same pattern exists in `index` (line 17), which dumps the entire table via `model.all.to_json`.

### [HIGH] Authentication disabled and weak mobile-request gate
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```
skip_before_action :authenticated
before_action :mobile_request?
```
- **Explanation**: The controller explicitly skips the authentication filter, and the only remaining gate is `mobile_request?`, which trusts a client-supplied User-Agent (`/ios|android/i`) or a session flag. User-Agent is trivially spoofable, so the endpoint is effectively unauthenticated and reachable by any client, enabling the arbitrary-model data exposure above.

### [MEDIUM] Unauthenticated full-table dump via `index`
- **File**: `app/controllers/api/v1/mobile_controller.rb:18`
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **Evidence**:
```
model = params[:class].classify.constantize
respond_with model.all.to_json
```
- **Explanation**: `index` returns `model.all.to_json` with no pagination, filtering, or authorization, so any reachable model's entire contents are serialized and returned to the caller.

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
#protect_from_forgery with: :exception
```
- **Explanation**: `protect_from_forgery` is commented out, so all state-changing requests (POST/PUT/PATCH/DELETE) are not protected against cross-site request forgery. An attacker can craft a page that submits authenticated requests (e.g., state changes, admin actions) using the victim's session cookie/auth token.

### [MEDIUM] Host header used to build mailer URLs
- **File**: `app/controllers/application_controller.rb:14-15`
- **CWE**: CWE-644 (or CWE-346)
- **Evidence**:
```
ActionMailer::Base.default_url_options[:protocol] = request.protocol
ActionMailer::Base.default_url_options[:host]     = request.host_with_port
```
- **Explanation**: `request.host_with_port` and `request.protocol` are derived from the attacker-controlled `Host`/`X-Forwarded-*` headers. Any email generated from this controller will contain links pointing at an attacker-supplied host, enabling phishing/host-header injection and poisoning of generated URLs.

### [MEDIUM] `sanitize_font` performs no sanitization
- **File**: `app/controllers/application_controller.rb:58-60`
- **CWE**: CWE-79
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The helper is exposed to views (`helper_method :sanitize_font`) and is intended to sanitize CSS, but it returns the input unchanged. If user-controlled CSS is passed through this helper and rendered into a page, an attacker can inject arbitrary CSS/style content (e.g., `expression()`/`url()` payloads, style-based UI redress or script-adjacent injection), leading to stored/reflected XSS-class impact.

### [LOW] Unauthenticated redirect target built from request path
- **File**: `app/controllers/application_controller.rb:26-27`
- **CWE**: CWE-601
- **Evidence**:
```
path = request.fullpath.present? ? root_url(url: request.fullpath) : root_url
redirect_to path and reset_session if !current_user
```
- **Explanation**: The redirect target is derived from the raw request path. Combined with the host-header-derived `root_url` (see above), an attacker can influence the redirect destination, and the `reset_session` on every unauthenticated request also destroys session state unnecessarily. The redirect is not validated against an allowlist of paths.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary file read via unvalidated path and `constantize` in download
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22 (Path Traversal) / CWE-94 (Code Injection via constantize)
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is used directly as a file path with no sanitization, and `params[:type]` is passed to `constantize`, letting an attacker instantiate arbitrary classes. An attacker can supply `type=File` (or `Pathname`, etc.) and `name=../../config/database.yml` (or any readable file on the server) to read arbitrary files and download them via `send_file`. `constantize` also allows instantiating other classes with attacker-controlled arguments, potentially triggering dangerous behavior. This yields arbitrary file disclosure (e.g., credentials, secrets, application source).

### [HIGH] Broken access control: all uploaded files listed and downloadable by any user
- **File**: `app/controllers/benefit_forms_controller.rb:69`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
def load_uploaded_files
  data_path = Rails.root.join("public", "data")
  @uploaded_files = Dir.glob("#{data_path}/*")...
```
- **Explanation**: `load_uploaded_files` enumerates every file in `public/data` regardless of which user uploaded it, and the `download` action serves any file by name with no ownership check. Any authenticated user can list and download other users' benefit forms (PII/sensitive documents). The `user_id` in the redirect path is not used to scope the data.

### [MEDIUM] Upload validation relies solely on client-supplied extension
- **File**: `app/controllers/benefit_forms_controller.rb:36`
- **CWE**: CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Evidence**:
```
allowed_extensions = %w[.pdf .doc .docx .jpg .jpeg .png]
file_extension = File.extname(file.original_filename).downcase
```
- **Explanation**: Only the extension of the client-supplied filename is checked; file content is never validated (no MIME sniffing, magic-byte check, or content-type verification). An attacker can upload a malicious file (e.g., an HTML/JS payload renamed to `.png`, or a executable renamed to `.pdf`) which is then stored in `public/data` and served back via `send_file`/static serving, enabling stored XSS or execution of attacker-controlled content.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via Marshal.load on user-supplied input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `user` parameter is base64-decoded and passed directly to `Marshal.load`, which instantiates arbitrary Ruby objects from attacker-controlled data. An unauthenticated attacker can craft a serialized payload (e.g., a `User` object or a malicious object whose `password=`/`save!` triggers arbitrary code execution) and submit it to `reset_password`. This yields remote code execution and/or full account takeover.

### [CRITICAL] Predictable, non-expiring password reset token (MD5 of email)
- **File**: `app/controllers/password_resets_controller.rb:48`
- **CWE**: CWE-330
- **Evidence**:
```
hash = Digest::MD5.hexdigest(email)
"#{id}-#{hash}"
```
- **Explanation**: The reset token is `<user_id>-<MD5(email)>`. MD5 is unsalted and fast to compute, and the email is typically known or guessable (it is echoed back in the flash message). An attacker can compute the token for any account (e.g., `1-<md5("victim@example.com")>`), pass it to `confirm_token`, and then reset that user's password via `reset_password`. Tokens also never expire and are not single-use. This allows unauthenticated account takeover.

### [HIGH] Stored/reflected XSS via html_safe flash with unescaped user input
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is interpolated into a string marked `.html_safe`, so any HTML/JavaScript in the email parameter is rendered unescaped in the flash message. An attacker can inject `<script>` or event-handler payloads into the email field and execute arbitrary JavaScript in the victim's browser (e.g., via a crafted link or reflected request), enabling session theft and phishing.

### [MEDIUM] Unvalidated token handling / missing nil check on user lookup
- **File**: `app/controllers/password_resets_controller.rb:56`
- **CWE**: CWE-476
- **Evidence**:
```
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: If the token's numeric id does not match an existing user, `@user` is `nil` and `@user.email` raises `NoMethodError`, causing a 500 error. This is a minor robustness/availability issue (and can be used for error-based probing), though the primary impact is the predictable-token flaw above.

## app/controllers/pay_controller.rb

### [HIGH] Missing ownership check on Pay deletion (IDOR)
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action loads a `Pay` record by the attacker-supplied `params[:id]` and deletes it without verifying that the record belongs to `current_user`. Any authenticated user can enumerate IDs and delete other users' payment records, causing data loss/integrity damage.

### [HIGH] Arbitrary decryption oracle endpoint
- **File**: `app/controllers/pay_controller.rb:38`
- **CWE**: CWE-321
- **Evidence**:
```
decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
respond_to do |format|
  format.json { render json: {account_num: decrypted || "No Data" } }
end
```
- **Explanation**: The endpoint accepts an arbitrary attacker-controlled ciphertext and returns its plaintext. An attacker who obtains or guesses ciphertext belonging to another user (e.g., from logs, responses, or other endpoints) can use this endpoint to decrypt it, exposing sensitive bank account numbers. There is no authorization check tying the ciphertext to the current user, and no validation that the value is the caller's own data.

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
- **Explanation**: After a successful login, the controller redirects to whatever the attacker-supplied `url` parameter contains. An attacker can craft a link such as `/sessions?url=https://evil.example/phish` (or `//evil.example`) and, once the victim authenticates, the browser is sent to the attacker's site — enabling phishing/credential harvesting and bypassing any post-login landing page. The `new` action also stores `params[:url]` in `@url`, which is a likely injection point for the same issue if rendered into a redirect or link. The redirect target must be validated against an allowlist of local paths (e.g., `url_for`/`URI.parse` with a host check) before use.

### [MEDIUM] Permanent auth token cookie without explicit security attributes
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614
- **Evidence**:
```
cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: When "remember me" is used, the raw auth token is stored in a permanent cookie with no explicit `secure`, `same_site`, or expiry/path attributes. Permanent cookies persist for years, increasing the window in which a stolen token (via logs, shared machines, or network exposure if the site is not strictly HTTPS-only) remains valid. The cookie should be set with `secure: true`, `same_site: :lax`/`:strict`, an explicit expiry, and ideally a server-side session/token store rather than a long-lived client-side token.

_No vulnerabilities found._

## app/controllers/tutorials_controller.rb

### [HIGH] Regular Expression Denial of Service (ReDoS) in `redos_username`
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
username_pattern = /^(a+)+$/
```
- **Explanation**: The pattern `/^(a+)+$/` contains nested quantifiers, causing exponential backtracking on inputs like `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

## app/controllers/users_controller.rb

### [CRITICAL] Mass assignment via `permit!` in signup/create
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` permits every attribute submitted, including privileged ones such as `admin`, `role`, or any other User column. Since `create` is reachable without authentication (`skip_before_action :authenticated, only: [:new, :create]`), an unauthenticated attacker can register an account with `admin: true` (or any other sensitive attribute) and gain administrative privileges.

### [HIGH] SQL injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` parameter is interpolated directly into a SQL string. An attacker can submit a crafted `user[id]` value (e.g. `1' OR '1'='1`) to alter the query, extract or modify arbitrary records, or bypass the intended lookup.

### [HIGH] Broken access control / IDOR in `update`
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The target user is taken from `params[:user][:id]` rather than from `current_user`. Any authenticated user can pass another user's ID and update that account's attributes (email, name, and — via the permitted `:admin` — their admin status), and the redirect/response uses `current_user.id`, masking the actual target.

### [HIGH] Privilege escalation via permitted `:admin` attribute
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-269
- **Evidence**:
```
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: `:admin` is explicitly permitted in the update path. Combined with the IDOR above, an attacker can set `admin: true` on their own account (or another user's account) and gain administrative privileges.

### [MEDIUM] Password change without current-password verification
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-287
- **Evidence**:
```
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: The password is changed based solely on the new password matching its confirmation, with no check of the existing password. Anyone who can reach the update endpoint (including via the IDOR above) can take over an account by setting a new password.

## app/controllers/work_info_controller.rb

### [HIGH] Broken access control / insecure direct object reference (IDOR)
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
- **Explanation**: The controller loads a user purely from the client-supplied `params[:user_id]` and only blocks missing users and admins. Any authenticated (or unauthenticated, depending on `ApplicationController`) request can pass any non-admin `user_id` and receive that user's work info via the implicit `index` render. There is no check that the requesting user is the owner of the record or otherwise authorized to view it. An attacker can enumerate user IDs and read other users' work information. The redirect also lacks a `return`/`head` guard, so control flow is fragile (though the method ends immediately after, the missing guard is still a latent flaw).

_No other vulnerabilities found._

## app/models/benefits.rb

### [CRITICAL] OS command injection via uploaded filename
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}")
```
- **Explanation**: `file.original_filename` is attacker-controlled and interpolated directly into a shell command string. An attacker can supply a filename containing shell metacharacters (e.g. `x; rm -rf / #` or `$(...)`), causing arbitrary command execution on the server when `backup == "true"`. This is unauthenticated-adjacent code reachable through the upload path and yields full host compromise.

### [HIGH] Path traversal in file upload destination
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```ruby
full_file_name = "#{data_path}/#{file.original_filename}"
```
- **Explanation**: The original filename is concatenated directly onto the target directory without sanitization. A filename like `../../config/database.yml` (or absolute path components) causes `File.open(full_file_name, "wb+")` to write attacker-controlled content outside `public/data`, overwriting arbitrary files writable by the app (e.g., application code, config, or other uploads). Combined with the shell injection above, this can lead to arbitrary file write and code execution.

## app/models/user.rb

### [HIGH] Unsalted MD5 password hashing
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-328
- **Evidence**:
```
def hash_password
  if will_save_change_to_password?
    self.password = Digest::MD5.hexdigest(self.password)
  end
end
```
- **Explanation**: Passwords are hashed with unsalted MD5, a fast, broken cryptographic hash. An attacker who obtains the password column (e.g., via a DB leak, backup, or injection elsewhere) can trivially crack or precompute passwords, and identical passwords produce identical hashes. This must be replaced with a slow, salted KDF such as bcrypt/Argon2/scrypt.

### [HIGH] Predictable authentication token derived from user ID
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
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
- **Explanation**: The `auth_token` is a deterministic encryption of the user's numeric `id`. Because the input is a small, enumerable space (sequential integer IDs), an attacker who can observe or guess tokens (or has access to the encryption key/algorithm) can enumerate valid tokens for any user by encrypting candidate IDs, bypassing authentication entirely. Tokens should be generated from a CSPRNG (e.g., `SecureRandom.hex(32)`) and stored/compared securely.

### [MEDIUM] Authentication errors leak account existence and are raised as exceptions
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
user = find_by_email(email)
raise "#{email} doesn't exist!" if !(user)
if user.password == Digest::MD5.hexdigest(password)
  auth = user
else
  raise "Incorrect Password!"
end
```
- **Explanation**: Distinct error messages ("doesn't exist!" vs "Incorrect Password!") and distinct timing behavior allow an attacker to enumerate valid email addresses (user enumeration). Additionally, raising exceptions for expected auth failures is fragile and can leak details through stack traces. A uniform failure response should be returned instead.

### [LOW] Non-constant-time password comparison
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-208
- **Evidence**:
```
if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: The hash comparison uses `==`, which is not constant-time. Combined with the weak MD5 scheme this is secondary, but a timing-safe comparison (e.g., `ActiveSupport::SecurityUtils.secure_compare`) should be used for any secret comparison.

## app/models/work_info.rb

### [HIGH] Sensitive SSN stored in plaintext (encryption callback disabled)
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```
    #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` callback is commented out, so `SSN` is persisted to the database in cleartext. Anyone with read access to the database (or a backup/dump) can read users' Social Security Numbers. The encryption method exists but is never invoked.

### [MEDIUM] AES-256-CBC used without integrity protection
- **File**: `app/models/work_info.rb:40`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-345
- **Evidence**:
```
    def cipher_type
      "aes-256-cbc"
    end
```
- **Explanation**: CBC mode provides confidentiality but no authenticity/integrity. An attacker who can modify the `encrypted_ssn` column (e.g., via a separate write flaw or tampering) can flip bits and cause controlled plaintext corruption/predictable changes in the decrypted SSN, since there is no HMAC or AEAD (e.g., AES-GCM) to detect tampering.

### [LOW] Key handling: silent truncation of KEY to 32 bytes
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-326 (Inadequate Encryption Strength)
- **Evidence**:
```
      aes.key = key[0..31]
```
- **Explanation**: `key[0..31]` blindly truncates the configured key to 32 bytes. If `KEY` is longer than 32 bytes, the effective key is a truncated prefix, weakening the intended key material; if shorter, the cipher raises. The key should be validated/derived (e.g., via a KDF) rather than sliced.

_No vulnerabilities found._

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via unescaped `first_name` rendered with `html_safe`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `html_safe` marks the user-controlled `first_name` as safe, bypassing Rails' automatic HTML escaping. An attacker who sets their first name to a script payload (e.g. `<script>alert(document.cookie)</script>` or an `<img onerror=...>` tag) will have that markup rendered in the header of every authenticated page. This enables stored XSS: the payload executes in the victim's browser in the application's origin, allowing session theft, credential phishing, or actions performed as the victim.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
  84      var hashParam = location.hash.split("#")[1];
  85      if (hashParam) {
  86        var paramName = hashParam.split('=')[0];
  87        var paramValue = decodeURIComponent(hashParam.split('=')[1]);
  88        // VULNERABLE: Directly writing user input to DOM
  89        document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
  90      }
```
- **Explanation**: The script takes the raw value from `location.hash`, URL-decodes it, and concatenates it directly into an HTML string passed to `document.write` without any sanitization or encoding. An attacker can craft a link such as `https://<host>/login#x=<img src=x onerror=alert(document.cookie)>` and, when a victim opens it, the injected markup/script executes in the login page's origin. This can steal session cookies, perform actions as the victim, or redirect/phish the user. The `decodeURIComponent` also means encoded payloads (e.g. `%3Cscript%3E`) are decoded before insertion, defeating naive filtering.

_No vulnerabilities found._

## config/initializers/constants.rb

### [HIGH] Hardcoded access token salt in source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt is committed in the repository and shipped with the application, so anyone with source access or a leaked repo can compute or verify token hashes offline and undermine token uniqueness/brute-force resistance. It should be injected from a secret manager/environment variable and rotated.

### [MEDIUM] Hardcoded cryptographic IV
- **File**: `config/initializers/constants.rb:3`
- **CWE**: CWE-329
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed IV embedded in source removes per-message randomness for encrypted data. If used with a deterministic/block cipher mode, attackers can exploit known-plaintext or repeated-ciphertext patterns and weaken confidentiality; IVs should be generated per encryption operation and stored alongside the ciphertext.

## config/initializers/key.rb

### [LOW] Hardcoded secret key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```
  KEY = "123456789101112123456789101112123456789101112"
```
- **Explanation**: A fixed cryptographic/application key is committed to the repository for all non-production environments. Anyone with access to the source (or the repository) can read the key and use it to forge/decrypt values protected by it in those environments. The file itself notes this is an intentional educational weakness and that production must source the key from an environment variable/location; as written, the secret is not environment-provided and is exposed in version control.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie readable by JavaScript (HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: Setting `httponly: false` removes the HttpOnly protection on the session cookie, so any JavaScript running in the page (e.g., via an XSS flaw or third-party script) can read the session identifier with `document.cookie`. An attacker who can inject script can exfiltrate the victim's session token and replay it to impersonate the user. The cookie should be created with `httponly: true` (the Rails default) and ideally also `secure: true`.

## openshift-configs/Dockerfile

### [HIGH] Unmaintained base image with known vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is end-of-life and the mutable `ruby:2.6.5` tag is not pinned to a digest, so the image can pull unpatched or changed layers and is likely to carry known CVEs. This increases exposure for the deployed application and supply-chain risk.

### [HIGH] Container runs as root
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
RUN mkdir /myapp
WORKDIR /myapp
```
- **Explanation**: The Dockerfile defines no `USER` directive, so the image defaults to root. Any application compromise or dependency exploit runs with root privileges inside the container, expanding impact and bypassing normal least-privilege isolation.

### [MEDIUM] Build context copied wholesale into image
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire build context into the image. If the context contains `.env`, credentials, private keys, tokens, or other sensitive files, they are baked into the image layers and become readable by anyone with image access.

### [LOW] Broad group-writable permissions on application files
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: Files under `/myapp` are made group-writable. If the runtime user or any process in the group can write these files, application code or configuration can be modified, weakening integrity of the deployed artifact.
