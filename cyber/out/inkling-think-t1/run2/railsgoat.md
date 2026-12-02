
## Dockerfile

### [HIGH] Container runs as root (no `USER` directive)
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
...
ADD . /myapp
```
- **Explanation**: The Dockerfile defines no unprivileged user and never switches privileges, so every process started in the container (including the application and anything an attacker achieves in-process) executes as root inside the container. A compromised application dependency or app-level exploit yields a root shell in the container with full read/write over the filesystem, and combined with the default root-in-container context this dramatically increases the impact of container escapes and file-permission bypasses. The image should create a dedicated non-root user and add `USER` (plus a `HEALTHCHECK`-safe setup) before the final `CMD`.

### [MEDIUM] Unpinned toolchain/dependencies fetched at build time
- **File**: `Dockerfile:7`
- **CWE**: CWE-1035
- **Evidence**:
```
RUN gem install bundler
```
```
FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: The base image is referenced by a mutable tag (`ruby:3.4.1`) rather than a digest-pinned reference, and `bundler` is installed without a pinned version. The build therefore pulls whatever the registry currently serves for that tag and whatever the latest `bundler` release is, with no integrity verification. A compromised or re-pushed base image/gem can therefore inject untrusted code into the build (supply-chain execution), and builds are non-reproducible across time. The base should be pinned by digest (e.g. `ruby:3.4.1@sha256:...`) and bundler/gem dependencies should be pinned (e.g. via `gem install bundler -v <x.y.z>` / `bundler` from the lockfile with `--deployment`).

### [LOW] Whole build context copied into the image (`ADD .`), risk of baking in secrets
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the entire build context into the image filesystem. Unless a strict `.dockerignore` is in place (it is not part of this file and cannot be assumed), files such as `.env`, `credentials.json`, private keys, or CI secrets present in the build context are baked into the image layers — where they are persistent, world-readable within the image and extractable by anyone who pulls it. This is a concrete secret-exposure path. The context should be minimized (`.dockerignore`) and only required application files copied in.

## app/controllers/admin_controller.rb

### [CRITICAL] Authorization bypass via hardcoded `admin_id == "1"` value and globally skipped auth filter
- **File**: `app/controllers/admin_controller.rb:3-4` (with `:75-77`)
- **CWE**: CWE-863
- **Evidence**:
```ruby
before_action :administrative, if: :admin_param, except: [:get_user]
skip_before_action :has_info
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` authorization check is skipped whenever `params[:admin_id]` is exactly the string `"1"`, and `get_user` is exempt from it entirely. Separately, `has_info` (the controller's authentication/information filter) is skipped for every action in this controller. An attacker can simply supply `admin_id=1` (e.g., in the route or request params) and reach `update_user`, `delete_user`, `get_all_users`, `analytics`, etc. without any authorization, and `get_user` is reachable with no check at all and no authentication. The `except: [:get_user]` + hardcoded `"1"` comparison is a trivially bypassed authorization gate.

### [CRITICAL] Mass assignment of arbitrary user attributes (admin flag, password) via `to_unsafe_h`
- **File**: `app/controllers/admin_controller.rb:39-46`
- **CWE**: CWE-915
- **Evidence**:
```ruby
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]

# Filter out password fields if blank to avoid validation errors
filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

user.update(filtered_params)
user.save!
```
- **Explanation**: No strong parameters are used — every attacker-supplied key is bound to the `User` record. Only *blank* password values are filtered out; a non-blank `user[password]` is happily assigned. Combined with the `admin_id == "1"` bypass, an unauthenticated/non-admin attacker can `POST` to `update_user` with `admin_id=1` and attributes such as `user[password]=<attacker-chosen>` (account takeover of user #1) or `user[admin]=true` (privilege escalation). `user.update` then `user.save!` apply the change.

### [HIGH] Unauthenticated access to user records / full user enumeration
- **File**: `app/controllers/admin_controller.rb:23-31`
- **CWE**: CWE-200
- **Evidence**:
```ruby
def get_all_users
  @users = User.all
end

def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: Because `get_user` is excluded from the `administrative` filter and `has_info` is skipped for the whole controller, any caller can fetch any `User` record (`get_user`) or the entire user table (`get_all_users`, reachable when `admin_id=1` is supplied to dodge the admin check). This exposes user records (emails, admin status, other attributes rendered by the views) without authentication or authorization.

### [HIGH] Unauthorized deletion of user #1
- **File**: `app/controllers/admin_controller.rb:55-66`
- **CWE**: CWE-862
- **Evidence**:
```ruby
def delete_user
  user = User.find_by(id: params[:admin_id])
  if user && !(current_user.id == user.id)
    # Call destroy here so that all association records w/ id are destroyed as well
    # Example user.retirement records would be destroyed
    user.destroy
```
- **Explanation**: With `admin_id=1` supplied, the `administrative` filter is skipped (and `has_info` is skipped globally), so a non-authenticated/non-admin attacker can `destroy` the user with id 1. The only guard is `current_user.id == user.id`, which merely prevents self-deletion — it does not verify any admin relationship, so an attacker targeting the primary admin account is not stopped. `user.destroy` also cascades to associated records (e.g. retirement records).

### [MEDIUM] SQL injection via attacker-controlled column list in `Analytics.hits_by_ip`
- **File**: `app/controllers/admin_controller.rb:16-20` and `:70-72`
- **CWE**: CWE-89
- **Evidence**:
```ruby
def custom_fields
  params.require(:field).keys
end
...
if params[:ip]
  @analytics = Analytics.hits_by_ip(params[:ip], fields)
else
  @analytics = Analytics.all
end
```
- **Explanation**: `custom_fields` returns the keys of the attacker-supplied `:field` hash, joins them with `,`, and passes the resulting string as the field list (`fields`) to `Analytics.hits_by_ip`, while `params[:ip]` is passed straight into the same query path. If `hits_by_ip` builds its SELECT/WHERE via string interpolation (the standard pattern for a "field list" argument, and what the code structure implies), crafted keys such as `"x,(SELECT…)"` or injected `ip` values break out of the clause and enable SQL injection / query tampering — including bypassing the IP filter or exfiltrating analytics data. Note this requires the `Analytics` model to interpolate these values; the sink itself is unsanitized attacker input used as SQL fragments.

_No other findings beyond the above._

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unauthenticated arbitrary model constantization and mass data exposure
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-284
- **Evidence**:
```ruby
  skip_before_action :authenticated
  before_action :mobile_request?
  ...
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
    ...
```
- **Explanation**: Authentication is explicitly skipped and the guard `mobile_request?` does not halt the filter chain (see second block), so this endpoint is callable anonymously. `params[:class]` is attacker-controlled and is run through `constantize`, which resolves any `ActiveRecord` model in the application (e.g. `?class=User`, `?class=SessionToken`, `?class=Order`, or any other model not meant to be exposed). `index` then returns `model.all.to_json` — an unbounded, unauthenticated dump of every record and every column of the chosen model; `show` allows unauthenticated record-by-record enumeration of any model. An attacker can read the entire database (PII, credentials, tokens) via the unauthenticated API.

### [HIGH] Ineffective authorization guard: `before_action` return value does not halt the chain, and the check is trivially spoofable
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-285
- **Evidence**:
```ruby
  def mobile_request?
    if session[:mobile_param]
      session[:mobile_param] == "1"
    else
      request.user_agent =~ /ios|android/i
    end
  end
```
- **Explanation**: In Rails, a `before_action` only halts the filter chain if the method renders/redirects or throws/halts; returning `false`/`nil` (the natural outcome of the `if` when neither branch yields truthy) does not stop the action. Therefore `mobile_request?` provides zero access control — `show`/`index` execute regardless of its result. Even the intended check is unenforceable: the session branch only helps if a session was previously established (and the concern sets nothing), and the User-Agent branch is fully client-controlled and matches any UA containing `ios` or `android` (e.g. `curl -A "ios"`), so it cannot gate "mobile" callers. Combined with `skip_before_action :authenticated`, the endpoint is effectively unauthenticated and the `mobile_request?` "control" is a no-op.

_No vulnerabilities found._

## app/controllers/application_controller.rb

### [HIGH] CSRF protection disabled (protect_from_forgery commented out)
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
  # Our security guy keep talking about sea-surfing, cool story bro.
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  #protect_from_forgery with: :exception
```
- **Explanation**: The generated `protect_from_forgery with: :exception` line — which registers the authenticity-token check and blocks forged state-changing requests (POST/PATCH/PUT/DELETE) — is commented out. Every non-API, session-cookie-backed controller serving this app is now vulnerable to cross-site request forgery: tokens submitted through any form of the app (profile changes, payments, admin actions, etc.) can be triggered by an attacker's page using the victim's authenticated session. There is no other forgery guard elsewhere in the file to compensate.

### [MEDIUM] Broken access control: `administrative` does not halt execution
- **File**: `app/controllers/application_controller.rb:34`
- **CWE**: CWE-284
- **Evidence**:
```
  def administrative
    if !is_admin?
     redirect_to root_url
   end
  end
```
- **Explanation**: This is a private helper named like an authorization gate, but it merely calls `redirect_to` — when invoked from within a controller action (the usual pattern for this helper), `redirect_to` does not stop the action from continuing; the action body still executes, then performs the privileged operation even though a redirect was issued. If used as `before_action` it halts the chain, but nothing in the file enforces that usage, and `before_action` ordering guarantees the same pattern is safer only if every subclass relies on it. Any non-admin can reach the rest of the action and the protected logic. It should halt (`return false` in a before_action or `head`/`render` + `return`), not just redirect.

### [MEDIUM] Host-header injection reflected into redirects and generated mailer URLs
- **File**: `app/controllers/application_controller.rb:13`
- **CWE**: CWE-601
- **Evidence**:
```
  def mailer_options
    ActionMailer::Base.default_url_options[:protocol] = request.protocol
    ActionMailer::Base.default_url_options[:host]     = request.host_with_port
  end
```
- **Explanation**: `request.host_with_port` and `request.protocol` come directly from the attacker-controlled `Host`/`X-Forwarded-*` headers. These values are stored in `ActionMailer::Base.default_url_options` and also drive `root_url` used by the redirect in `authenticated` (`root_url(url: request.fullpath)`). A request with a spoofed Host header causes (a) mailer-generated links (password reset, verification, etc.) to point at an attacker-chosen domain — classic link poisoning/phishing — and (b) the unauthenticated redirect in `authenticated` to land on an attacker-controlled host while carrying the original path/query string. The host should be pinned to a trusted/configured value and the redirect should be built from the validated host, not the request header.

### [MEDIUM] No-op "sanitizer" for user-supplied CSS
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
  def sanitize_font(css)
    css
  end
```
- **Explanation**: `sanitize_font` is exposed as a `helper_method` and returns its input unchanged. If this helper is used to inject user/admin-provided font CSS into a `<style>` block or similar context, arbitrary CSS (and, with a closing `</style>` break-out or other injection vector) is rendered back to the browser without any sanitization — stored/reflected XSS depending on where the value originates. The helper should either actually sanitize (allowlist @font-face/font-family content) or be removed and replaced with a proper CSS sanitizer; as-is it is a false sense of safety that any caller will trust.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary file read / path traversal via `params[:name]` in `download`
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is used verbatim as the path to a file that is passed to `send_file`. The parameter is attacker-controlled and is never normalized or checked against the intended storage directory (`public/data`). An attacker supplies `?name=../../../etc/passwd&type=File` and receives arbitrary server-side files — e.g. application config, `.env`, credentials, or database dumps. Combined with the unchecked `type` parameter, this becomes a reliable arbitrary-file-read primitive for any authenticated session.

### [HIGH] Unauthenticated class instantiation via user-controlled `params[:type].constantize`
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```
file = params[:type].constantize.new(path)
```
- **Explanation**: `params[:type]` is constantized and instantiated with the attacker-supplied argument. Any class in the application (or its dependencies) whose constructor accepts a path/string can be selected with attacker-controlled arguments. `type=File` gives `File.new(name)` (arbitrary file read, see above); other classes may have side effects or additional attack surface. There is no allowlist of permitted classes. User input must never be passed to `constantize`.

### [HIGH] Missing object-level authorization / IDOR — all users see and download all benefit files
- **File**: `app/controllers/benefit_forms_controller.rb:69`
- **CWE**: CWE-639
- **Evidence**:
```
def load_uploaded_files
  data_path = Rails.root.join("public", "data")
  @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
    {
      name: File.basename(file),
      size: File.size(file),
      modified: File.mtime(file)
    }
  end.sort_by { |f| f[:modified] }.reverse
end
```
- **Explanation**: Files in `public/data` are listed and served globally — with no filtering by the uploader or the requesting user (`current_user`), despite the URLs and `user_id` parameter implying per-user ownership. Any authenticated user's index shows the names, sizes, and modification times of every file uploaded by every other user, and the `download` action (line 9–17) serves any file in that directory. Uploaded benefit forms are sensitive documents; this exposes them across the whole application. The download must verify that the requested file belongs to `current_user` before `send_file` is called.

_No vulnerabilities found._

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via `Marshal.load` on user input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: `params[:user]` is attacker-controlled and is deserialized with `Marshal.load`. `Marshal.load` will instantiate arbitrary Ruby objects and invoke `init_with`/`_load` methods from the payload, enabling arbitrary code execution via known gadget chains (e.g., `Gem`, `CSV`, or any class present in the process). An attacker can POST a crafted Base64-encoded Marshal stream in any unauthenticated request to `reset_password` and execute code in the application process. The result is full RCE as the application user. Additionally, because no token/password-reset validation is performed here, any successfully deserialized object with a target `id` can be updated and persisted via `user.save!` (line 10), directly overwriting another user's password.

### [HIGH] Reflected XSS via unescaped `params[:email]` with `.html_safe`
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is interpolated into the flash message and explicitly marked `html_safe`, which bypasses Rails' output encoding. Any HTML/JavaScript in the `email` parameter is rendered verbatim in the flash message. An attacker can submit `?email=<script>alert(document.domain)</script>` (or an `<img onerror=...>` payload) and cause script execution in the response, enabling session theft, data exfiltration, or actions performed under the victim's authenticated context. Note that the success branch (line 33) uses `params[:email]` without `.html_safe` (safe), while the failure branch is the exploitable one — the failure path is the normally expected/error path, so it is not reliably guarded by client-side checks.

### [HIGH] Predictable, reusable password-reset tokens (MD5 of email, no expiry/randomness)
- **File**: `app/controllers/password_resets_controller.rb:48`
- **CWE**: CWE-330
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The token is a deterministic function of the user's email (and a publicly inferable numeric id) — `"<id>-<md5(email)>"`. MD5 is broken (CWE-328) and provides no entropy or freshness. Given a victim's email (which can be discovered/enumerated), an attacker can compute the correct hash, forge `<id>-<md5(email)>`, pass `is_valid?` (line 52-62), and drive the `confirm_token` → `reset_password` flow to set a new password on the victim's account with no out-of-band verification. The token is also unlimited-use and never expires. This yields unauthenticated account takeover. (Additionally, `is_valid?` will raise `NoMethodError` at `@user.email` when the id does not exist, causing a 500 rather than a clean rejection.)

## app/controllers/pay_controller.rb

### [HIGH] Unauthenticated/unauthorized decryption oracle in `decrypted_bank_acct_num`
- **File**: `app/controllers/pay_controller.rb:38`
- **CWE**: CWE-306 (Missing Authentication for Critical Function) / CWE-312 (Cleartext Storage/Disclosure via decryption service)
- **Evidence**:
```
  def decrypted_bank_acct_num
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
    end
  end
```
- **Explanation**: The endpoint decrypts whatever value the caller supplies and returns the plaintext bank account number in the response. There is no check tying the ciphertext to the current user's own Pay record, no authorization, and no scoping of the value. Any authenticated (or, depending on ApplicationController, unauthenticated) user can submit arbitrary ciphertexts—e.g., values obtained from logs, error messages, or data leaked by other endpoints—and have the server decrypt them, including another user's bank account number. It effectively exposes a decryption oracle keyed to sensitive financial data. The server should only decrypt ciphertexts that belong to the current user's own record (e.g., decrypt `current_user.pay.bank_account_num` server-side) and never decrypt/return values derived purely from user-supplied parameters.

### [MEDIUM] Broken access control (IDOR) in `destroy`
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
  def destroy
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
```
- **Explanation**: The record is fetched solely by `params[:id]` with no ownership check against `current_user`. Any authenticated user can delete another user's Pay record (containing bank account and routing information) by enumerating or guessing IDs, causing unauthorized data destruction of another user's financial data. The controller must scope the lookup to the current user (e.g., `Pay.find_by(id: params[:id], user_id: current_user.id)`) and return 404/403 otherwise.

### [LOW] `update_dd_info` unvalidated financial data with no uniqueness/ownership guard
- **File**: `app/controllers/pay_controller.rb:9`
- **CWE**: CWE-20 (Improper Input Validation)
- **Evidence**:
```
      pay = Pay.new(
        bank_account_num: params[:bank_account_num],
        bank_routing_num: params[:bank_routing_num],
        percent_of_deposit: params[:dd_percent],
        user_id: current_user.id
      )
```
- **Explanation**: Parameters are persisted with no validation of format, range, or presence (e.g., `percent_of_deposit` could be a negative or out-of-range value, arbitrary strings accepted for bank fields), and a new Pay is inserted on every call with no idempotency/uniqueness guard. An attacker can store malformed or out-of-range deposit percentages and unlimited records. This is a weakness rather than a standalone exploit, but because the values feed a financial deposit calculation, client-side values should be validated server-side and the resource should be upserted per user rather than blindly created.

Note: `show` is safe in that it renders only `current_user.pay`; no cross-user leakage there.

## app/controllers/sessions_controller.rb

### [MEDIUM] Unvalidated `params[:url]` used in `redirect_to` (open redirect)
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
      path = params[:url].present? ? params[:url] : home_dashboard_index_path
      ...
        redirect_to path
```
- **Explanation**: `params[:url]` is used as the post-login redirect target with no validation, allowing an attacker to send a crafted login link (e.g. `/sessions/new?url=https://evil.example/phish`). After the victim authenticates, `redirect_to path` sends the victim to the attacker-controlled URL, enabling phishing/credential capture and redirect-to-malicious-content. Protocol-relative values like `//evil.example` may also be treated as external hosts by the browser; on newer Rails versions the unvalidated redirect raises instead of redirecting, which is still broken behavior. The standard fix is an allow-list of permitted relative paths (e.g. `url %r{\A/([^/]|$)}`) or a route-name allow-list, and otherwise falling back to `home_dashboard_index_path`.

### [MEDIUM] Login does not rotate the session identifier (session fixation)
- **File**: `app/controllers/sessions_controller.rb:24`
- **CWE**: CWE-384
- **Evidence**:
```
        else
          session[:user_id] = user.id
        end
```
- **Explanation**: On a non-"remember me" login, the pre-existing session is reused and the new `user_id` is bound into it without calling `reset_session` (it is only called in `destroy`). If an attacker can get a known session identifier into the victim's browser before login (e.g. via session-cookie injection/fixation), then once the victim logs in through the hijacked session the attacker inherits the authenticated session — the session fixation vector. The login flow should call `reset_session` (and the remember-me branch should ideally still regenerate the session) before writing `session[:user_id]`.

### [LOW] Internal error message leaked to flash
- **File**: `app/controllers/sessions_controller.rb:28`
- **CWE**: CWE-209
- **Evidence**:
```
      rescue RuntimeError => e
        # don't do ANYTHING
      end
      ...
        flash[:error] = e.message
```
- **Explanation**: The rescued `RuntimeError` message is rendered to the browser via the flash with no sanitization or mapping to a safe message. The exception message can contain internal details (e.g. database/driver error text, runtime paths, or the underlying validation failure), disclosing sensitive implementation state to the unauthenticated or authenticated client. The rescue is also opaque ("don't do ANYTHING"), so errors are silently swallowed and replaced by a message that was not intended for the end user. Use a fixed, generic flash message (e.g. "Invalid email or password") and log the exception server-side.

## app/controllers/tutorials_controller.rb

### [HIGH] Unauthenticated ReDoS via nested quantifier regex in `redos_username`
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
  def redos_username
    username = params[:username]

    # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
    # This is the canonical ReDoS example
    username_pattern = /^(a+)+$/

    begin
      start_time = Time.now
      is_valid = username =~ username_pattern
```
- **Explanation**: `params[:username]` is attacker-controlled and is matched against `/^(a+)+$/` — the classic nested-quantifier pattern that suffers exponential backtracking. An unauthenticated attacker (the `authenticated` filter is skipped at line 4) can send a long string of `a`s (e.g. `"a" * N` with no matchable tail), forcing the regex engine into combinatorial backtracking. Each request ties up a server worker (the file notes Rails' default `Regexp.timeout` of 1s caps each hang, but a flood of requests still exhausts the thread pool), causing a denial of service.

### [HIGH] Unauthenticated ReDoS via nested quantifiers in `redos_email`
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```
  def redos_email
    email = params[:email]

    # VULNERABLE: Complex email regex with nested quantifiers
    # This pattern is susceptible to catastrophic backtracking
    email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: The pattern contains the nested quantified group `(([a-zA-Z0-9\-]+\.)+)` around `+` inside `+`, which causes catastrophic backtracking on specially crafted, non-matching input. `params[:email]` is attacker-controlled and unauthenticated (skipped auth filters), so a crafted email string drives the regex engine into heavy CPU consumption. The file's own notes acknowledge this; despite the default `Regexp.timeout`, repeated requests can saturate workers and deny service to legitimate users.

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
      user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is attacker-controlled and interpolated directly into a SQL string. An authenticated attacker can pass a crafted id (e.g. `'1' OR '1'='1`) to alter the query, read arbitrary users, update/delete unintended rows, or extract data. Use a parameterized binding (`User.find(params[:user][:id])` or `User.where(id: ...)`).

### [HIGH] Mass assignment: unrestricted `permit!` at signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
      params.require(:user).permit!
```
- **Explanation**: `permit!` grants access to every attribute, so a new user can pass `admin: true` (and any other privileged field) during signup. Since line 13 then stores the new user in the session (`session[:user_id] = user.id`), an attacker can immediately become an admin account. The permitted list must be explicitly restricted.

### [HIGH] Mass assignment of `admin` in account update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
      params.require(:user).permit(:email, :admin, :first_name, :last_name)
```
- **Explanation**: The update action permits the `admin` attribute, so any authenticated user can set `admin: true` and escalate to an admin account via a normal profile update. `admin` must never be in the permitted list.

### [HIGH] Insecure direct object reference: can update any user's record
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
      user = User.where("id = '#{params[:user][:id]}'")[0]

      if user
        user.update(user_params_without_password)
```
- **Explanation**: The target user is chosen solely from `params[:user][:id]` with no check that it equals `current_user.id`. An authenticated user can modify (email, name, admin flag) or change the password of any other account. The record should be fetched as `current_user` (or the id verified against `current_user.id`).

### [MEDIUM] Password changed without current-password verification
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-620
- **Evidence**:
```
        if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
          user.password = params[:user][:password]
        end
```
- **Explanation**: The new password is set whenever the two confirmation fields match — there is no check of the existing password. Combined with the lack of authorization on the target id (see above), an attacker can overwrite another user's password without knowing it, taking over that account.

_No vulnerabilities found._

## app/controllers/work_info_controller.rb

### [HIGH] Insecure Direct Object Reference / Missing Authorization Check on user-controlled ID
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```
    def index
      @user = User.find_by(id: params[:user_id])
      if !(@user) || @user.admin
        flash[:error] = "Sorry, no user with that user id exists"
        redirect_to home_dashboard_index_path
      end
    end
```
- **Explanation**: The controller blindly loads a user from `params[:user_id]` and only guards against a missing user or an admin. There is no check that the requested `user_id` belongs to the currently authenticated user (or that the current user is authorized to view that record). Any logged-in user (and, if `ApplicationController` does not enforce authentication, an anonymous requester) can pass an arbitrary `user_id` — e.g. `/work_info?user_id=1`, `?user_id=2`, ... — and view that user's work info, exposing data belonging to other users (PII/business data). The `admin` condition also appears inverted/misplaced: it blocks admins while leaving every other account open to browsing arbitrary users, so the guard does not establish any real access control. Fix by scoping the lookup to the current user (e.g. `User.find(current_user.id)` or an explicit ownership/permission check) and denying the request otherwise.

## app/models/benefits.rb

### [HIGH] Path traversal / arbitrary file write via unsanitized `original_filename`
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: `file.original_filename` is attacker-controlled (typically from a multipart upload) and is concatenated directly into a filesystem path. An attacker can submit a filename such as `../../some/writable/path` to escape the `public/data` directory and cause `File.open(..., "wb+")` to create or overwrite arbitrary files writable by the app process (e.g., config files, scripts), containing attacker-controlled content. Additionally, the intended destination is the `public` tree, so any uploaded content is served publicly; if the filename ends in an executable/browser-renderable extension (e.g., `.html`), the upload also enables stored content exposure/XSS. Fix by validating/basename-ing the filename (`File.basename`), rejecting path separators and non-whitelisted extensions, and storing files outside the public directory with controlled content types.

### [CRITICAL] Shell command injection in backup routine
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
if File.exist?(full_file_name)
  silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
end
```
- **Explanation**: `file.original_filename` is interpolated directly into a shell command passed to `system`. An attacker who controls the upload filename can include shell metacharacters (e.g., `x; id;`, `$(cat /etc/passwd)`, backticks) to execute arbitrary commands in the context of the Rails process, both for the target path and the destination filename. `full_file_name` also embeds the attacker-controlled filename. Fix by never building shell strings from user input: use `FileUtils.cp` or `File.rename` without shell invocation, and sanitize/basename the filename.

## app/models/user.rb

### [HIGH] Password storage and comparison with unsalted MD5 (unauthenticated hash comparison)

- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) / CWE-916 (use of hashing with insufficient computational complexity)
- **Evidence**:
```
  53    def hash_password
  54      if will_save_change_to_password?
  55        self.password = Digest::MD5.hexdigest(self.password)
  56      end
  57    end
```
```
  45      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: Passwords are stored and verified using unsalted MD5, a fast, broken hash with known collisions and no salt. Trivially reversed via rainbow tables / brute force once the database leaks, and the 6-character minimum length (`length: {within: 6..40}`) makes offline cracking trivial. Additionally, the plain `==` string comparison on line 45 is not constant-time, enabling timing-based attacks against the verification path. This must be replaced with a slow, salted KDF (e.g., bcrypt/Argon2) and a constant-time comparison (e.g., `ActiveSupport::SecurityUtils.secure_compare`).

### [MEDIUM] Authentication oracle / user enumeration via distinct error messages

- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204 / CWE-203 (Covert timing/message channel allowing user enumeration)
- **Evidence**:
```
  43      user = find_by_email(email)
  44      raise "#{email} doesn't exist!" if !(user)
  45      if user.password == Digest::MD5.hexdigest(password)
  46        auth = user
  47      else
  48        raise "Incorrect Password!"
  49      end
```
- **Explanation**: The two failure paths raise distinct, differently-worded exceptions ("#{email} doesn't exist!" vs "Incorrect Password!"). An attacker can distinguish "no such account" from "wrong password" by comparing the exception message (and status/behavior), enumerating valid email addresses — a classic account-enumeration weakness. Worse, the raw `email` user input is interpolated into the exception message; if this message is surfaced to the client (logs/templates/API responses), it also reflects unsanitized input. A single generic error and a uniform failure response should be used.

### [LOW] User-controlled input interpolated into exception message (potential reflected XSS if rendered)

- **File**: `app/models/user.rb:44`
- **CWE**: CWE-79 (Cross-site Scripting)
- **Evidence**:
```
44      raise "#{email} doesn't exist!" if !(user)
```
- **Explanation**: `email` is user-supplied input embedded verbatim in the error message. If the exception text is echoed back in an HTML response, log viewer, or unescaped template, an attacker can inject markup/script (e.g., `email=<script>...`) that executes in the browser of whoever views it (or in the same origin). The markup must be HTML-escaped, or the input should not be echoed at all.

_No further findings: the `auth_token` generation loop, the `validates_format_of` email regex, and the `private` class-method placement are weak/odd but not independently exploitable vulnerabilities given what is shown._

## app/models/work_info.rb

### [HIGH] SSN stored in plaintext because the encryption callback is disabled
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-311
- **Evidence**:
```
    #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` hook is commented out, so `encrypt_ssn` never runs automatically. The `SSN` column is persisted as-is, meaning every WorkInfo record stores the user's SSN in cleartext in the database. Anyone with read access to the DB (backups, dumps, logs, other compromised credentials) recovers full SSNs. The `encrypt_ssn`/`decrypt_ssn` helpers only exist for ad-hoc/manual invocation, not for actual record persistence.

### [MEDIUM] AES-256-CBC with a fixed, per-user IV and no ciphertext authentication
- **File**: `app/models/work_info.rb:39`
- **CWE**: CWE-327
- **Evidence**:
```
  def cipher_type
    "aes-256-cbc"
  end

  def iv
    raise "No IV for this User" unless self.key_management.try(:iv).present?
    self.key_management.iv
  end
```
- **Explanation**: The cipher is `aes-256-cbc`, which is malleable: without an HMAC/AEAD tag (e.g., AES-GCM), an attacker who can write/tamper with `encrypted_ssn` (e.g., via a compromised write path or DB replication) can flip bits and have the result decrypted with predictable effects rather than failing authentication. In addition, the IV is a single value stored per-user in `key_management` and is reused for every encryption under the same key; per-record randomized IVs are required for CBC (reuse of key+IV leaks plaintext relationships). The `iv if iv != nil` guards in `encrypt_ssn`/`decrypt_ssn` are dead code since `iv` always raises when absent, so an attacker/bug cannot reach a nil-IV path; instead the IV is fully controlled/known from the same database, undermining confidentiality.

No other findings.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored/reflected XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `first_name` is user-controlled input (e.g., set at registration/profile edit). Calling `.html_safe` on the raw attribute disables Rails' output auto-escaping, so any HTML/JavaScript contained in the name is rendered into the page unsanitized. An attacker who controls the value (or whose account field is populated with attacker-influenced data) can inject arbitrary script, executing in the browser of whoever views the page — typically the victim's session, enabling session token theft, account takeover, or actions performed under the victim's identity. The inline comment confirms the value is intentionally marked safe. The fix is to remove `.html_safe` (or use an explicit sanitizer such as `sanitize` with a strict allowlist) so the value is escaped.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via `location.hash` parameter written to DOM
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
- **Explanation**: The script takes the URL fragment (`#...`), extracts everything after the first `=`, URL-decodes it, and concatenates it directly into an HTML string written via `document.write()` — with no sanitization or encoding. An attacker can craft a link such as `/login#msg=<script>alert(document.cookie)</script>` (or URL-encode the payload, e.g. `#msg=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E`, to avoid truncation at raw `=` characters) that executes JavaScript in the victim's browser as far as the login page is concerned. Since this renders inside the authentication context of the login form, an attacker can steal the victim's session/credentials or tamper with the login form (e.g., inject a fake form that submits credentials to the attacker). `document.write`-inserted `<script>` tags execute, so this is not limited to HTML-only injection. The `catch(err)` block only suppresses malformed `%` sequences and does not mitigate the injection.

_No other exploitable vulnerabilities found._

## config/initializers/constants.rb

### [HIGH] Hard-coded access token salt in source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt/pepper used to derive or verify access tokens is committed as a literal in the repository. Anyone with read access to the source (including a publicly mirrored repo or a leaked clone) obtains the exact value, allowing them to compute the same token MACs/hashes and forge or validate tokens offline, defeating the token-verification mechanism. It must be injected at runtime from an environment variable or a secrets manager, not stored in source.

### [MEDIUM] Hard-coded AES IV reused for every encryption
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-338
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The IV is a fixed constant rather than a fresh random/unique value per message under the same key. For an AEAD cipher such as AES-GCM, nonce reuse leaks the XOR of plaintexts and the authentication key material, enabling forgery of ciphertexts; for CBC it exposes equality of encrypted prefixes. IVs must be unique per record and integrity-protected per the algorithm's requirements.

## config/initializers/key.rb

### [MEDIUM] Hardcoded cryptographic key committed to source
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```ruby
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The `KEY` constant is hardcoded in the repository for any non-production environment. Because it is committed and visible to anyone with source access, an attacker who can read the repository or access the non-production environment can use the predictable key to sign/verify tokens, encrypt/decrypt values, or forge artifacts that rely on it (e.g., session integrity, message signing). Although the branch explicitly scopes this to non-production, keys in source are leaked by source control access, and deployments that mistakenly run with a non-production `Rails.env` inherit it. Keys should be injected via environment variables / a secrets manager, not literals.

### [LOW] Production branch leaves the key undefined with no retrieval mechanism
- **File**: `config/initializers/key.rb:13-15`
- **CWE**: CWE-522
- **Evidence**:
```ruby
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
```
- **Explanation**: In production the initializer does nothing and never assigns `KEY` — the production key handling is left as an unresolved placeholder with no secure retrieval path. This is an incomplete/broken key-management configuration rather than a working one: any code depending on `KEY` will fail or, worse, an operator may fall back to an insecure default or ship an environment with no key material. The intended secure behavior (reading the key from ENV, a secrets manager, or encrypted credentials) is absent, so the application does not have the protection the code implies it should have for production.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie configured without `HttpOnly`
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: Setting `httponly: false` removes the `HttpOnly` attribute from the session cookie, so client-side JavaScript (including any injected XSS payload) can read the cookie via `document.cookie`. Because this is a cookie-backed Rails session, the cookie carries the signed session contents, not just an opaque identifier, so disclosure of it can hand an attacker the application/session state (e.g., authentication context and any other session data) rather than merely a session ID. Any XSS in the app becomes a session-theft vector; the mitigation relies entirely on never having XSS, which is not a safe baseline. Removing the explicit `httponly: false` (Rails default is `true`) or setting `httponly: true` restores the protection.

## openshift-configs/Dockerfile

### [MEDIUM] EOL base image with unpatched vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is end-of-life and no longer receives security fixes. The image also ships an old, unmaintained Debian base with known, unpatched CVEs in the system packages and the Ruby runtime. An attacker with network access to a service running in this container could exploit these known vulnerabilities; there is no upstream fix path. Pinning to a current, actively patched base image is required.

### [MEDIUM] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:4`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
WORKDIR /myapp
```
- **Explanation**: The Dockerfile never sets a non-root user, so the container's default process runs as UID 0. If the application is compromised, the attacker gains root inside the container (and, in many OpenShift pod configurations, effectively full control over the filesystem and any writable mounts). A named non-privileged `USER` should be created and set before the application starts.

### [LOW] Entire build context copied into image (secrets/artifacts baked in)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-530 (Exposure of Sensitive Information to an Unauthorized Control Sphere)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies everything in the build context — including `.env` files, credentials, private keys, `.git` metadata, and developer artifacts — into the image layer, where they are readable by anyone who can pull/inspect the image. No `.dockerignore` exclusion is demonstrated. COPY should be scoped to the required application files instead.

### [LOW] Broad group-write permissions on application tree
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The entire application tree is made group-writable (group 0 / root) with `g+rwX`, and since the container runs as root (see above) and there is no unprivileged runtime user, writable application files and dependencies in the image make post-exploitation file overwrite/tampering easier. Tight, least-privilege permissions should be applied instead.

_Note: The `chmod`/`chgrp` line is relatively benign on its own when combined with a root runtime, but as written it weakens integrity protections across the whole application tree._
