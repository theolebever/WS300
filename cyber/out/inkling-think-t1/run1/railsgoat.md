
## Dockerfile

### [HIGH] Working-directory contents (including `.git`, `.env`, credentials) copied into the image
- **File**: `Dockerfile:9`
- **CWE**: CWE-540 (Inclusion of Sensitive Information in an Image) / CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the entire build context into the image. With no `.dockerignore` present (nothing in this Dockerfile restricts the context), this includes VCS metadata, `.git/` history (which can contain committed secrets), local env files (e.g., `.env`, `.env.production`), private keys, and other developer-local configuration. Anyone who pulls or is granted read access to the image layer (image registries, registry scans, anyone with pull access) can extract these files with `docker create`/`docker cp` and reuse them to compromise production systems.

### [MEDIUM] Container runs as root (no `USER` directive)
- **File**: `Dockerfile:1`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges) / CWE-269
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
...
ADD . /myapp
```
- **Explanation**: The image defines no `USER` directive, so the container's default process runs as `root` (the `ruby:3.4.1` base image defaults to the `root` user). Any application vulnerability or dependency RCE that executes inside the container yields a root-privileged process, significantly increasing impact (filesystem access, container escapes, installing tooling). Production images should create a dedicated non-root user and `USER` into it before `CMD`/`ENTRYPOINT`.

### [LOW] Mutable base-image tag and unpinned package/gem versions (supply-chain risk)
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained/Untrusted Third Party Components)
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
```
```
RUN gem install bundler
```
- **Explanation**: The base image is referenced by a mutable tag (`ruby:3.4.1`) rather than by an immutable digest (`ruby:3.4.1@sha256:...`), and `gem install bundler` installs the latest bundler at build time. An attacker who controls the registry tag or the rubygems.org release can serve a modified base image or bundler that runs during the build, compromising the resulting image. Pinning the base image by digest and pinning tool versions (e.g., `gem install bundler -v <version>`, lockfile-checked dependencies) prevents this.

## app/controllers/admin_controller.rb

### [CRITICAL] Authorization check bypass via `admin_param` and skipping `has_info`
- **File**: `app/controllers/admin_controller.rb:3`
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
```ruby
def get_all_users
  @users = User.all
end

def update_user
  user = User.find_by_id(params[:admin_id])
  ...
  user.update(filtered_params)
  user.save!
  ...
end

def delete_user
  user = User.find_by(id: params[:admin_id])
  if user && !(current_user.id == user.id)
    user.destroy
    ...
```
- **Explanation**: The only authorization gate (`administrative`) is skipped whenever `params[:admin_id] == "1"`, and `has_info` is skipped for the whole controller. An attacker therefore calls `update_user`/`delete_user`/`get_all_users`/`analytics` with `admin_id=1` (the admin account) without any administrative check. They can rewrite the admin user's attributes (via mass assignment, see below), delete the admin account, or enumerate every user (`User.all`). This is an unauthenticated broken access control with direct admin-account compromise.

### [HIGH] Mass assignment of user attributes including `admin`
- **File**: `app/controllers/admin_controller.rb:39`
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
- **Explanation**: Raw request parameters are passed straight to `user.update` with no strong-parameter allowlist. Combined with the bypass above (`admin_id=1`), an attacker can submit `user[admin]=true` (or arbitrary other attributes) and promote the admin user (or any user they can target) to an administrator, defeating the authorization model entirely. The code even comments that the `admin` attribute is intentionally exposed.

### [HIGH] IDOR / user data exposure in `get_user`
- **File**: `app/controllers/admin_controller.rb:27`
- **CWE**: CWE-639
- **Evidence**:
```ruby
def get_user
  @user = User.find_by_id(params[:admin_id].to_s)
  arr = ["true", "false"]
  @admin_select = @user.admin ? arr : arr.reverse
end
```
- **Explanation**: `get_user` is explicitly excluded from the `administrative` before_action (`except: [:get_user]`) and `has_info` is skipped for the whole controller, so any caller can pass any `admin_id` and load that user record without any privilege check. The view is then rendered with the attacker-selected user's data (PII, roles, etc.), allowing cross-account information disclosure.

### [MEDIUM] SQL injection via user-controlled analytics field names
- **File**: `app/controllers/admin_controller.rb:70`
- **CWE**: CWE-89
- **Evidence**:
```ruby
def custom_fields
  params.require(:field).keys
end
```
```ruby
if params[:field].nil?
  fields = "*"
else
  fields = custom_fields.join(",")
end

if params[:ip]
  @analytics = Analytics.hits_by_ip(params[:ip], fields)
```
- **Explanation**: The raw keys from the attacker-supplied `params[:field]` are joined into a string (`join(",")`) and passed to `Analytics.hits_by_ip` as the column/field list. A field-list built by string concatenation is the classic SQL-injection pattern: if the model interpolates `fields` into the SELECT/GROUP BY (as this interface implies), a submitted key containing SQL syntax (e.g. `x',(SELECT ...),'y` or a commented-out fragment) injects arbitrary SQL, allowing the attacker to read or manipulate analytics data. The same parameter also passes `params[:ip]` through to the query. Only `params[:field]` must be present — no allowlist of permitted columns is enforced.

## app/controllers/api/v1/mobile_controller.rb

### [HIGH] Unauthenticated arbitrary class constantization enabling full data dump of any model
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

  def index
    if params[:class]
      model = params[:class].classify.constantize
      respond_with model.all.to_json
```
- **Explanation**: Authentication is explicitly skipped (`skip_before_action :authenticated`), and the only other gate, `mobile_request?`, does not halt the chain (see below). `params[:class]` is attacker-controlled and is passed through `constantize` with no allow-list, and then arbitrary methods (`.all`, `.find`) are invoked on the resulting class. An unauthenticated attacker can supply any ActiveRecord model name (e.g. `?class=User`, `?class=Payment`, `?class=Session`, internal models, etc.) and dump the entire table via `index` or read a record via `show`. Since `to_json` serializes the AR record (including sensitive columns such as password digests), this yields full read access to the whole database, not just the mobile-facing data. Worse, `constantize` resolves any Ruby constant, so unintended classes may be reached (e.g. objects with dangerous side effects); at minimum the attacker gains unrestricted access to every model in the app.

### [HIGH] Mobile-only gate fails open; "authenticated" skip leaves the controller exposed
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-863
- **Evidence**:
```
  skip_before_action :authenticated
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
- **Explanation**: The `mobile_request?` callback is registered as a `before_action` but only evaluates to a boolean and never renders, redirects, or throws `:abort`. In Rails a `before_action` does not halt the filter chain when it returns `false`/`nil` — the action still runs. Therefore the intended "mobile-only" restriction is never enforced: any client with any user agent reaches `show`/`index`. Combined with the explicit skip of the `authenticated` before-action and the unvalidated `constantize` above, the endpoint is effectively an unauthenticated arbitrary-model read API. The guard should halt the chain on failure (e.g. `head :forbidden` / `redirect_to ...` inside the callback) and must be paired with a real authorization model, not a user-agent check, which can always be spoofed.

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
- **Explanation**: The only CSRF protection for the entire application is commented out. Because `current_user` authenticates via session (`session[:user_id]`) and a cookie (`cookies[:auth_token]`), cross-site requests carrying the victim's session cookies will be accepted by any state-changing action in every subclass controller. An attacker can host a page that silently auto-submits a form (or sends a cross-site POST via an `<img>`/fetch when SameSite constraints allow it) that mutates the victim's data or triggers privileged operations, with no token verification to block it.

### [MEDIUM] Host-header injection used to build application URLs (phishing mail links)
- **File**: `app/controllers/application_controller.rb:13-16`
- **CWE**: CWE-20
- **Evidence**:
```
def mailer_options
  ActionMailer::Base.default_url_options[:protocol] = request.protocol
  ActionMailer::Base.default_url_options[:host]     = request.host_with_port
end
```
- **Explanation**: The mailer's default URL host/protocol are taken directly from the incoming request's `Host` header (and `request.protocol`) instead of a trusted configured base URL. An attacker can send a request with a forged `Host: evil.com` header while triggering a mail-sending flow (e.g., password reset, notifications), causing the mail to contain links pointing at the attacker's domain with the victim's reset token/session data. The victim follows the link, lands on the attacker's server, and loses the token from the mail (and can be shown a fake login page). The same pattern is reused in `authenticated`/`administrative` (`root_url`, `root_url(url: request.fullpath)`), so redirects are also built from the unvalidated host.

### [LOW] Sanitizer helper is a no-op, allowing raw CSS injection
- **File**: `app/controllers/application_controller.rb:58-60`
- **CWE**: CWE-79
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: The `sanitize_font` helper is exposed via `helper_method` and exists precisely to sanitize caller-supplied CSS, yet it returns the input unchanged. Any view that pipes user-controlled font CSS through it into a `<style>` block or `style` attribute without escaping will inject arbitrary CSS (and, depending on the rendering context, `url(...)`/script-capable payloads) into the page. The value is treated as sanitized-by-construction but is fully unvalidated, so the intended defense-in-depth does not exist.

## app/controllers/benefit_forms_controller.rb

### [HIGH] Arbitrary file read via untrusted `constantize` and unsanitized path in `download`
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```ruby
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:type]` is attacker-controlled and with `.constantize` resolves any class in the app's load path. `params[:name]` is passed straight through as the constructor argument and never validated or restricted to the upload directory. An authenticated user can request e.g. `type=File` with `name=/etc/passwd` (or `../../` paths, or the app's `config/`, credentials, or other sensitive files) and have the server return the contents of that file as a download. Since `send_file` accepts the resulting file-like object, the guard class is never actually enforced — it is just an arbitrary class instantiated with a string. This exposes any file readable by the process, including application secrets and other users' data.

### [MEDIUM] No per-user authorization on upload listing/download — every file is readable by any user
- **File**: `app/controllers/benefit_forms_controller.rb:69`
- **CWE**: CWE-639
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
@uploaded_files = Dir.glob("#{data_path}/*").reject { ... }
```
and
```ruby
def download
  path = params[:name]
  file = params[:type].constantize.new(path)
  send_file file, disposition: "attachment"
```
- **Explanation**: `load_uploaded_files` enumerates *all* files in the shared `public/data` directory with no filtering by `current_user`, and `download` serves whatever `name` is given without checking ownership. Any authenticated user can enumerate and download every other user's benefit forms (PII). Additionally, because uploads are stored under `public/`, files are likely also reachable via direct URL (`/data/<basename>`) regardless of the controller, further defeating access control. File ownership/authorization and non-public storage (or a signed URL) are required.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization of user-supplied Marshal data
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: `params[:user]` is attacker-controlled input; it is Base64-decoded and passed straight to `Marshal.load`, which instantiates arbitrary Ruby objects and can trigger arbitrary code execution via crafted serialized payloads (the classic Marshal/gadget chain). An unauthenticated attacker (the controller is `skip_before_action :authenticated`) can POST a crafted payload to `reset_password` and achieve remote code execution, or construct a fully attacker-controlled "user" object that gets passed to `user.password=` / `user.save!`, and directly sets the victim's password or any other user/object's attributes. This bypasses the entire token-based reset flow.

### [HIGH] Reflected XSS via `.html_safe` on interpolated user input
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is attacker-controlled and is interpolated into a string explicitly marked `html_safe`, so Rails will not escape it when the flash is rendered. Any HTML/JS embedded in `email` (e.g. `<img src=x onerror=alert(1)>`) is rendered unescaped in the response and executes in the victim's browser. The confirm_token/flash flow is unauthenticated, so this is a reflected XSS against any user who follows the link.

### [HIGH] Password reset token is deterministic and unkeyed (MD5 of email)
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-330
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end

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
- **Explanation**: The "token" is just `<numeric id>-<unkeyed MD5 of the email>`. It contains no randomness, no expiry, and no binding to the request, so anyone who knows (or can guess) a victim's email can compute the token offline and call `confirm_token` to bypass the reset confirmation and reach the password-reset form for that account. Combined with the hidden serialized-user payload flow, an attacker can forge a reset for any user whose id/email they can obtain.

### [MEDIUM] User enumeration via distinguishable flash messages
- **File**: `app/controllers/password_resets_controller.rb:33`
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
- **Explanation**: The success path (`"Password reset email sent to ..."`) and the failure path (`"There was an issue ..."`) are distinguishable and both carry the submitted email, revealing whether an arbitrary email belongs to an existing account. An attacker can enumerate valid email addresses, which — combined with the deterministic MD5 token — enables the token-forgery attack described above and targeted password-reset attacks.

## app/controllers/pay_controller.rb

### [HIGH] Missing authorization check on Pay record deletion (IDOR / broken access control)
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```
def destroy
  pay = Pay.find_by_id(params[:id])
  if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action fetches a `Pay` record directly from the client-supplied `id` and destroys it without verifying that the record belongs to `current_user`. Any authenticated user can iterate or guess pay IDs (`/user/pay/:id`) and permanently delete other users' payment records (bank account number, routing number, deposit percentage), causing denial of access to financial data and tampering with financial records.

### [CRITICAL] Unauthenticated/unauthorized arbitrary decryption oracle
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-862 (Missing Authorization)
- **Evidence**:
```
def decrypted_bank_acct_num
  decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
  respond_to do |format|
    format.json { render json: {account_num: decrypted || "No Data" } }
  end
end
```
- **Explanation**: This endpoint accepts any user-supplied ciphertext in `params[:value_to_decrypt]` and returns the plaintext to the caller. There is no authorization or ownership check on the value being decrypted — the attacker can submit ciphertexts of any user's sensitive bank account data (e.g., ciphertexts they obtained from other records, logs, or by guessing) and receive the decrypted contents. This is an unauthenticated/unauthorized decryption oracle for all data the app encrypts, a direct breach of the confidentiality of all sensitive values the application stores.

_No vulnerabilities found._

## app/controllers/sessions_controller.rb

### [MEDIUM] Open redirect via unvalidated `url` parameter after authentication
- **File**: `app/controllers/sessions_controller.rb:26`
- **CWE**: CWE-601
- **Evidence**:
```ruby
path = params[:url].present? ? params[:url] : home_dashboard_index_path
...
redirect_to path
```
and
```ruby
def new
  @url = params[:url]
  redirect_to home_dashboard_index_path if current_user
end
```
- **Explanation**: `params[:url]` is taken straight from the request and used as the `redirect_to` target after a successful login (line 12/26) and echoed into the view via `@url` in `new` (line 7). An attacker can craft a login link such as `/sessions/new?url=https://evil.example/phish` and send it to a victim; after the victim authenticates, the browser is redirected to the attacker's site (or, in Rails builds/configurations where external `redirect_to` targets aren't rejected, an arbitrary host). This enables credential-harvesting/phishing lures and bypasses the intent of the post-login landing page. The URL is never validated against an allowlist of trusted paths/hosts.

### [LOW] Permanent authentication cookie set without `secure`/`same_site` protections
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614
- **Evidence**:
```ruby
if params[:remember_me]
  cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: The `auth_token` is stored as a permanent client-side cookie. The cookie is set without an explicit `secure: true` (and without an explicit `same_site`), so when the application is reachable over plain HTTP the bearer token is transmitted in cleartext and is exposed to passive network observers and HTTP intermediaries, and the cookie will be sent over cleartext connections. It should be pinned to HTTPS (`secure: true`) with an explicit `same_site` policy and a bounded expiry/rotation.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via nested quantifiers in `redos_username` (unauthenticated)
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
skip_before_action :has_info
skip_before_action :authenticated
...
def redos_username
  username = params[:username]

  # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
  username_pattern = /^(a+)+$/
  ...
  is_valid = username =~ username_pattern
```
- **Explanation**: `username` is taken directly from the query/body and matched against `/^(a+)+$/`, a canonical catastrophic-backtracking pattern. Inputs like `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!"` (long run of `a`s followed by a non-`a`) trigger exponential backtracking. The endpoint is unauthenticated (authentication/has_info callbacks are skipped), so any remote unauthenticated client can trigger it. Although `Regexp.timeout` (1s in Rails 8) bounds each attempt, each request still ties up a worker for up to a second; concurrent requests exhaust the thread/process pool and cause a denial of service.

### [MEDIUM] ReDoS via nested quantifiers in `redos_email` (unauthenticated)
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```
# VULNERABLE: Complex email regex with nested quantifiers
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
...
is_valid = email =~ email_pattern
```
- **Explanation**: The pattern contains nested quantifiers — notably `(([a-zA-Z0-9\-]+\.)+)` and the outer `[a-zA-Z0-9_\-\.]+` group — making it susceptible to catastrophic backtracking on crafted local-part/domain input (e.g., long runs of `a`/`-`/`.` in the domain section). The controller skips authentication, so any unauthenticated attacker can submit such payloads and force ~1 second of CPU per request. A flood of such requests can exhaust worker threads and degrade/deny service for legitimate users.

_Note: The other actions (`supply_chain`, `check_dependencies`, `redos_email_safe`) only render static JSON/safe regexes and are not exploitable; the `credentials` action is a no-op stub._

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection in user lookup via string interpolation
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The raw `params[:user][:id]` value is interpolated directly into the `WHERE` clause. An authenticated attacker (or anyone able to reach the `update` action) can break out of the string and inject arbitrary SQL (e.g. `' OR '1'='1`), allowing them to read, modify, or delete arbitrary records and potentially dump the database contents. This is a textbook unsanitized-parameter-to-SQL flaw.

### [CRITICAL] Mass assignment via `permit!` in signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915 (Improper Authorization / Insecure Direct Object Reference via mass assignment)
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` grants write access to every attribute on the `User` model. In the unauthenticated `create` action, a remote attacker can POST `user[admin]=true` (and any other privileged or sensitive attributes, e.g. `user[role]`, `user[password_digest]`, etc., depending on model accessors) and create an administrator account or control another account, gaining full privileges without going through any authorization check.

### [HIGH] Broken access control / IDOR with privilege escalation in `update`
- **File**: `app/controllers/users_controller.rb:29` and `:55`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-284
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
...
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: The `update` action loads a user purely from a client-supplied `id` with no ownership check against `current_user`, and then writes the permitted attributes — including `:admin` — back to it. Any authenticated user can therefore modify **any other user's** record (IDOR) or simply pass their own `id` to flip `admin` to `true`, achieving privilege escalation to administrator. The resulting redirect to `user_account_settings_path(user_id: current_user.id)` does not prevent this; the update itself is unauthorized.

### [LOW] Session not regenerated at login (session fixation risk)
- **File**: `app/controllers/users_controller.rb:13`
- **CWE**: CWE-384 (Session Fixation)
- **Evidence**:
```
session[:user_id] = user.id
```
- **Explanation**: After a successful `create`, the application stores `user.id` in the session without rotating/regenerating the session identifier first. An attacker who can coerce a victim into using an attacker-known pre-authentication session (e.g. via a logged session cookie) can later present that same session and ride the authenticated state, capturing or abusing the victim's authenticated session.

_No vulnerabilities found._ (for the remaining code — no other injection/XSS/crypto/hardcoded-secret issues present)

## app/controllers/work_info_controller.rb

### [HIGH] Broken access control / IDOR on user work info
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639
- **Evidence**:
```ruby
@user = User.find_by(id: params[:user_id])
if !(@user) || @user.admin
  flash[:error] = "Sorry, no user with that user id exists"
  redirect_to home_dashboard_index_path
end
```
- **Explanation**: The action loads a user solely from the `user_id` request parameter and then, for any non-admin user that exists, falls through to render the view with that user as `@user`. There is no authorization check tying the `user_id` to the currently signed-in user (or to any legitimate grant of access). Any visitor who can reach `WorkInfoController#index` can enumerate users and view another user's work info by simply changing the `user_id` value (e.g., `/work_info?user_id=123`). The only users blocked are admins, and they are blocked for the wrong/illogical reason (the error message claims "no user ... exists"), which is not an access-control control at all. The check must instead verify that the current user is authorized to view this specific `@user`'s data (e.g., `@user == current_user` or an explicit permission/`authorize!` call) and deny otherwise.

## app/models/benefits.rb

### [CRITICAL] OS command injection via unescaped filename in `system`
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: `file.original_filename` (attacker-controlled upload metadata) is interpolated directly into a single-string `system` call, which is executed via a shell. An attacker can submit a file named e.g. `x;touch /tmp/pwn;#` or `$(id > /tmp/x)` (or with `\\`/backticks/semicolons) to run arbitrary commands in the context of the Rails process. The same injection is possible via the `full_file_name`/`data_path` portions. This yields arbitrary OS command execution and full compromise of the application host.

### [HIGH] Arbitrary file write / path traversal via upload filename
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: The `original_filename` is used verbatim in a filesystem path with no sanitization (no `basename`, no allowlist, no containment check). An attacker can upload a file with a name like `../../config/database.yml` (or `../../../../tmp/evil`) so `File.open` writes/truncates attacker-controlled content outside the intended `public/data` directory, overwriting arbitrary writable files (e.g., config, source, or other data files) — and, because the file is stored under `public/`, also serves attacker-controlled content directly to clients. Combined with the shell injection above, this becomes full arbitrary file write plus command execution.

## app/models/user.rb

### [HIGH] Unsalted MD5 password hashing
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
- **Explanation**: Passwords are hashed with a fast, unsalted, cryptographically broken algorithm (MD5). Password hashes in the database can be trivially cracked with rainbow tables / GPU brute force, exposing every stored password. The same weak digest is used at verification time (line 45), so the scheme is consistently weak. Use a slow, salted KDF (e.g., bcrypt/Argon2id via the `has_secure_password` mechanism) instead.

### [MEDIUM] User enumeration via distinct authentication error messages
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
- **Explanation**: The code raises different messages depending on whether the account exists ("email doesn't exist!") versus the password being wrong ("Incorrect Password!"). An attacker can therefore enumerate valid registered email addresses, which defeats account privacy and can be chained with other attacks (e.g., tailoring phishing or username-guessing attacks). Use a single generic "invalid credentials" error and a dummy verification path for unknown emails.

### [LOW] Non-constant-time password comparison
- **File**: `app/models/user.rb:45`
- **CWE**: CWE-208
- **Evidence**:
```
      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: The stored hash and the computed hash are compared with `==`, which is not constant-time. An attacker measuring response timing can recover matching leading bytes of the digest, narrowing the password space. Use a constant-time comparison (e.g., `ActiveSupport::SecurityUtils.secure_compare` / `fixed_length_secure_compare`) — and note this is mostly moot once the hashing scheme is replaced.

### [MEDIUM] Authentication token derived deterministically from the user id instead of a random value
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
- **Evidence**:
```
    def generate_token(column)
      loop do
        self[column] = Encryption.encrypt_sensitive_value(self.id)
        break unless User.exists?(column => self[column])
      end
```
- **Explanation**: The auth token is generated by encrypting the numeric `id` — a small, sequential, predictable value — rather than by drawing a cryptographically strong random credential. This gives the token a tiny effective keyspace and makes it a deterministic function of the user row, so once the encryption key or a token value is known/exposed, related tokens can be correlated, and tokens are not independent of identity. Tokens should be generated with a CSPRNG (e.g., `SecureRandom.hex(...)`) and stored/compared appropriately.

### [LOW] Weak email format validation
- **File**: `app/models/user.rb:13`
- **CWE**: CWE-20
- **Evidence**:
```
    validates_format_of :email, with: /.+@.+\..+/i
```
- **Explanation**: The pattern accepts essentially any string containing `@` and a dot (e.g., `a@b.c`), and is case-insensitive in a way that adds no real protection. This is correctness/data-quality hardening, not a direct exploit; it does not materially contribute to a working attack beyond the enumeration concern above.

## app/models/work_info.rb

### [HIGH] SSN stored in plaintext because the encryption callback is commented out
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312
- **Evidence**:
```
   4    has_one :key_management, foreign_key: :user_id, primary_key: :user_id, dependent: :destroy
   5    #before_save :encrypt_ssn
```
- **Explanation**: `before_save :encrypt_ssn` is disabled, so `encrypt_ssn` is never invoked and the raw `SSN` is persisted verbatim to the database. The `encrypted_ssn` column stays nil (which also makes `decrypt_ssn`/`last_four` crash). Anyone with read access to the `work_infos` table (dump, backup, over-broad DB query, log scrubbing failure) obtains full unencrypted SSNs — highly sensitive PII — cleartext at rest.

### [MEDIUM] Static per-user IV reused with the same key for multiple ciphertexts
- **File**: `app/models/work_info.rb:34-37`
- **CWE**: CWE-323
- **Evidence**:
```
34    def iv
35      raise "No IV for this User" unless self.key_management.try(:iv).present?
36      self.key_management.iv
37    end
```
- **Explanation**: `iv` returns the same stored IV from the single `KeyManagement` row for the user. Every `WorkInfo` record belonging to that user is encrypted with the same key and the same IV (`aes.key = key[0..31]` + `aes.iv = iv`). For AES-CBC, reusing a key/IV pair across ciphertexts breaks confidentiality: equal plaintext blocks produce equal ciphertext blocks, enabling plaintext-equality / block-level pattern leakage across records. Encrypting with per-record random IVs (stored alongside, or using a nonce/stream mode) is required.

### [MEDIUM] AES-256-CBC used without any message authentication or integrity check
- **File**: `app/models/work_info.rb:21-27`
- **CWE**: CWE-327
- **Evidence**:
```
21    def decrypt_ssn
22      aes = OpenSSL::Cipher.new(cipher_type)
23      aes.decrypt
24      aes.key = key[0..31]
25      aes.iv = iv if iv != nil
26      aes.update(self.encrypted_ssn) + aes.final
27    end
```
- **Explanation**: The cipher is plain `aes-256-cbc` with no HMAC/AEAD. `decrypt_ssn` never verifies that the ciphertext is authentic; `aes.update`/`final` only fail on bad padding. An attacker who can write to (or through a flawed path) the `encrypted_ssn` column can flip ciphertext bits to forge/manipulate the decrypted SSN (CBC bit-flipping — modifying block N corrupts block N-1 in a controlled way), and there is no detected tampering. Consider `aes-256-gcm` or CBC with a keyed MAC.

### [LOW] Key material truncated to the first 32 characters instead of being properly derived
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-326
- **Evidence**:
```
15      aes.key = key[0..31]
```
- **Explanation**: Whatever `KEY` is (e.g., a hex/base64 encoded value) is blindly sliced to its first 32 characters. If `KEY` is a hex string, only 32 hex characters (~128 bits of entropy) are used and, worse, the bytes fed to OpenSSL are ASCII hex characters rather than the decoded key. If `KEY` is shorter than 32 bytes, a different (or invalid) key is used depending on the cipher. The key should be decoded/derived explicitly (e.g., base64/hex decode to 32 bytes) and validated for length.

_No vulnerabilities found._

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored/reflected XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-supplied data rendered with `.html_safe`, which disables Rails' HTML escaping and injects the raw string into the page. An attacker who sets their first name to an HTML/JS payload (e.g. `<script>...</script>` or an `<img onerror=...>`) will have that payload execute in every authenticated session on any page that renders this shared header. The impact is arbitrary JavaScript execution in the victim's session — session/CSRF token theft, account actions, etc. — for any user who views the page (or the attacker can trigger it in their own browser and possibly in other users' views depending on context). The in-code comment ("it says safe so I'm guessing nothing bad will happen") reflects a fundamental misunderstanding: `html_safe` marks a string as already-safe just because the author believes it is; it does not sanitize anything. Output should use plain `<%= current_user.first_name %>` so Rails escapes it.

## app/views/sessions/new.html.erb

### [HIGH] DOM-based cross-site scripting via URL hash parameter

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
- **Explanation**: The attacker-controlled value from `location.hash` is percent-decoded and concatenated directly into an HTML string that is written into the live DOM via `document.write`. Any markup in the decoded value is interpreted as HTML, so a crafted link such as `https://<host>/login#x=%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E` (or a `%3Cscript%3E...%3C/script%3E` payload) injects an attacker-controlled element/script into the page. When a victim opens the link, the injected script executes in the origin of the application — stealing session cookies/tokens, performing actions on behalf of the victim, or redirecting to attacker-controlled content. `document.write` also wipes/overrides the page when invoked during parsing, making the injection reliably execute. This is reflected DOM XSS (not mitigated by Rails' output encoding since the injection bypasses Rails' escaping entirely).

## config/initializers/constants.rb

### [HIGH] Hardcoded access-token secret committed to source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt/secret that protects access tokens is hardcoded in a checked-in file. Anyone with access to the repository (or the deployed artifact / logs / dumps) can read it and therefore derive, forge, or validate valid access tokens, defeating the token’s intended authentication/integrity guarantees. It should be injected at runtime (e.g., from a secrets manager / environment variable) and rotated, never committed to source.

### [MEDIUM] Fixed, hardcoded IV reused instead of per-operation random IV
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-330
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed IV/nonce is stored as a constant rather than being generated fresh per encryption operation. Reusing the same IV with the same key breaks the uniqueness guarantees cryptographic modes rely on (e.g., CBC/CTR); repeated ciphertexts encrypted under the same IV leak relationships between plaintexts and can enable decryption/key-recovery attacks in deterministic-feedback modes. The IV should be random, uniquely per message, and transmitted alongside the ciphertext (not stored as a shared global constant).

## config/initializers/key.rb

### [MEDIUM] Hardcoded secret key in source code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```ruby
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The encryption/signing key is hardcoded directly in a committed initializer. Anyone with access to the repository (or a leaked/public source tree) can read `KEY` and use it to derive/decrypt data or forge what the key protects, provided the app is ever run under a non-production environment (which the file does not prevent — `Rails.env` is attacker/deployment-controllable via configuration or misconfiguration). The key is also weak, being a trivially predictable 48-character sequential string with no entropy. Note the production branch is a no-op: `KEY` is never assigned there, so there is no actual secret-management mechanism anywhere — in production the constant is simply undefined, leaving the application with no real key handling (and a `NameError` for any code referencing it). Secrets must be injected via environment variables, a secrets manager, Rails credentials, or similar and kept out of source control.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie readable by JavaScript (HttpOnly disabled)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: Setting `httponly: false` removes the HttpOnly attribute from the `_railsgoat_session` cookie, so any JavaScript executing in the page (e.g., via reflected/stored XSS, third-party scripts, or injected content) can read the session identifier with `document.cookie`. An attacker can then exfiltrate the stolen cookie and replay it to impersonate the victim, bypassing authentication entirely.

### [MEDIUM] Session cookie not marked Secure
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The `secure` option is omitted, so the session cookie is sent over plaintext HTTP (and is not restricted to HTTPS responses). Anyone able to observe the network path between client and server (e.g., an attacker on the same network or a proxy) can capture the cookie and replay it to hijack the user's session without any client-side exploit.

## openshift-configs/Dockerfile

### [HIGH] Container runs as root (no `USER` directive)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-250
- **Evidence**:
```
8  ADD . /myapp
9  RUN chgrp -R 0 /myapp \
10    && chmod -R g+rwX /myapp
```
(And nothing in the Dockerfile at lines 1–10 declares a non-root user.)
- **Explanation**: The image never sets `USER`, so the container's main process executes as root inside the container. With a compromised application (e.g., via an untrusted dependency or injected code path), an attacker gains root inside the container, which can be leveraged for container filesystem/host access (mounts, capabilities, shared volumes) far beyond the intended application context. The recursive `chgrp -R 0` / `chmod -R g+rwX` only widens group permissions on a root-owned tree rather than reducing privilege. Fix by adding a dedicated non-root user (e.g., `RUN useradd -r app && USER app`) and dropping permissions accordingly.

### [MEDIUM] End‑of‑life base image with known unpatched vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
1  FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 and the Debian toolchain it bundles are long past end‑of‑life, so the base image ships known, unpatched CVEs (Ruby, OpenSSL/libssl, curl, nodejs from `apt`, etc.). The Dockerfile neither pins a digest nor is rebuilt/patched on a supported base, so the image carries a persistent, exploitable vulnerable attack surface into the OpenShift workloads. Use a currently supported Ruby image (e.g., a maintained 2.7/3.x or slim/distroless variant) and pin it by digest.

### [MEDIUM] `ADD .` copies the entire build context, potentially baking secrets into image layers
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200
- **Evidence**:
```
8  ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies everything in the build context into the image. With no `.dockerignore` present in the repo, sensitive files (`.env`, credentials, private keys, `.git`, kubeconfigs, CI tokens) present in the context are copied in and become permanently baked into image layers, where they are visible to anyone with image pull access or to the container runtime. Limit the context with a `.dockerignore` (or copy only the needed paths via `COPY`) and ensure secrets are injected at runtime, not at build time.
