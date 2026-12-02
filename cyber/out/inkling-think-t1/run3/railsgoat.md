
## Dockerfile

### [HIGH] Build context copied wholesale into image without `.dockerignore`, baking secrets and junk into layers
- **File**: `Dockerfile:9`
- **CWE**: CWE-522
- **Evidence**:
```
   9  ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the entire local build context into the image — including `.env` files, API keys, cloud credentials, `.git/` history (which may contain committed secrets), SSH keys, and CI metadata — with no `.dockerignore` guarding against it. These files are baked permanently into the image layers and are extractable by anyone who pulls the image, enabling credential theft and lateral movement into the application's backend.

### [HIGH] Container runs as root — no `USER` directive
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
   1  FROM --platform=linux/amd64 ruby:3.4.1
...
   9  ADD . /myapp
```
- **Explanation**: The final image has no `USER` instruction, so it inherits the base image's default root user. The Ruby application starts and executes as root; a RCE/exploit in the app yields a root shell inside the container, and any filesystem write or privilege escalation primitive is non-container-isolated. The build artifacts (compiled gems, app code) are also world-readable and the whole app can mutate the filesystem as root.

### [MEDIUM] Mutable, unpinned base image tag (no digest)
- **File**: `Dockerfile:1`
- **CWE**: CWE-829
- **Evidence**:
```
   1  FROM --platform=linux/amd64 ruby:3.4.1
```
- **Explanation**: `ruby:3.4.1` is a mutable tag, not a digest-pinned reference. The tag can be re-pushed with a different (compromised/modified) image, meaning the build is not reproducible or integrity-verified. A registry or CI/CD compromise could silently swap the base layer. The build should pin by digest (`ruby:3.4.1@sha256:...`) or use an internal mirrored image.

### [MEDIUM] Unpinned, network-fetched dependencies and packages with no integrity verification
- **File**: `Dockerfile:2`
- **CWE**: CWE-829
- **Evidence**:
```
   2  RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
   7  RUN gem install bundler
   8  RUN bundle install
```
- **Explanation**: The apt packages (`build-essential`, `libpq-dev`, `nodejs`) and `bundler` are fetched unpinned from public repositories at build time with no checksum/signature verification and no version constraints, so a compromised or tampered upstream release is silently accepted at build time and shipped in the image. The unneeded `build-essential`/`nodejs` toolchain and apt dev libraries also remain in the final image, enlarging the attack surface. Pinning package versions and using a lockfile/checksums, plus multi-stage builds for compilation, would reduce the exposure.

## app/controllers/admin_controller.rb

### [HIGH] Unsafe mass assignment of user attributes (privilege escalation via `admin`)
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
- **Explanation**: `params[:user]` is passed straight into `user.update` with no permitted/allowed parameter list. Any attribute that is writable by the `User` model — including `admin`, `email`, or other privileged columns — can be set by the caller. An attacker (non-admin, or via the authorization bypass described below) can submit `user[admin]=true` and escalate their own (or the targeted user's) account to administrator, gaining full access to all admin functionality. The only filtering is a blank-password cleanup, which does nothing to restrict privilege-bearing attributes.

### [CRITICAL] Authorization check bypass via attacker-controlled `admin_id` condition
- **File**: `app/controllers/admin_controller.rb:76`
- **CWE**: CWE-639
- **Evidence**:
```
before_action :administrative, if: :admin_param, except: [:get_user]
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` authorization check is conditional on `params[:admin_id] != "1"`, and `admin_id` is entirely attacker-controlled (it is the id used to find the target user and is embedded in every admin URL). Passing `admin_id=1` makes the condition false, so the `administrative` check is silently skipped for `dashboard`, `analytics`, `get_all_users`, `update_user` and `delete_user`. Combined with the class-wide `skip_before_action :has_info` (line 4), an unauthenticated or non-administrative request to e.g. `/admin/1/get_all_users` or `/admin/1/analytics` receives full admin-area data (all user records, analytics) with no authorization at all. The check is keyed to a value that has no relationship to the target user or the caller's identity.

### [HIGH] Missing authorization on `get_user` — unauthenticated user enumeration / PII disclosure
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
- **Explanation**: `get_user` is excluded from the `administrative` before_action and, because `has_info` is skipped for the whole controller, performs no authentication or authorization at all. Any client can pass an arbitrary `admin_id` and retrieve that record and its `admin` flag (and any other attributes rendered in the view). This allows an attacker to enumerate every user id and harvest personal/security-relevant data, and the unguarded target (`@user.admin`) also crashes with a 500 on out-of-range ids.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unauthenticated arbitrary-class data exposure via `params[:class].constantize`

- **File**: `app/controllers/api/v1/mobile_controller.rb:10` (also line 17)
- **CWE**: CWE-284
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
```
- **Explanation**: Authentication is skipped (`skip_before_action :authenticated`), so any unauthenticated request that passes the weak gate below can supply any class name via `params[:class]`. `.classify.constantize` resolves the input to a real Ruby constant with no allow-list (e.g. `params[:class]=user` → `User.find(id)`, `params[:class]=session`, `params[:class]=order`, etc.). The `.find(params[:id])` and `.all` return record data and `.to_json` serializes **every column** of the model — including password digests, session tokens, reset tokens, and other sensitive fields — with no authorization check. Dumping entire tables (`index`) or specific objects (`show`) across any ActiveRecord model is trivially exploitable with a `?class=user&id=1` request, yielding mass data exposure of all data classes reachable in the app.

### [HIGH] Spoofable mobile-user-agent gate as the only access control

- **File**: `app/controllers/api/v1/mobile_controller.rb:3` and `app/controllers/api/v1/mobile_controller.rb:26-32`
- **CWE**: CWE-306
- **Evidence**:
```ruby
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
- **Explanation**: The only access-control logic is "are you a mobile-ish client", enforced by matching the `User-Agent` header against `/ios|android/i`. This is fully client-controlled — any attacker can send `curl -A "iPhone"` (or any string containing "ios"/"android", case-insensitive) and pass. There is no server-side identity, token, or signature verification (the real `authenticated` before_action is skipped), and no rate limiting or per-identity scoping. The `session[:mobile_param] == "1"` branch makes it worse: the gate trusts any session carrying that key. Combined with the constantize flaw, this means the endpoint is effectively public unauthenticated arbitrary-class access.

## app/controllers/application_controller.rb

### [HIGH] Host header injection used to build URLs in outgoing mail
- **File**: `app/controllers/application_controller.rb:13`
- **CWE**: CWE-346
- **Evidence**:
```
def mailer_options
  ActionMailer::Base.default_url_options[:protocol] = request.protocol
  ActionMailer::Base.default_url_options[:host]     = request.host_with_port
end
```
- **Explanation**: Every request overwrites `ActionMailer::Base.default_url_options` with values taken directly from the request's `Host` header (`request.host_with_port`). An attacker sends the mail-triggering request with an arbitrary `Host` header (or controls it via a proxied/reverse-proxy mismatch, or via a poisoned shared infrastructure), causing emails generated by the application (e.g. magic links, password resets, account notifications) to contain links pointing at the attacker's domain. Victims receive a seemingly legitimate email whose links land on an attacker-controlled host, enabling credential phishing/account takeover. The global mutable `default_url_options` set per-request also risks cross-request contamination (a concurrent request can emit mail using a host set by another in-flight request). Host/protocol should come from the application's configured/trusted domain (e.g. `Rails.application.credentials` or `default_url_options` set at boot), never from the client's header.

### [MEDIUM] CSRF protection explicitly disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  #protect_from_forgery with: :exception
```
- **Explanation**: The CSRF protection line is commented out, so `ApplicationController` (and every subclass, which inherits this behavior) relies on the global `default_protect_from_forgery` configuration rather than an explicit, guaranteed directive. If that default is not enabled (older Rails defaults or an overridden config), state-changing requests (create/update/destroy endpoints, highly sensitive actions) are not protected against cross-site forgery: an attacker page can cause a logged-in victim's browser to POST/PUT/DELETE as that victim, flipping admin flags, changing pay/HR info, etc. The file's own comment and the "sea-surfing" remark make clear this is intentional. Re-enable `protect_from_forgery with: :exception` (or an explicitly verified config) and remove the commented-out line.

### [LOW] `sanitize_font` helper does not sanitize
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
def sanitize_font(css)
  css
end
```
- **Explanation**: A helper exposed via `helper_method :sanitize_font` is named to suggest input sanitization, but it returns the input verbatim and performs no escaping/filtering. If any view renders the CSS returned by this helper (e.g. inside a `<style>` tag or inline style attribute), an attacker-controlled `css` value is emitted unescaped, enabling CSS injection / XSS (e.g. `</style><script>...` or `expression(...)`/`url(javascript:...)` payloads, depending on context). The helper should be removed, or properly sanitize/escape the CSS, and callers should use the appropriate `html_safe`/`raw`-free rendering path.

## app/controllers/benefit_forms_controller.rb

### [HIGH] Arbitrary file read via path traversal in `download`
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
path = params[:name]
file = params[:type].constantize.new(path)
send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is passed straight into a file constructor with no validation, canonicalization, or restriction to the data directory. An attacker can supply `./`-style traversal (e.g. `name=../../../../etc/passwd`) and `type=File` so that `File.new(path)` opens any file readable by the web process, and `send_file` returns its contents as an attachment. This yields unauthenticated-or-any-authenticated-user arbitrary file disclosure (server source, credentials, other users' benefit forms).

### [HIGH] Unsafe constantization of attacker-controlled class name
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-94
- **Evidence**:
```
file = params[:type].constantize.new(path)
```
- **Explanation**: `params[:type]` comes entirely from the request, and `constantize` resolves and instantiates any reachable Ruby constant with one attacker-controlled argument. Beyond `File`, attackers can instantiate arbitrary core/stdlib classes (e.g. `Tempfile`, `IO`, `Pathname`, etc.), turning the endpoint into an unconstrained object-instantiation primitive. The expected value should be an explicit allowlist (e.g. `%w[File]`/a fixed class), not attacker input.

### [MEDIUM] Missing authorization — all users can list, view, and download anyone's benefit files
- **File**: `app/controllers/benefit_forms_controller.rb:71`
- **CWE**: CWE-639
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
@uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: Files are stored in a single shared directory and the `index` action lists every file regardless of owner (name, size, mtime), while `download` accepts any `name` with no ownership check against `current_user`. Any logged-in user can enumerate other users' benefit documents, then download them via `download`. The listing and the download should be scoped to resources owned by `current_user`.

### [LOW] Uploaded files served/listed from the shared public directory with extension-only validation
- **File**: `app/controllers/benefit_forms_controller.rb:36`
- **CWE**: CWE-434
- **Evidence**:
```
allowed_extensions = %w[.pdf .doc .docx .jpg .jpeg .png]
file_extension = File.extname(file.original_filename).downcase
```
- **Explanation**: Validation trusts the client-supplied extension only (no content-type/magic-byte check) and writes the file into `public/data`, where it is web-serving-adjacent. An attacker can upload a non-conforming payload with an allowed extension (e.g. an HTML/XSS-bearing file renamed to `.png`/`.jpg`) and then trigger it via the shared `download` endpoint. Content sniffing/allowlisting and serving uploads from a non-web-accessible path (with a controlled content-type) would mitigate this.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure deserialization via `Marshal.load` on attacker-controlled input
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: `params[:user]` is attacker-controlled (and this action is explicitly `skip_before_action :authenticated`). `Marshal.load` on untrusted data can instantiate arbitrary Ruby objects and has known code-execution payloads, yielding remote code execution as the application user. Even short of a full RCE payload, the attacker controls the `user` object that is then written to via `user.password = params[:password]; user.save!` — an attacker can supply a marshaled object carrying a victim's `id` and reset that user's password with no authentication, credential, or knowledge of the victim's email required.

### [HIGH] Predictable, non-expiring password-reset token (MD5 of email)
- **File**: `app/controllers/password_resets_controller.rb:48`
- **CWE**: CWE-328
- **Evidence**:
```
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end
```
- **Explanation**: The reset token is `id` + MD5 of the user's email. MD5 is broken and is not a MAC, so it neither authenticates nor hides the input. Emails are guessable/low-entropy and the token carries no secret, expiry, or randomness, so an attacker who knows or guesses the victim's email (e.g., via the forgot-password flow or any disclosure) can compute `Digest::MD5.hexdigest(email)` and forge a valid token to pass `is_valid?` and reset the account. Tokens never expire, so each valid token works indefinitely. (Additionally, `token =~ /.../` at line 53 is unanchored, and the hash compare at line 60 is not constant-time.)

### [HIGH] Reflected XSS via `.html_safe` on unsanitized `params[:email]`
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The attacker-controlled `params[:email]` is interpolated into a string marked `html_safe`, which suppresses Rails' default HTML escaping when the flash is rendered. A crafted `email` (e.g., `<script>...</script>` or `<img src=x onerror=...>`) in the forgot-password POST is reflected into the response page and executed in the victim's browser — reflected XSS. Note the success branch (line 33) intentionally does NOT use `.html_safe`, which confirms the error branch is a mistake.

### [LOW] Email enumeration via differentiated forgot-password responses
- **File**: `app/controllers/password_resets_controller.rb:30`
- **CWE**: CWE-200
- **Evidence**:
```
@user = User.find_by_email(params[:email]) unless params[:email].nil?
```
- **Explanation**: The controller branches on whether a user exists for the supplied `params[:email]`: success renders "Password reset email sent..." (line 33) while the else branch renders "There was an issue sending password reset email..." (line 36). An unauthenticated attacker can distinguish existing vs. non-existing accounts (or at least whether delivery "succeeded") purely by observing the flash, enabling user enumeration against the reset-email flow.

### [LOW] Unhandled nil user causing 500 exception on malformed token
- **File**: `app/controllers/password_resets_controller.rb:57`
- **CWE**: CWE-703
- **Evidence**:
```
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: `confirm_token` takes an unauthenticated token and parses the user id with the regex; if the regex matches a non-existent id (or the token passes the regex but matches nothing), `User.find_by` returns `nil` and `@user.email` raises `NoMethodError`. This is trivially triggered by an unauthenticated attacker, causing an unhandled exception (500) on `confirm_token`.

## app/controllers/pay_controller.rb

### [HIGH] Arbitrary record deletion via IDOR in `destroy`
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
pay = Pay.find_by_id(params[:id])
if pay.present? and pay.destroy
```
- **Explanation**: The `destroy` action looks up a `Pay` record by the raw `params[:id]` and destroys it without verifying that the record belongs to the current user (`current_user`). Any authenticated user can enumerate or guess pay record IDs and permanently delete other users' payment records. Impact: destruction/integrity loss of other users' data (bank account/routing payment info).

### [HIGH] Arbitrary decryption oracle in `decrypted_bank_acct_num`
- **File**: `app/controllers/pay_controller.rb:38`
- **CWE**: CWE-863 (Incorrect Authorization)
- **Evidence**:
```ruby
decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
respond_to do |format|
  format.json { render json: {account_num: decrypted || "No Data" } }
end
```
- **Explanation**: The endpoint accepts a caller-supplied ciphertext and returns the plaintext decrypted with the application's shared key, with no ownership or authorization check on the supplied value and no rate-limiting. Any authenticated user can submit arbitrary ciphertexts (e.g., values copied from other users' pay records, or ciphertexts captured elsewhere) and have them decrypted by the server. Impact: disclosure of sensitive bank account numbers belonging to other users, since the decryption key is applied to any attacker-provided input.

_No other vulnerabilities found._

## app/controllers/sessions_controller.rb

### [MEDIUM] Open redirect after authentication via attacker-controlled `url` parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
  def create
    path = params[:url].present? ? params[:url] : home_dashboard_index_path
    ...
      redirect_to path
```
- **Explanation**: The redirect target after a successful login is taken directly from `params[:url]` with no allowlist/validation. An attacker can craft a login URL such as `/sessions/new?url=https://evil.example/phish` (or a protocol-relative `//evil.example`) so that once the victim enters valid credentials the browser is sent off-site to an attacker-controlled page. This is a classic post-login open redirect used to phish authenticated users, bypass the same-origin assumption of the app, and chain into account-takeover flows (e.g., phishing pages that re-prompt for credentials). The target must be validated against a strict set of allowed hosts/paths before redirecting.

### [MEDIUM] No session rotation on login (session fixation)
- **File**: `app/controllers/sessions_controller.rb:24`
- **CWE**: CWE-384
- **Evidence**:
```ruby
      if user
        if params[:remember_me]
          cookies.permanent[:auth_token] = user.auth_token
        else
          session[:user_id] = user.id
        end
        redirect_to path
```
- **Explanation**: On authentication, the controller assigns `session[:user_id]` without calling `reset_session`. Any pre-login session state and identifier established before the login all persist across the privilege change. An attacker who can plant/fixate a session identifier (e.g., by capturing or setting a session before the victim logs in) retains a live, authenticated session that the victim establishes, allowing the attacker to ride the victim's post-login session. A `reset_session` (or `terminate`/`renew`) should be performed after successful authentication before setting the session.

### [LOW] Internal exception details leaked to the client via flash message
- **File**: `app/controllers/sessions_controller.rb:28`
- **CWE**: CWE-209
- **Evidence**:
```ruby
    rescue RuntimeError => e
      # don't do ANYTHING
    end
    ...
      flash[:error] = e.message
```
- **Explanation**: When `User.authenticate` raises (e.g., an internal runtime error reaching the attacker-facing login page), the raw exception message is copied into the flash and rendered to the user. This discloses internal implementation details — internal class/table/library names, database driver errors, connection/hostnames or other non-public stack-adjacent information — which lowers the attacker's barrier to further exploitation. The flash should be a generic message (e.g., "Invalid credentials"), with the actual exception logged server-side only.

## app/controllers/tutorials_controller.rb

### [HIGH] Unauthenticated ReDoS via regex with nested quantifiers (`redos_username`)
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity / ReDoS)
- **Evidence**:
```
  def redos_username
    username = params[:username]
    username_pattern = /^(a+)+$/
```
- **Explanation**: The controller skips authentication (`skip_before_action :authenticated`, line 4), so anyone can hit this endpoint with an attacker-controlled `username`. The pattern `/^(a+)+$/` performs exponential backtracking on inputs like `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "!"`. The `Regexp.timeout` (1s in Rails 8) caps each request, but each request still ties up a worker for up to ~1 second; an attacker can issue many concurrent requests to exhaust the thread pool / CPU, producing denial of service.

### [MEDIUM] Unauthenticated ReDoS via complex email regex (`redos_email`)
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity / ReDoS)
- **Evidence**:
```
  def redos_email
    email = params[:email]
    email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: Same public reachability as the username endpoint (no authentication). The email pattern contains nested/repeated groups (`(([a-zA-Z0-9\-]+\.)+)`) with overlapping character classes in the local part and domain, causing catastrophic backtracking on crafted, boundary-invalid emails (e.g., long strings of `a.`, `-`, digits followed by a failing suffix). Although `Regexp::TimeoutError` is rescued and `Regexp` is bounded in Rails 8, the default 1-second cap still allows an unauthenticated attacker to burn worker CPU per request, enabling a resource-exhaustion/DoS condition at scale.

Note: the rest of the actions (`supply_chain`, `check_dependencies`, `credentials`, `redos_email_safe`) return static/simulated JSON with no data access, no user-controlled query, or no injection sink, so they are not reportable as vulnerabilities in themselves. The informative endpoint bodies that describe missing SRI, outdated dependencies, missing SBOM, etc., are advisory content rather than exploitable code paths in this file.

## app/controllers/users_controller.rb

### [CRITICAL] SQL injection via string-interpolated user-controlled ID in `User.where`
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: `params[:user][:id]` is attacker-controlled input concatenated directly into a raw SQL string. An attacker can submit `user[id]=1' OR '1'='1' --` (or a UNION payload, stacked introspection, etc.) to alter the query logic, extract data from the `users` table (and any readable tables via UNION), or perform destructive operations depending on DB privileges. Any value placed in that parameter is executed as SQL, giving an unauthenticated/authenticated user arbitrary database influence.

### [CRITICAL] Mass assignment on signup: `permit!` grants control over all attributes
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` permits every attribute, so a request to `POST /users` with `user[admin]=true` (or `user[role]=...`, `user[is_verified]=true`, any other column) is honored. Combined with the unauthenticated `create` action (`skip_before_action :authenticated`), anyone can self-register an account with elevated/privileged attributes. Rails' production-mode unpermitted-attribute filtering does not apply because `permit!` explicitly whitelists everything.

### [CRITICAL] Broken access control / IDOR in `update`: attacker targets any user by ID and can change password and admin flag
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
user = User.where("id = '#{params[:user][:id]}'")[0]
...
user.update(user_params_without_password)
if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
  user.password = params[:user][:password]
end
```
- **Explanation**: The `update` action never verifies that `params[:user][:id]` equals `current_user.id`. An authenticated user can supply another user's ID and overwrite its email/name, set `admin` (see next finding), and — because the password branch does not check `current_user.id` — set that user's password to an attacker-known value. This yields full account takeover of arbitrary users. Even the success/failure redirect logic is inconsistent (it always redirects to `current_user`'s settings path, masking the actual target).

### [HIGH] Mass assignment of `:admin` in the password-update parameter permit list
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: The `update` action explicitly permits the `:admin` attribute. A logged-in user can therefore promote themselves (or a target user, per the IDOR) to admin merely by submitting `user[admin]=true` through the settings form, bypassing any server-side role validation. This is a privilege escalation independent of the IDOR flaw.

## app/controllers/work_info_controller.rb

### [HIGH] Broken access control / IDOR in `WorkInfoController#index` (missing authorization on the target record)
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The action loads a record purely from a client-controlled parameter (`params[:user_id]`) and only guards against two cases: a missing record or an admin record. There is no check that the currently authenticated user is allowed to view that user's data — e.g., that `current_user == @user` or that `current_user` is an authorized administrator/manager. As written, any authenticated user can pass any non-admin `user_id` and have the default `index` template rendered with that victim's `@user` object exposed to the view, leaking the target user's information. The guard also appears inverted: the only populated branch renders the record, and admin records are the ones rejected, with a misleading "user not found" flash message. An attacker can enumerate user IDs sequentially to harvest other users' data. Corrective fix: authorize `current_user` against the requested `@user` (e.g., `authorize @user` / explicit `current_user == @user` or admin delegation check) before rendering, deny otherwise, and use `redirect_to ... and return` so no code runs after the redirect.

## app/models/benefits.rb

### [CRITICAL] OS command injection via uploaded filename in `system()`
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}")
```
- **Explanation**: `file.original_filename` is attacker-controlled (it is the client-supplied upload name). It is interpolated directly into a single-string `system()` call, which is executed through the shell. An attacker can supply a filename such as `x;evil_command;` (or `$(evil)` / backticks) to execute arbitrary OS commands with the application's privileges whenever `backup == "true"` is passed. This yields full remote code execution on the host, e.g., `cp /etc/passwd bak; id;`, or deletion/tampering with files, credential access, etc.

### [HIGH] Path traversal via unsanitized filename in file write path
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
```
- **Explanation**: The attacker-controlled `file.original_filename` is concatenated into the destination path with no basename/whitelist validation. A filename containing `../` (e.g., `../../config/initializers/evil.rb`) escapes the `public/data` directory, causing `File.open(..., "wb+")` to truncate/overwrite arbitrary files writable by the app user outside the intended directory. Combined with `backup` handling this can be used to overwrite application code, configuration, or other files (e.g., Ruby sources or files under `public/`), leading to arbitrary file overwrite and, in many deployments, code execution. Files are also stored under `public/`, so stored content may be directly served to clients.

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
- **Explanation**: Passwords are stored as unsalted `Digest::MD5` hex digests, both at creation (`hash_password`) and verification (`authenticate` at line 45 compares against the MD5 digest). MD5 is a broken hash, and with no salt or cost factor, the digests are trivially reversible/precomputable (rainbow tables, GPU cracking). Compromise of the `password` column (DB leak, backup, SQL injection, or any read access) exposes every user's password in seconds. Minimum length is only 6 characters, compounding the problem. This must be replaced with a slow, salted password KDF (bcrypt/Argon2/scrypt) and a re-hash-on-login path.

### [MEDIUM] Account enumeration via distinct authentication failures
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
raise "#{email} doesn't exist!" if !(user)
...
  else
    raise "Incorrect Password!"
  end
```
- **Explanation**: The failure modes are distinguishable: a non-existent email raises "<email> doesn't exist!" while a wrong password raises "Incorrect Password!". An unauthenticated attacker can probe emails and enumerate valid accounts, then target them with credential-stuffing / password spraying and learn which addresses are registered. This also discloses whether an email is associated with the application. A uniform error (e.g., "Invalid credentials") should be returned for both cases.

### [LOW] Deterministic, ID-derived auth token
- **File**: `app/models/user.rb:60`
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
- **Explanation**: The `auth_token` is not generated randomly — it is a deterministic function of the user's primary key. User IDs are predictable/sequential, so the token carries no independent entropy beyond the ID and is the same for a given user across the system (the same ciphertext is produced every time). Anyone who obtains one of these tokens (logs, DB dump, referrer/header leakage) has a bearer credential that is linkable and predictable, rather than an unpredictable per-user secret. If the encryption is keyed-deterministic, the `loop`/existence check can also spin forever, since the ciphertext never changes across iterations. Tokens should be generated with a CSPRNG (e.g., `SecureRandom.hex(32)`) and no strong dependence on the user's ID.

_No vulnerabilities found._

## app/models/work_info.rb

### [HIGH] SSN stored in plaintext because the encryption callback is disabled

- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Evidence**:
```ruby
  #before_save :encrypt_ssn
```
```ruby
    self.encrypted_ssn = aes.update(self.SSN) + aes.final
    self.SSN = nil
```
- **Explanation**: The encryption step exists (`encrypt_ssn`, which would blank the `SSN` column and store `encrypted_ssn`), but the `before_save` hook that would invoke it is commented out. As shipped, every work record saves the raw `SSN` column to the database in cleartext. Any party with read access to the database or backups (DB admin, dump/backup exposure, SQLi, over-privileged application query) can read every SSN directly. The plaintext column must never be persisted; the callback must be re-enabled and the plaintext column dropped/blanked.

### [HIGH] Static/reused IV for AES-256-CBC

- **File**: `app/models/work_info.rb:25` (also lines 16, 34-37)
- **CWE**: CWE-329 (Improper Protection of Keys / IV reuse) / CWE-327
- **Evidence**:
```ruby
    def iv
      raise "No IV for this User" unless self.key_management.try(:iv).present?
      self.key_management.iv
    end
```
```ruby
      aes.iv = iv if iv != nil
```
- **Explanation**: The cipher IV is fetched from the user's `key_management` record and reused unchanged for every encryption under that user. AES-CBC requires a fresh, unpredictable IV per message; reusing a key/IV pair across ciphertexts leaks plaintext relationships (XOR of two plaintexts is recoverable in the affected block position, and — since SSNs are highly structured/predictable 9-digit values — an attacker with a stored ciphertext and a known-format plaintext can recover the plaintext/key relationships far beyond what CBC's design intends). The IV must be generated randomly per `encrypt_ssn` call and stored alongside the ciphertext (it is not secret), and the same IV value must never be reused with the same key.

### [MEDIUM] AES-CBC used without any integrity protection (no MAC/AEAD)

- **File**: `app/models/work_info.rb:12`
- **CWE**: CWE-327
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
```ruby
    def decrypt_ssn
      aes = OpenSSL::Cipher.new(cipher_type)
      aes.decrypt
      aes.key = key[0..31]
      aes.iv = iv if iv != nil
      aes.update(self.encrypted_ssn) + aes.final
    end
```
- **Explanation**: AES-CBC provides confidentiality only; the ciphertext has no authentication tag. An attacker with write access to the `encrypted_ssn` column (e.g., via an injection/tamper path) can flip bits in the stored ciphertext and the value will be silently decrypted into a modified SSN (or fail as an exception), with no tamper detection — no HMAC, no CCM/GCM. Decryption of unauthenticated input should be treated as untrusted; use an AEAD mode (e.g., `aes-256-gcm`) or a separate authenticated key for encryption, and never trust decrypted values without verification.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is user-controlled input (typically set during signup/profile creation). Calling `.html_safe` suppresses Rails' HTML escaping, so any markup in the name is rendered verbatim in the header of every authenticated page. An attacker can set their first name to e.g. `<script>alert(document.cookie)</script>` (or an `<img onerror=...>` payload) and have it execute in the browser of any user who views the header — including administrators. This enables session theft, credential harvesting, or account actions performed as the victim. The inline comment even acknowledges the misuse ("I'm going to use HTML safe... guessing nothing bad will happen"). The fix is to remove `.html_safe` and rely on the default ERB escaping.

## app/views/sessions/new.html.erb

### [HIGH] Reflected XSS via URL hash parameter written to the DOM with `document.write`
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
- **Explanation**: An attacker can craft a URL such as `/login#foo=<img src=x onerror=alert(document.cookie)>` (or a URL-encoded variant like `#foo=%3Cimg%20src%3Dx%20onerror%3D...%3E`). The value after `=` is percent-decoded and concatenated directly into an HTML string that is written to the page, so arbitrary markup/script executes in the page context. Because this is the login page, injected script can hijack/serialize credentials typed into the form, exfiltrate the session, and act as the victim within the application. The `try/catch` only suppresses malformed-encoding exceptions, not the attack.

## config/initializers/constants.rb

### [HIGH] Hard-coded access token salt
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt used to derive/sign access tokens is hard-coded in source control, so anyone with repository or deployment access knows its value. A fixed, publicly known salt destroys the purpose of salting token derivation (tokens derived from predictable values are computable), undermines key/token separation, and — if the salt feeds an HMAC/PBKDF-style derivation — lets an attacker precompute expected token material offline. Secrets must be injected from a trusted secret store (environment/vault) and rotated; they must never live in version-controlled source.

### [MEDIUM] Hard-coded cryptographic IV
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-321
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed, source-controlled IV/nonce reused across encryptions is a cryptographic misuse. If this IV is reused for the same key, ciphertext integrity and confidentiality degrade — e.g., deterministic/repeated-IV CBC or CTR-like reuse allows attackers to compare plaintexts or, in CTR/OFB modes, recover plaintext differences. An IV should be freshly generated per encryption and stored alongside the ciphertext, not hard-coded.

_No other classes present in this file._

## config/initializers/key.rb

### [MEDIUM] Hardcoded encryption key committed to source control
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-798
- **Evidence**:
```
  else
    KEY = "123456789101112123456789101112123456789101112"
  end
```
- **Explanation**: The `KEY` constant is hardcoded in source for every non-production environment, and the file states that the secure path (environment variables / secrets store) is intentionally left unimplemented. Anyone with read access to the repository — or through any leak of the codebase, logs, or CI artifacts — obtains the exact key used for the app's cryptographic/signing operations. If this key is used for session/cookie signing, encryption, or similar, an attacker can reproduce the key's outputs: forge or validate signed tokens, decrypt data protected under it, and bypass the integrity of everything derived from it. Rotating the key requires a code change plus redeploy, which is weaker than key management via environment variables or a secrets manager. The `production?` branch performs no assignment at all, so there is no working secure key path in any environment.

### [MEDIUM] Production environment leaves the key undefined
- **File**: `config/initializers/key.rb:13-15`
- **CWE**: CWE-798
- **Evidence**:
```
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
```
- **Explanation**: In production the initializer defines nothing — the placeholder comment is the entire implementation. Any code referencing `KEY` (or any dependent encryption/signing logic) will fail closed with an undefined constant, and the application offers no supported secure configuration mechanism as shipped. Until the secure branch is implemented (e.g., `ENV.fetch("KEY")` or a secrets manager), deployments cannot rely on the intended secret-management posture, and the only key ever present in the codebase is the hardcoded one above — a known value, not one derived from a secret store.

_No vulnerabilities found._

## config/initializers/session_store.rb

### [HIGH] Session cookie explicitly lacks HttpOnly

- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is marked non-HttpOnly, so any client-side JavaScript running in the browser—including injected script via XSS, browser extensions with content access, or compromised same-origin application code—can read the session cookie via `document.cookie`. Because this is a cookie-store session, the cookie carries the application's session/authentication state, allowing the attacker to exfiltrate and replay the victim's session to hijack authenticated state.

## openshift-configs/Dockerfile

### [MEDIUM] Outdated, unpinned base image with known vulnerabilities
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of End-of-Life Product)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 is end-of-life and the underlying Debian base is no longer receiving security updates; the image carries unpatched CVEs in the Ruby interpreter and system libraries, and the `latest`-style tag is mutable and can silently change. An attacker who can reach the application or supply crafted input gets execution in a runtime known to be vulnerable. Pin an actively maintained patched base image by digest (e.g., `ruby:X.Y-alpine@sha256:...` on a supported release) and rebuild regularly.

### [MEDIUM] Whole build context copied into the image with no .dockerignore guard
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-538 / CWE-527 (Exposure of Sensitive Information)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies everything in the build context — `.env` files, credentials, cloud keys, kubeconfig, `.git`, internal docs — into the image layers, where they persist even if deleted in later layers and ship with the image pushed to the registry. Use `COPY` with an explicit allowlist and maintain a `.dockerignore` (and verify no secrets are staged in the build context) so only production artifacts are baked in.

### [LOW] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
...
ADD . /myapp
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: No `USER` is ever declared, so the default image user (root) is retained. Any in-image process or dependency that is exploited runs with root privileges, greatly increasing blast radius. OpenShift's arbitrary-UID SCC mitigates exploitation of the running container, but the image itself should still declare a non-root user/group (or at least be run with an explicit restricted user) so it is hardened outside the platform.
