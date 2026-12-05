//! Extended signatures: provider API keys, framework pitfalls common in AI-generated apps
//! (Next.js, Supabase, Stripe, FastAPI, Django, Laravel, Rails) and infrastructure-as-code
//! (Terraform, Kubernetes, GitHub Actions).

use super::Category::*;
use super::Lang::*;
use super::Severity::*;
use super::{rule, Lang, Rule, Severity};

const ANY: &[Lang] = &[];
const JS: &[Lang] = &[Js];
const PY: &[Lang] = &[Py];
const PHP_TPL: &[Lang] = &[Php, Template];
const RB: &[Lang] = &[Ruby];
const JS_PY: &[Lang] = &[Js, Py];
const CFG: &[Lang] = &[Config];
const SQLF: &[Lang] = &[Sql];
const FB: &[Lang] = &[Rules, Config];
const CODE_CFG: &[Lang] = &[Js, Py, Php, Java, Go, Ruby, CSharp, Config];

const KEY_DESC: &str = "A live credential for this service is hardcoded. Anyone who can see the code, the git history or the shipped JavaScript bundle can use it on your account and run up charges or read your data.";
const KEY_FIX: &str = "Revoke/rotate the key in the provider's dashboard now, then load it from an environment variable that is only available on the server.";
const KEY_EX: &str = "const apiKey = process.env.SERVICE_API_KEY; // set in your host's env settings, never in code";

fn key(id: &'static str, title: &'static str, env: &'static str, sev: Severity, re: &str) -> Rule {
    rule(id, Secrets, sev, "CWE-798", ANY, title, re).secret(Some(env)).d(KEY_DESC, KEY_FIX, KEY_EX)
}

pub fn rules() -> Vec<Rule> {
    vec![
        // ───────── Provider API keys ─────────
        key("secret-resend", "Resend API key exposed", "RESEND_API_KEY", Critical, r"\b(?P<v>re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,})\b"),
        key("secret-openrouter", "OpenRouter API key exposed", "OPENROUTER_API_KEY", Critical, r"\b(?P<v>sk-or-v1-[a-f0-9]{64})\b"),
        key("secret-xai", "xAI (Grok) API key exposed", "XAI_API_KEY", Critical, r"\b(?P<v>xai-[A-Za-z0-9]{50,})\b"),
        key("secret-perplexity", "Perplexity API key exposed", "PERPLEXITY_API_KEY", Critical, r"\b(?P<v>pplx-[A-Za-z0-9]{40,})\b"),
        key("secret-pinecone", "Pinecone API key exposed", "PINECONE_API_KEY", High, r"\b(?P<v>pcsk_[A-Za-z0-9_]{40,})\b"),
        key("secret-netlify", "Netlify access token exposed", "NETLIFY_AUTH_TOKEN", Critical, r"\b(?P<v>nfp_[A-Za-z0-9]{36,})\b"),
        key("secret-flyio", "Fly.io token exposed", "FLY_API_TOKEN", Critical, r"\b(?P<v>fo1_[A-Za-z0-9_-]{40,})\b"),
        key("secret-render", "Render API key exposed", "RENDER_API_KEY", Critical, r"\b(?P<v>rnd_[A-Za-z0-9]{28,})\b"),
        key("secret-digitalocean", "DigitalOcean token exposed", "DIGITALOCEAN_TOKEN", Critical, r"\b(?P<v>do[opr]_v1_[a-f0-9]{64})\b"),
        key("secret-heroku", "Heroku API key exposed", "HEROKU_API_KEY", Critical, r"\b(?P<v>HRKU-[A-Za-z0-9_-]{60,})\b"),
        key("secret-shopify", "Shopify access token exposed", "SHOPIFY_ACCESS_TOKEN", Critical, r"\b(?P<v>shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})\b"),
        key("secret-square", "Square access token exposed", "SQUARE_ACCESS_TOKEN", Critical, r"\b(?P<v>(?:EAAA[A-Za-z0-9_-]{60}|sq0csp-[A-Za-z0-9_-]{43}))\b"),
        key("secret-razorpay", "Razorpay live key exposed", "RAZORPAY_KEY_ID", High, r"\b(?P<v>rzp_live_[A-Za-z0-9]{14,})\b"),
        key("secret-flutterwave", "Flutterwave secret key exposed", "FLW_SECRET_KEY", Critical, r"\b(?P<v>FLWSECK-[a-f0-9]{32}-X)\b"),
        key("secret-paddle", "Paddle live API key exposed", "PADDLE_API_KEY", Critical, r"\b(?P<v>pdl_live_apikey_[A-Za-z0-9_]{20,})\b"),
        key("secret-stripe-test", "Stripe test secret key in code", "STRIPE_SECRET_KEY", Medium, r"\b(?P<v>sk_test_[0-9a-zA-Z]{20,})\b"),
        key("secret-stripe-webhook", "Stripe webhook signing secret exposed", "STRIPE_WEBHOOK_SECRET", High, r"\b(?P<v>whsec_[A-Za-z0-9]{24,})\b"),
        key("secret-gitlab", "GitLab token exposed", "GITLAB_TOKEN", Critical, r"\b(?P<v>glpat-[A-Za-z0-9_-]{20,})\b"),
        key("secret-github-fine-grained", "GitHub fine-grained token exposed", "GITHUB_TOKEN", Critical, r"\b(?P<v>github_pat_[A-Za-z0-9_]{60,})\b"),
        key("secret-slack-app", "Slack app-level token exposed", "SLACK_APP_TOKEN", High, r"\b(?P<v>xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{40,})\b"),
        key("secret-discord-bot", "Discord bot token exposed", "DISCORD_BOT_TOKEN", High, r"\b(?P<v>[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"),
        key("secret-linear", "Linear API key exposed", "LINEAR_API_KEY", High, r"\b(?P<v>lin_api_[A-Za-z0-9]{40})\b"),
        key("secret-notion", "Notion integration token exposed", "NOTION_TOKEN", High, r"\b(?P<v>(?:secret|ntn)_[A-Za-z0-9]{43,46})\b"),
        key("secret-airtable", "Airtable personal access token exposed", "AIRTABLE_TOKEN", High, r"\b(?P<v>pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"),
        key("secret-atlassian", "Atlassian API token exposed", "ATLASSIAN_API_TOKEN", High, r"\b(?P<v>ATATT3[A-Za-z0-9_\-=]{180,})"),
        key("secret-dockerhub", "Docker Hub access token exposed", "DOCKERHUB_TOKEN", High, r"\b(?P<v>dckr_pat_[A-Za-z0-9_-]{27,})"),
        key("secret-pypi", "PyPI upload token exposed", "PYPI_TOKEN", High, r"\b(?P<v>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
        key("secret-doppler", "Doppler token exposed", "DOPPLER_TOKEN", Critical, r"\b(?P<v>dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{40,})"),
        key("secret-sentry", "Sentry auth token exposed", "SENTRY_AUTH_TOKEN", Medium, r"\b(?P<v>sntry[su]_[A-Za-z0-9+/=_]{60,})"),
        key("secret-newrelic", "New Relic user API key exposed", "NEW_RELIC_API_KEY", Medium, r"\b(?P<v>NRAK-[A-Z0-9]{27})\b"),
        key("secret-grafana", "Grafana token exposed", "GRAFANA_TOKEN", High, r"\b(?P<v>(?:glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}|glc_[A-Za-z0-9+/=]{32,}))"),
        key("secret-databricks", "Databricks token exposed", "DATABRICKS_TOKEN", Critical, r"\b(?P<v>dapi[a-f0-9]{32})\b"),
        key("secret-mapbox", "Mapbox secret token exposed", "MAPBOX_SECRET_TOKEN", High, r"\b(?P<v>sk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,})"),
        key("secret-supabase-secret", "Supabase secret API key exposed", "SUPABASE_SECRET_KEY", Critical, r"\b(?P<v>sb_secret_[A-Za-z0-9_-]{20,})"),
        key("secret-planetscale", "PlanetScale credential exposed", "DATABASE_PASSWORD", Critical, r"\b(?P<v>pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_\-.]{32,})"),
        key("secret-figma", "Figma access token exposed", "FIGMA_TOKEN", Medium, r"\b(?P<v>figd_[A-Za-z0-9_-]{40,})"),
        key("secret-dropbox", "Dropbox access token exposed", "DROPBOX_TOKEN", High, r"\b(?P<v>sl\.[A-Za-z0-9_-]{130,})"),
        key("secret-facebook", "Facebook/Meta access token exposed", "META_ACCESS_TOKEN", High, r"\b(?P<v>EAA[BC][A-Za-z0-9]{90,})"),
        key("secret-vault", "HashiCorp Vault token exposed", "VAULT_TOKEN", Critical, r"\b(?P<v>hvs\.[A-Za-z0-9_-]{90,})"),
        key("secret-terraform-cloud", "Terraform Cloud token exposed", "TFE_TOKEN", Critical, r"\b(?P<v>[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,})"),
        key("secret-age", "age encryption private key exposed", "AGE_SECRET_KEY", Critical, r"\b(?P<v>AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b"),
        key("secret-azure-storage", "Azure Storage account key exposed", "AZURE_STORAGE_KEY", Critical, r"AccountKey=(?P<v>[A-Za-z0-9+/=]{86,88})"),
        key("secret-gcp-service-account", "Google Cloud service-account key committed", "GOOGLE_APPLICATION_CREDENTIALS", Critical, r#""private_key_id"\s*:\s*"(?P<v>[a-f0-9]{40})""#),
        key("secret-brevo", "Brevo (Sendinblue) API key exposed", "BREVO_API_KEY", High, r"\b(?P<v>xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b"),
        key("secret-mailchimp", "Mailchimp API key exposed", "MAILCHIMP_API_KEY", High, r"\b(?P<v>[0-9a-f]{32}-us[0-9]{1,2})\b"),
        key("secret-plaid", "Plaid access token exposed", "PLAID_ACCESS_TOKEN", Critical, r"\b(?P<v>access-(?:production|development)-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\b"),
        key("secret-liveblocks", "Liveblocks secret key exposed", "LIVEBLOCKS_SECRET_KEY", High, r"\b(?P<v>sk_(?:prod|dev)_[A-Za-z0-9_-]{40,})"),
        key("secret-stytch", "Stytch secret exposed", "STYTCH_SECRET", Critical, r"\b(?P<v>secret-(?:live|test)-[A-Za-z0-9_=-]{30,})"),
        key("secret-postman", "Postman API key exposed", "POSTMAN_API_KEY", Medium, r"\b(?P<v>PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"),
        key("secret-algolia-admin", "Algolia admin API key exposed", "ALGOLIA_ADMIN_KEY", High, r#"(?i)algolia\w*admin\w*["']?\s*[:=]\s*["'](?P<v>[a-f0-9]{32})["']"#),
        key("secret-cloudflare", "Cloudflare API token exposed", "CLOUDFLARE_API_TOKEN", Critical, r#"(?i)cloudflare\w*(?:token|key)\w*["']?\s*[:=]\s*["']?(?P<v>[A-Za-z0-9_-]{40})\b"#),
        key("secret-vercel", "Vercel token exposed", "VERCEL_TOKEN", Critical, r#"(?i)vercel\w*token\w*["']?\s*[:=]\s*["']?(?P<v>[A-Za-z0-9]{24})\b"#),
        key("secret-elevenlabs", "ElevenLabs API key exposed", "ELEVENLABS_API_KEY", High, r#"(?i)(?:elevenlabs|xi-api-key)\w*["']?\s*[:=]\s*["'](?P<v>(?:sk_)?[a-f0-9]{32,48})["']"#),
        rule("secret-crypto-private-key", Secrets, Critical, "CWE-798", ANY, "Crypto wallet private key / mnemonic in code",
             r#"(?i)\b(?P<k>\w*(?:private_?key|wallet_?key|mnemonic|seed_?phrase|deployer_?key)\w*)["']?\s*[:=]\s*["']?(?P<v>(?:0x)?[a-fA-F0-9]{64})\b"#)
            .ex(r"(?i)process\.env|os\.environ|example|0{64}")
            .secret(Some("PRIVATE_KEY"))
            .d("A wallet private key gives full control of the funds and contracts it owns. Bots scan GitHub for these and drain wallets within seconds.",
               "Move all funds to a new wallet immediately, then load keys from a secret manager or hardware wallet.", "const wallet = new Wallet(process.env.DEPLOYER_PRIVATE_KEY!);"),
        rule("secret-jwt-literal", Secrets, Low, "CWE-798", ANY, "Hardcoded JWT / bearer token",
             r#"["'](?:Bearer\s+)?(?P<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})["']"#)
            .ex(r"(?i)anon|public|publishable|example|test")
            .secret(None)
            .d("A signed token is hardcoded. If it is a service/admin token it grants that access to anyone; it also never expires from your code.",
               "Remove it, revoke it if possible, and obtain tokens at runtime.", "headers: { Authorization: `Bearer ${await getToken()}` }"),
        rule("secret-url-credentials", Secrets, High, "CWE-798", ANY, "Credentials embedded in a URL",
             r#"https?://(?P<k>[A-Za-z0-9._%-]{2,}):(?P<v>[^\s:/@"'$<>{}]{4,})@[A-Za-z0-9.-]+"#)
            .ex(r"(?i)example|user:pass|username:password|<|\$\{|\{\{|localhost|127\.0\.0\.1")
            .secret(None)
            .d("A username and password are embedded in a URL; they end up in logs, browser history and git.",
               "Move the credentials to environment variables and build the URL at runtime.", "const url = `https://${process.env.API_USER}:${process.env.API_PASS}@api.example.com`;"),
        rule("secret-config-value", Secrets, Medium, "CWE-798", CFG, "Password / secret written in a config file",
             r#"(?i)^\s*-?\s*["']?(?P<k>[a-z0-9_]*(?:password|passwd|secret|api_?key|token)[a-z0-9_]*)["']?\s*:\s*["']?(?P<v>[^\s"'$#{<>][^\s"']{5,})["']?\s*$"#)
            .ex(r"(?i)\$\{|\{\{|secretKeyRef|valueFrom|<[a-z_-]+>|changeme_in_prod|example|placeholder|your[_-]|xxx")
            .secret(None)
            .d("A credential is written directly in a config file (docker-compose, Kubernetes, YAML). It ends up in git and in every copy of the repo.",
               "Reference an environment variable or a secret store instead, and rotate the value.", "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}"),
        rule("auth-weak-secret-value", AuthJwt, High, "CWE-1391", CODE_CFG, "Default / guessable signing secret",
             r#"(?i)\b(?:NEXTAUTH_SECRET|AUTH_SECRET|JWT_SECRET|SESSION_SECRET|SECRET_KEY|APP_KEY|COOKIE_SECRET|TOKEN_SECRET|BETTER_AUTH_SECRET)["']?\s*[:=]\s*["']?(?:changeme|change_me|change-me|secret|password|test|dev|123456|12345678|default|mysecret|supersecret|your[-_]?secret\w*|replace[-_]?me|x{3,}|abc123|keyboard cat)["']?\s*,?\s*$"#)
            .d("The secret used to sign sessions/JWTs is a well-known default. Attackers try these first and can then forge a session for any user, including admins.",
               "Generate a long random secret (openssl rand -base64 32) and set it in your host's environment.", "NEXTAUTH_SECRET=<output of: openssl rand -base64 32>"),

        // ───────── Next.js / React / Supabase / Stripe ─────────
        rule("auth-hardcoded-login", AuthJwt, Critical, "CWE-798", ANY, "Hardcoded login credentials (backdoor account)",
             r#"(?i)\b\w*(?:email|user(?:name)?|login)\w*\s*===?\s*["'][^"']{3,}["']\s*&&\s*\w*pass(?:word)?\w*\s*===?\s*["'][^"']{3,}["']|\b\w*pass(?:word)?\w*\s*===?\s*["'][^"']{3,}["']\s*&&\s*\w*(?:email|user(?:name)?|login)\w*\s*===?\s*["'][^"']{3,}["']"#)
            .d("A username and password are written directly in the code and checked with ==. Anyone who reads the code (or the shipped JavaScript) can log in with them, usually as admin, and they can't be changed without a deploy.",
               "Delete the hardcoded account. Store admin users in the database with hashed passwords (or use your auth provider's roles).",
               "const user = await db.user.findUnique({ where: { email } });\nif (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).end();"),
        rule("redirect-csharp", OpenRedirect, Medium, "CWE-601", &[CSharp], "Redirect to a user-supplied URL (ASP.NET)", r"\b(?:Results\.Redirect|Redirect)\s*\(\s*(?:url|returnUrl|redirectUrl|next|returnTo|target)\s*\)")
            .ex(r"LocalRedirect|IsLocalUrl")
            .d("Redirecting to a URL from the request lets attackers send users from your domain to a phishing page.", "Use LocalRedirect / Url.IsLocalUrl, or an allowlist.", "return Url.IsLocalUrl(url) ? LocalRedirect(url) : Redirect(\"/\");"),
        rule("ai-agent-shell-tool", AiLlm, Critical, "CWE-77", JS_PY, "AI agent tool can run shell commands", r"(?i)description\s*[:=]\s*[\x22'][^\x22']*\b(?:runs?|executes?)\s+(?:a\s+|any\s+|arbitrary\s+)?(?:shell|bash|terminal|system|os)\s+commands?")
            .d("An LLM decides what this tool runs. Anyone who can talk to the agent (or plant text it reads: web pages, emails, files) can make it run arbitrary commands on your server.",
               "Don't give agents a general shell. Expose narrow tools with validated arguments, run them in a sandbox and require human approval for side effects.",
               "const listFiles = tool({ parameters: z.object({ dir: z.enum(['reports', 'exports']) }), execute: async ({ dir }) => fs.readdir(BASE[dir]) });"),
        rule("supabase-user-metadata-authz", AccessControl, High, "CWE-639", JS_PY, "Authorization based on Supabase user_metadata (user-editable)",
             r"(?i)\b(?:user_metadata|unsafeMetadata)\??\.(?:role|is_?admin|admin|plan|tier|permissions?|subscription|credits)\b")
            .ex(r"^\s*[\w\x22']+\s*:\s*[\w.?\[\]\x22']*(?:user_metadata|unsafeMetadata)")
            .ex(r"console\.|\bprint\(|logger\.|logging\.")
            .d("In Supabase, user_metadata can be changed by the user themselves with supabase.auth.updateUser(). Anyone can make themselves admin or 'pro'.",
               "Store roles/plans in app_metadata (only the service role can change it) or in a profiles table protected by RLS, and check them on the server.",
               "const role = user.app_metadata.role; // set only from the server with the service role"),
        rule("payment-amount-from-client", AccessControl, High, "CWE-602", JS_PY, "Payment amount taken from the client request",
             r"(?i)\b(?:unit_amount|amount|price)\s*[:=]\s*(?:Number\(|parseInt\(|parseFloat\(|Math\.round\(|int\(|float\()?\s*(?:req(?:uest)?\.body|body|input|payload|data|request\.json\(\))\??\.?\[?[\x22']?\w*(?:amount|price|total)")
            .d("The price charged comes from the request, so a user can edit it in DevTools and buy anything for $0.01.",
               "Look the price up on the server from your product/plan ID (or use Stripe Price IDs) and ignore client-sent amounts.",
               "const price = PRICES[planId]; // or line_items: [{ price: 'price_123', quantity: 1 }]"),
        rule("cookie-no-options-express", Misconfig, Medium, "CWE-1004", JS, "Session cookie set without httpOnly/secure/sameSite",
             r#"\bres\.cookie\(\s*["'][^"']+["']\s*,\s*[^,()]+\)\s*;?\s*$"#)
            .auto(r#"(res\.cookie\(\s*["'][^"']+["']\s*,\s*[^,()]+)\)"#, r#"${1}, { httpOnly: true, secure: true, sameSite: "lax" })"#)
            .d("Without httpOnly the cookie can be stolen by any XSS; without secure it is sent over plain HTTP; without sameSite it helps CSRF.",
               "Always set httpOnly, secure and sameSite on session cookies.", "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"),
        rule("cookie-no-options-next", Misconfig, Medium, "CWE-1004", JS, "Cookie set via cookies().set without httpOnly/secure",
             r#"\bcookies\(\)\.set\(\s*["'][^"']+["']\s*,\s*[^,()]+\)\s*;?\s*$"#)
            .auto(r#"(cookies\(\)\.set\(\s*["'][^"']+["']\s*,\s*[^,()]+)\)"#, r#"${1}, { httpOnly: true, secure: true, sameSite: "lax" })"#)
            .d("Cookies set without options are readable by JavaScript and sent over HTTP.", "Pass httpOnly, secure and sameSite options.",
               "cookies().set('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"),
        rule("jwt-hardcoded-secret-object", AuthJwt, High, "CWE-798", JS, "Hardcoded JWT signing secret",
             r#"\bjwt\.(?:sign|verify)\s*\(.+,\s*["'][^"']{6,}["']\s*(?:,|\))"#)
            .ex(r"process\.env")
            .auto(r#",\s*["'][^"']{6,}["'](\s*(?:,|\)))"#, ", process.env.JWT_SECRET!${1}")
            .d("With the signing secret in source, anyone can mint valid tokens for any user.", "Load a long random secret from the environment.",
               "jwt.sign(payload, process.env.JWT_SECRET!, { expiresIn: '1h' });"),
        rule("postmessage-any-origin", Misconfig, Medium, "CWE-345", JS, "postMessage sent to any origin ('*')",
             r#"\.postMessage\(.+,\s*["']\*["']\s*\)"#)
            .d("Messages posted with targetOrigin '*' can be read by any site that frames or opens your page, leaking tokens or data.",
               "Pass the exact origin you expect.", "win.postMessage(data, 'https://app.example.com');"),

        // ───────── Python / Django / FastAPI ─────────
        rule("misconfig-fastapi-debug", Misconfig, Medium, "CWE-489", PY, "FastAPI debug mode enabled", r"\bFastAPI\([^)]*debug\s*=\s*True")
            .auto(r"debug\s*=\s*True", "debug=False")
            .d("Debug mode returns full tracebacks (code, paths, sometimes secrets) to anyone who triggers an error.", "Disable debug in production.", "app = FastAPI(debug=False)"),
        rule("misconfig-django-allowed-hosts", Misconfig, Medium, "CWE-16", PY, "Django ALLOWED_HOSTS allows any host", r#"\bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]"#)
            .d("A wildcard host enables Host-header attacks such as password-reset poisoning.", "List your real domains.", "ALLOWED_HOSTS = ['example.com', 'www.example.com']"),
        rule("auth-django-csrf-exempt", AuthJwt, Medium, "CWE-352", PY, "CSRF protection disabled on a view", r"^\s*@csrf_exempt\b")
            .d("This view accepts cross-site requests, so another website can submit forms on behalf of logged-in users.", "Remove @csrf_exempt (or use token auth for pure APIs).", "# remove @csrf_exempt"),
        rule("crypto-ssl-unverified-py", Crypto, High, "CWE-295", PY, "TLS certificate verification disabled (ssl)", r"ssl\._create_unverified_context|verify_mode\s*=\s*ssl\.CERT_NONE|check_hostname\s*=\s*False")
            .d("Disabling certificate checks allows man-in-the-middle attacks on every request.", "Use the default SSL context.", "ctx = ssl.create_default_context()"),
        rule("deser-python-other", Deserialization, High, "CWE-502", PY, "Unsafe deserialization (marshal / dill / jsonpickle / shelve)", r"\b(?:marshal\.loads?|dill\.loads?|jsonpickle\.decode|shelve\.open|joblib\.load)\s*\(")
            .ex(r#"\((?:\s*[A-Z][A-Z0-9_]*\s*[,)]|\s*["'][^"']*["'])"#)
            .d("These formats can execute code while loading. Never load data an attacker could control.", "Use JSON for untrusted data.", "data = json.loads(raw)"),

        // ───────── PHP / Laravel, Ruby / Rails ─────────
        rule("sqli-laravel-raw", SqlInjection, High, "CWE-89", PHP_TPL, "Laravel raw SQL with interpolated variable", r#"(?:DB::raw|whereRaw|selectRaw|orderByRaw|havingRaw|DB::select|DB::statement)\(\s*(?:"[^"]*\$|'[^']*'\s*\.\s*\$)"#)
            .d("Variables inside raw SQL fragments are not escaped.", "Use bindings: whereRaw('price > ?', [$price]).", "DB::select('select * from users where id = ?', [$id]);"),
        rule("xss-blade-unescaped", Xss, High, "CWE-79", PHP_TPL, "Unescaped Blade output {!! !!}", r"\{!!\s*\$")
            .d("{!! !!} prints raw HTML; user content here becomes stored XSS.", "Use {{ }} (escaped) or sanitize first.", "{{ $comment->body }}"),
        rule("misconfig-laravel-debug", Misconfig, Medium, "CWE-489", CFG, "APP_DEBUG=true in environment file", r"(?i)^\s*APP_DEBUG\s*=\s*true\s*$")
            .auto(r"(?i)APP_DEBUG\s*=\s*true", "APP_DEBUG=false")
            .d("Laravel debug pages expose environment variables, including database passwords, on any error.", "Set APP_DEBUG=false in production.", "APP_DEBUG=false"),
        rule("mass-assign-rails-permit-all", MassAssignment, High, "CWE-915", RB, "Rails params.permit! allows every attribute", r"\bparams(?:\[[^\]]+\]|\.require\([^)]*\))?\.permit!")
            .d("permit! lets users set any column, such as admin: true.", "Permit only the attributes the form should change.", "params.require(:user).permit(:name, :email)"),

        // ───────── Firebase / Supabase SQL ─────────
        rule("ac-firebase-any-authenticated", AccessControl, Medium, "CWE-284", FB, "Any signed-in user can read/write all data (Firebase rules)",
             r"allow\s+(?:read|write|read\s*,\s*write|create|update|delete)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;")
            .d("request.auth != null only checks that someone is logged in. Every user can read and edit every other user's documents.",
               "Compare against the document owner.", "allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;"),
        rule("ac-firebase-test-mode", AccessControl, Critical, "CWE-284", FB, "Firestore/Storage rules in test mode (open to everyone until a date)",
             r"allow\s+[^:]+:\s*if\s+request\.time\s*<\s*timestamp\.date\s*\(")
            .d("This is Firebase's default 'test mode' rule: until that date anyone on the internet can read, change or delete every document. Apps often ship with it.",
               "Replace it with rules that require auth and ownership for each collection.", "match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; }"),
        rule("ac-supabase-grant-anon-insert", AccessControl, Low, "CWE-284", SQLF, "Anonymous visitors can insert rows", r"(?i)\bgrant\s+insert\b[^;]*\bto\s+(?:anon|public)\b")
            .d("Anyone with your public key can insert rows. Fine for intended public forms (leads, feedback) if RLS limits what they can write and you rate-limit; risky otherwise.", "Make sure RLS restricts inserted columns/values and add rate limiting or a captcha.", "create policy \"insert leads\" on leads for insert to anon with check (char_length(email) < 200);"),
        rule("ac-supabase-grant-anon", AccessControl, High, "CWE-284", SQLF, "Table privileges granted to anon/public", r"(?i)\bgrant\s+(?:all|update|delete)\b[^;]*\bto\s+(?:anon|public)\b")
            .d("Granting write privileges to the anon role lets anyone with your public key modify data (RLS is the only remaining barrier).",
               "Grant only what is needed to authenticated users and rely on RLS policies.", "grant select on public.posts to authenticated;"),

        // ───────── Terraform ─────────
        rule("iac-tf-s3-public-acl", Misconfig, High, "CWE-732", CFG, "S3 bucket ACL is public", r#"\bacl\s*=\s*"public-read(?:-write)?""#)
            .auto(r#"acl\s*=\s*"public-read(?:-write)?""#, r#"acl = "private""#)
            .d("A public-read ACL lets anyone on the internet list and download every file in the bucket.", "Make the bucket private and serve files through signed URLs or a CDN.", r#"acl = "private""#),
        rule("iac-tf-public-access-block-off", Misconfig, High, "CWE-732", CFG, "S3 public access block disabled", r"\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false")
            .auto(r"\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false", "${1} = true")
            .d("Turning off S3 Block Public Access allows buckets to become public by accident.", "Keep all four settings true.", "block_public_acls = true"),
        rule("iac-tf-open-ingress", Misconfig, High, "CWE-284", CFG, "Security group open to the whole internet (0.0.0.0/0)", r#"\bcidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"|\bipv6_cidr_blocks\s*=\s*\[\s*"::/0""#)
            .d("Ports in this rule are reachable from any IP address. For SSH (22), databases (5432/3306) or admin panels this invites brute force and exploits.",
               "Restrict to your office/VPN IP ranges, or put the service behind a load balancer.", r#"cidr_blocks = ["203.0.113.10/32"]"#),
        rule("iac-tf-db-public", Misconfig, High, "CWE-284", CFG, "Database instance is publicly accessible", r"\bpublicly_accessible\s*=\s*true")
            .auto(r"publicly_accessible\s*=\s*true", "publicly_accessible = false")
            .d("The database gets a public IP. Combined with a weak password this is a direct breach path.", "Keep databases in private subnets.", "publicly_accessible = false"),
        rule("iac-tf-unencrypted", Crypto, Medium, "CWE-311", CFG, "Storage encryption disabled", r"\b(?:storage_encrypted|encrypted|enable_encryption|encryption_enabled)\s*=\s*false")
            .auto(r"\b(storage_encrypted|encrypted|enable_encryption|encryption_enabled)\s*=\s*false", "${1} = true")
            .d("Data at rest (disks, snapshots, backups) is stored unencrypted.", "Enable encryption at rest.", "storage_encrypted = true"),
        rule("iac-tf-iam-wildcard", AccessControl, High, "CWE-269", CFG, "IAM policy grants every action (*)", r#""Action"\s*:\s*"\*"|\bactions\s*=\s*\[\s*"\*"\s*\]"#)
            .d("A wildcard action gives full admin rights; any compromise of this role compromises the whole account.", "Grant only the specific actions needed.", r#"actions = ["s3:GetObject"]"#),
        rule("iac-tf-imdsv1", Misconfig, Medium, "CWE-918", CFG, "EC2 metadata service v1 allowed (IMDSv1)", r#"\bhttp_tokens\s*=\s*"optional""#)
            .auto(r#"http_tokens\s*=\s*"optional""#, r#"http_tokens = "required""#)
            .d("IMDSv1 lets any SSRF bug steal the instance's cloud credentials.", "Require IMDSv2 tokens.", r#"http_tokens = "required""#),
        rule("iac-gcp-public-member", AccessControl, High, "CWE-284", CFG, "Cloud resource shared with allUsers / allAuthenticatedUsers", r#""(?:allUsers|allAuthenticatedUsers)""#)
            .d("allUsers makes the resource public to the internet; allAuthenticatedUsers means any Google account.", "Grant access to specific users or service accounts.", r#"member = "serviceAccount:app@project.iam.gserviceaccount.com""#),

        // ───────── Kubernetes / compose / CI ─────────
        rule("iac-k8s-run-as-root", Misconfig, High, "CWE-250", CFG, "Container runs as root (runAsUser: 0)", r"\brunAsUser\s*:\s*0\s*$|\brunAsNonRoot\s*:\s*false\b")
            .d("Running as UID 0 means a container breakout or app compromise has root privileges.", "Run as a non-root user.", "securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001"),
        rule("iac-k8s-host-namespace", Misconfig, High, "CWE-250", CFG, "Pod shares the host network/PID/IPC namespace", r"\bhost(?:Network|PID|IPC)\s*:\s*true\b")
            .auto(r"\b(host(?:Network|PID|IPC))\s*:\s*true", "${1}: false")
            .d("Sharing host namespaces lets the container see and attack the node's network and processes.", "Remove hostNetwork/hostPID/hostIPC.", "hostNetwork: false"),
        rule("iac-k8s-hostpath", Misconfig, Medium, "CWE-250", CFG, "hostPath volume mounted", r"^\s*hostPath\s*:")
            .d("hostPath mounts give the pod direct access to the node's filesystem.", "Use persistent volumes or emptyDir.", "volumes:\n  - name: data\n    persistentVolumeClaim: { claimName: data }"),
        rule("iac-image-unpinned", Misconfig, Low, "CWE-1104", CFG, "Container image not pinned to a version", r#"^\s*-?\s*image\s*:\s*["']?[\w./-]+(?::latest)?["']?\s*$"#)
            .d("latest/untagged images change silently and can pull in breaking or vulnerable versions.", "Pin an exact version or digest.", "image: acme/api:1.4.2"),
        rule("ci-gha-write-all", Misconfig, Medium, "CWE-269", CFG, "GitHub Actions workflow has write-all permissions", r"^\s*permissions\s*:\s*write-all\s*$")
            .d("Every job gets a token that can push code and create releases; a compromised step can backdoor the repo.", "Grant minimal permissions per job.", "permissions:\n  contents: read"),
    ]
}
