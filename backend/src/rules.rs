//! Attack signatures. Every rule belongs to one attack module (Category),
//! targets a set of languages and may carry a rule-based auto-fix.

use regex::Regex;
use serde::Serialize;
use std::path::Path;
use std::sync::LazyLock;

#[path = "rules_ext.rs"]
mod ext;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    #[allow(dead_code)]
    Info,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
    pub fn weight(&self) -> f64 {
        match self {
            Severity::Critical => 25.0,
            Severity::High => 10.0,
            Severity::Medium => 4.0,
            Severity::Low => 1.0,
            Severity::Info => 0.0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Lang {
    Js,
    Py,
    Php,
    Java,
    Go,
    Ruby,
    CSharp,
    Template,
    Sql,
    Config,
    Docker,
    Shell,
    Rules,
    C,
    Rust,
    Swift,
    Dart,
    Solidity,
}

pub const LANGUAGE_NAMES: &[&str] = &[
    "JavaScript", "TypeScript", "Python", "PHP", "Java", "Kotlin", "Scala", "Go", "Ruby", "C#", "C", "C++", "Rust", "Swift",
    "Dart/Flutter", "Solidity", "HTML/EJS/Jinja/Twig/Handlebars", "SQL", "Shell", "Dockerfile", "YAML/JSON/TOML/XML/ENV",
    "Firebase Rules", "GitHub Actions", "Kubernetes", "Android Manifest", "iOS Info.plist",
];

impl Lang {
    pub fn name(&self) -> &'static str {
        match self {
            Lang::Js => "JavaScript/TypeScript",
            Lang::Py => "Python",
            Lang::Php => "PHP",
            Lang::Java => "Java/Kotlin",
            Lang::Go => "Go",
            Lang::Ruby => "Ruby",
            Lang::CSharp => "C#",
            Lang::Template => "HTML/Templates",
            Lang::Sql => "SQL",
            Lang::Config => "Config (JSON/YAML/ENV)",
            Lang::Docker => "Dockerfile",
            Lang::Shell => "Shell",
            Lang::Rules => "Firebase Rules",
            Lang::C => "C/C++",
            Lang::Rust => "Rust",
            Lang::Swift => "Swift",
            Lang::Dart => "Dart/Flutter",
            Lang::Solidity => "Solidity",
        }
    }

    pub fn detect(path: &Path) -> Option<Lang> {
        let name = path.file_name()?.to_string_lossy().to_lowercase();
        const LOCKFILES: &[&str] = &[
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "bun.lockb",
            "poetry.lock",
            "cargo.lock",
            "composer.lock",
            "gemfile.lock",
            "go.sum",
        ];
        if LOCKFILES.contains(&name.as_str()) || name.ends_with(".min.js") || name.ends_with(".map") {
            return None;
        }
        if name == "dockerfile" || name.starts_with("dockerfile.") || name.ends_with(".dockerfile") {
            return Some(Lang::Docker);
        }
        if name.starts_with(".env") {
            return Some(Lang::Config);
        }
        let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        Some(match ext {
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte" | "astro" => Lang::Js,
            "py" => Lang::Py,
            "php" | "phtml" => Lang::Php,
            "java" | "kt" | "kts" | "scala" => Lang::Java,
            "go" => Lang::Go,
            "rb" => Lang::Ruby,
            "cs" => Lang::CSharp,
            "html" | "htm" | "ejs" | "hbs" | "handlebars" | "jinja" | "jinja2" | "j2" | "twig" | "njk"
            | "erb" | "cshtml" | "liquid" => Lang::Template,
            "sql" => Lang::Sql,
            "txt" if name.starts_with("requirements") => Lang::Config,
            "mod" if name == "go.mod" => Lang::Config,
            "json" | "yml" | "yaml" | "toml" | "ini" | "env" | "xml" | "properties" | "conf" | "cfg" | "plist" | "gradle" | "tf" => {
                Lang::Config
            }
            "sh" | "bash" | "zsh" | "ps1" => Lang::Shell,
            "rules" => Lang::Rules,
            "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "m" | "mm" => Lang::C,
            "rs" => Lang::Rust,
            "swift" => Lang::Swift,
            "dart" => Lang::Dart,
            "sol" => Lang::Solidity,
            _ => return None,
        })
    }

    pub fn is_comment(&self, trimmed: &str) -> bool {
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("* ") || trimmed == "*" || trimmed.starts_with("<!--") {
            return true;
        }
        match self {
            Lang::Py | Lang::Ruby | Lang::Shell | Lang::Config | Lang::Docker | Lang::Php => trimmed.starts_with('#'),
            Lang::Sql => trimmed.starts_with("--"),
            _ => false,
        }
    }

    /// How this language reads an environment variable (used by the secrets auto-fix).
    pub fn env_expr(&self, name: &str) -> Option<String> {
        Some(match self {
            Lang::Js => format!("process.env.{name}"),
            Lang::Py => format!("os.environ.get(\"{name}\")"),
            Lang::Php => format!("getenv('{name}')"),
            Lang::Ruby => format!("ENV['{name}']"),
            Lang::Go => format!("os.Getenv(\"{name}\")"),
            Lang::Java => format!("System.getenv(\"{name}\")"),
            Lang::CSharp => format!("Environment.GetEnvironmentVariable(\"{name}\")"),
            Lang::Rust => format!("std::env::var(\"{name}\").unwrap_or_default()"),
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Category {
    Secrets,
    AiLlm,
    OtherInjection,
    MemorySafety,
    SmartContract,
    SqlInjection,
    NoSqlInjection,
    Xss,
    CommandInjection,
    CodeInjection,
    TemplateInjection,
    PathTraversal,
    Ssrf,
    OpenRedirect,
    Xxe,
    Deserialization,
    AuthJwt,
    AccessControl,
    Crypto,
    Misconfig,
    MassAssignment,
    Redos,
    Logging,
    Dependencies,
    Infrastructure,
}

pub const ALL_CATEGORIES: &[Category] = &[
    Category::Secrets,
    Category::AiLlm,
    Category::SqlInjection,
    Category::NoSqlInjection,
    Category::Xss,
    Category::CommandInjection,
    Category::CodeInjection,
    Category::TemplateInjection,
    Category::OtherInjection,
    Category::PathTraversal,
    Category::Ssrf,
    Category::OpenRedirect,
    Category::Xxe,
    Category::Deserialization,
    Category::AuthJwt,
    Category::AccessControl,
    Category::Crypto,
    Category::Misconfig,
    Category::MassAssignment,
    Category::Redos,
    Category::Logging,
    Category::MemorySafety,
    Category::SmartContract,
    Category::Dependencies,
    Category::Infrastructure,
];

impl Category {
    /// Short label used in data-flow finding titles.
    pub fn short(&self) -> &'static str {
        match self {
            Category::SqlInjection => "SQL injection",
            Category::NoSqlInjection => "NoSQL injection",
            Category::Xss => "XSS",
            Category::CommandInjection => "Command injection",
            Category::CodeInjection => "Code injection",
            Category::TemplateInjection => "Template injection",
            Category::PathTraversal => "Path traversal",
            Category::Ssrf => "SSRF",
            Category::OpenRedirect => "Open redirect",
            Category::OtherInjection => "Injection",
            Category::MassAssignment => "Mass assignment",
            _ => self.name(),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Category::Secrets => "Secrets & Credential Leaks",
            Category::AiLlm => "AI / LLM Security",
            Category::OtherInjection => "LDAP / XPath / Header / Log Injection",
            Category::MemorySafety => "Memory Safety (C/C++/Rust)",
            Category::SmartContract => "Smart Contract Security (Solidity)",
            Category::SqlInjection => "SQL Injection",
            Category::NoSqlInjection => "NoSQL Injection",
            Category::Xss => "Cross-Site Scripting (XSS)",
            Category::CommandInjection => "OS Command Injection",
            Category::CodeInjection => "Code Injection / RCE",
            Category::TemplateInjection => "Server-Side Template Injection",
            Category::PathTraversal => "Path Traversal / File Inclusion",
            Category::Ssrf => "Server-Side Request Forgery (SSRF)",
            Category::OpenRedirect => "Open Redirect",
            Category::Xxe => "XML External Entities (XXE)",
            Category::Deserialization => "Insecure Deserialization",
            Category::AuthJwt => "Broken Authentication & JWT",
            Category::AccessControl => "Broken Access Control",
            Category::Crypto => "Cryptographic Failures",
            Category::Misconfig => "Security Misconfiguration",
            Category::MassAssignment => "Mass Assignment & Prototype Pollution",
            Category::Redos => "Regex DoS (ReDoS)",
            Category::Logging => "Sensitive Data in Logs",
            Category::Dependencies => "Vulnerable Dependencies (SCA)",
            Category::Infrastructure => "Infrastructure & Project Config",
        }
    }
    pub fn owasp(&self) -> &'static str {
        match self {
            Category::Secrets | Category::Crypto => "A02:2021 Cryptographic Failures",
            Category::AiLlm => "OWASP LLM Top 10 (2025)",
            Category::OtherInjection => "A03:2021 Injection",
            Category::MemorySafety => "CWE Top 25: Memory Safety",
            Category::SmartContract => "SWC Registry / OWASP Smart Contract Top 10",
            Category::SqlInjection
            | Category::NoSqlInjection
            | Category::Xss
            | Category::CommandInjection
            | Category::CodeInjection
            | Category::TemplateInjection => "A03:2021 Injection",
            Category::PathTraversal | Category::OpenRedirect | Category::AccessControl | Category::MassAssignment => {
                "A01:2021 Broken Access Control"
            }
            Category::Ssrf => "A10:2021 Server-Side Request Forgery",
            Category::Xxe | Category::Misconfig | Category::Infrastructure => "A05:2021 Security Misconfiguration",
            Category::Deserialization => "A08:2021 Software & Data Integrity Failures",
            Category::AuthJwt => "A07:2021 Identification & Authentication Failures",
            Category::Redos => "A04:2021 Insecure Design",
            Category::Logging => "A09:2021 Security Logging & Monitoring Failures",
            Category::Dependencies => "A06:2021 Vulnerable & Outdated Components",
        }
    }
}

#[derive(Clone, Serialize, Debug)]
pub struct CtxLine {
    pub n: usize,
    pub text: String,
    pub hit: bool,
}

#[derive(Clone, Serialize, Debug)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub owasp: String,
    pub severity: Severity,
    pub cwe: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub context: Vec<CtxLine>,
    pub description: String,
    pub fix_hint: String,
    pub secure_example: String,
    /// Full replacement for the vulnerable line (rule-based auto-fix), if one exists.
    pub fixed_line: Option<String>,
    pub auto_fixable: bool,
    /// Exact original line, used to verify the file is unchanged before patching. Never sent to clients.
    #[serde(skip)]
    pub original_line: String,
}

pub struct Rule {
    pub id: &'static str,
    pub cat: Category,
    pub sev: Severity,
    pub cwe: &'static str,
    pub langs: &'static [Lang],
    pub title: &'static str,
    pub re: Regex,
    pub exclude: Option<Regex>,
    pub desc: &'static str,
    pub fix: &'static str,
    pub example: &'static str,
    pub auto: Option<(Regex, &'static str)>,
    /// Secret rule: mask the match in output; auto-fix moves the `v` group into an env var.
    pub secret: bool,
    pub env_name: Option<&'static str>,
}

impl Rule {
    pub fn applies_to(&self, lang: Lang) -> bool {
        self.langs.is_empty() || self.langs.contains(&lang)
    }
    fn ex(mut self, re: &str) -> Self {
        self.exclude = Some(Regex::new(re).unwrap_or_else(|e| panic!("bad exclude in {}: {e}", self.id)));
        self
    }
    fn d(mut self, desc: &'static str, fix: &'static str, example: &'static str) -> Self {
        self.desc = desc;
        self.fix = fix;
        self.example = example;
        self
    }
    fn auto(mut self, find: &str, rep: &'static str) -> Self {
        self.auto = Some((Regex::new(find).unwrap_or_else(|e| panic!("bad autofix in {}: {e}", self.id)), rep));
        self
    }
    fn secret(mut self, env: Option<&'static str>) -> Self {
        self.secret = true;
        self.env_name = env;
        self
    }
}

fn rule(id: &'static str, cat: Category, sev: Severity, cwe: &'static str, langs: &'static [Lang], title: &'static str, re: &str) -> Rule {
    Rule {
        id,
        cat,
        sev,
        cwe,
        langs,
        title,
        re: Regex::new(re).unwrap_or_else(|e| panic!("bad regex in {id}: {e}")),
        exclude: None,
        desc: "",
        fix: "",
        example: "",
        auto: None,
        secret: false,
        env_name: None,
    }
}

use Category::*;
use Lang::*;
use Severity::*;

const ANY: &[Lang] = &[];
const JS: &[Lang] = &[Js];
const PY: &[Lang] = &[Py];
const PHP: &[Lang] = &[Php];
const JAVA: &[Lang] = &[Java];
const GO: &[Lang] = &[Go];
const RB: &[Lang] = &[Ruby];
const CS: &[Lang] = &[CSharp];
const WEB: &[Lang] = &[Js, Template];
const CODE: &[Lang] = &[Js, Py, Php, Java, Go, Ruby, CSharp];
const CODE_CFG: &[Lang] = &[Js, Py, Php, Java, Go, Ruby, CSharp, Config];
const CFG: &[Lang] = &[Config];
const SQLF: &[Lang] = &[Sql];
const DOCKER: &[Lang] = &[Docker];
const DOCKER_SH: &[Lang] = &[Docker, Shell];
const FB_RULES: &[Lang] = &[Rules, Config];
const RB_TPL: &[Lang] = &[Ruby, Template];
const JS_PY: &[Lang] = &[Js, Py];

pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(build_rules);

fn build_rules() -> Vec<Rule> {
    let mut v = vec![
        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Secrets Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("secret-aws-access-key", Secrets, Critical, "CWE-798", ANY, "AWS access key committed to source", r"\b(?P<v>AKIA[0-9A-Z]{16})\b")
            .secret(Some("AWS_ACCESS_KEY_ID"))
            .d("An AWS access key ID is hardcoded. Anyone with repository access (or a leaked bundle) can use it against your AWS account.",
               "Rotate the key in AWS IAM immediately, then load it from an environment variable or a secrets manager.",
               "const accessKeyId = process.env.AWS_ACCESS_KEY_ID;"),
        rule("secret-aws-secret-key", Secrets, Critical, "CWE-798", ANY, "AWS secret access key committed to source", r#"(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?(?P<v>[A-Za-z0-9/+=]{40})"#)
            .secret(Some("AWS_SECRET_ACCESS_KEY"))
            .d("An AWS secret access key is hardcoded and gives full API access with the key's permissions.",
               "Rotate the key in IAM and read it from the environment or AWS Secrets Manager.",
               "const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;"),
        rule("secret-github-token", Secrets, Critical, "CWE-798", ANY, "GitHub token committed to source", r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36,})")
            .secret(Some("GITHUB_TOKEN"))
            .d("A GitHub personal/OAuth token is in the code. It can be used to read or push to your repositories.",
               "Revoke it at github.com/settings/tokens and inject it via an environment variable.",
               "const token = process.env.GITHUB_TOKEN;"),
        rule("secret-stripe-live", Secrets, Critical, "CWE-798", ANY, "Stripe live secret key exposed", r"\b(?P<v>(sk|rk)_live_[0-9a-zA-Z]{20,})")
            .secret(Some("STRIPE_SECRET_KEY"))
            .d("A live Stripe secret key allows refunds, charges and reading customer data.",
               "Roll the key in the Stripe dashboard and keep it server-side only, loaded from the environment.",
               "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);"),
        rule("secret-anthropic-key", Secrets, Critical, "CWE-798", ANY, "Anthropic API key exposed", r"\b(?P<v>sk-ant-[A-Za-z0-9_\-]{20,})")
            .secret(Some("ANTHROPIC_API_KEY"))
            .d("An Anthropic API key is hardcoded. Attackers can run up usage on your account.",
               "Revoke the key in the Anthropic console and call the API only from your server using an env var.",
               "const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });"),
        rule("secret-openai-key", Secrets, Critical, "CWE-798", ANY, "OpenAI API key exposed", r"\b(?P<v>sk-(proj-|svcacct-)?[A-Za-z0-9_\-]{32,})")
            .ex(r"sk-ant-")
            .secret(Some("OPENAI_API_KEY"))
            .d("An OpenAI API key is hardcoded. This is the #1 leak in AI-built apps: bots scrape GitHub and bundles for these keys within minutes.",
               "Revoke the key, move it to a server-side env var, and never call the API directly from the browser.",
               "const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });"),
        rule("secret-google-api-key", Secrets, Medium, "CWE-798", ANY, "Google API key in source", r"\b(?P<v>AIza[0-9A-Za-z_\-]{35})")
            .secret(Some("GOOGLE_API_KEY"))
            .d("A Google API key is embedded. Firebase web keys are meant to be public, but other Google keys (Maps, Gemini, etc.) can be abused for billing.",
               "Restrict the key by HTTP referrer/API in Google Cloud Console, or move it server-side.",
               "const key = process.env.GOOGLE_API_KEY;"),
        rule("secret-slack-token", Secrets, High, "CWE-798", ANY, "Slack token exposed", r"\b(?P<v>xox[baprs]-[0-9A-Za-z\-]{10,})")
            .secret(Some("SLACK_TOKEN"))
            .d("A Slack token can read and post messages in your workspace.", "Revoke it in Slack app settings and use an env var.", "const token = process.env.SLACK_TOKEN;"),
        rule("secret-slack-webhook", Secrets, Medium, "CWE-798", ANY, "Slack webhook URL exposed", r"(?P<v>https://hooks\.slack\.com/services/[A-Za-z0-9/]+)")
            .secret(Some("SLACK_WEBHOOK_URL"))
            .d("Anyone with this webhook URL can post messages into your Slack channel.", "Regenerate the webhook and store it in an env var.", "await fetch(process.env.SLACK_WEBHOOK_URL!, {...});"),
        rule("secret-sendgrid", Secrets, Critical, "CWE-798", ANY, "SendGrid API key exposed", r"\b(?P<v>SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})")
            .secret(Some("SENDGRID_API_KEY"))
            .d("A SendGrid key lets attackers send phishing email from your domain.", "Revoke it and load from the environment.", "sgMail.setApiKey(process.env.SENDGRID_API_KEY!);"),
        rule("secret-twilio", Secrets, High, "CWE-798", ANY, "Twilio API key exposed", r"\b(?P<v>SK[0-9a-fA-F]{32})\b")
            .secret(Some("TWILIO_API_KEY"))
            .d("A Twilio API key can send SMS/calls billed to you.", "Revoke and use an env var.", "const key = process.env.TWILIO_API_KEY;"),
        rule("secret-private-key", Secrets, Critical, "CWE-321", ANY, "Private key committed to repository", r"-----BEGIN ((RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----")
            .secret(None)
            .d("A private key is stored in the repository. Anyone with the code can impersonate your server or decrypt traffic.",
               "Delete the file, purge it from git history, generate a new key pair and mount it as a secret at runtime.",
               "const key = fs.readFileSync(process.env.TLS_KEY_PATH!);"),
        rule("secret-supabase-service-role", Secrets, Critical, "CWE-798", ANY, "Supabase service_role key exposed", r#"(?i)service_?role[_a-z]*["']?\s*[:=]\s*["'`](?P<v>eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)"#)
            .secret(Some("SUPABASE_SERVICE_ROLE_KEY"))
            .d("The Supabase service_role key bypasses ALL Row Level Security. If it ships to the browser, anyone can read/write/delete your entire database.",
               "Rotate the JWT secret in Supabase, keep service_role only on the server, and use the anon key + RLS on the client.",
               "const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!); // server only"),
        rule("secret-db-connection-string", Secrets, Critical, "CWE-798", ANY, "Database credentials in connection string", r#"(?i)\b(?P<v>(mongodb(\+srv)?|postgres(ql)?|mysql|mariadb|rediss?|amqp|mssql)://[^:\s/"'@]+:[^@\s"'/]+@[^\s"'`]+)"#)
            .ex(r"(?i)\$\{|<password>|:password@|user:pass@|username:password|localhost|127\.0\.0\.1")
            .secret(Some("DATABASE_URL"))
            .d("A database URL with an embedded username and password is hardcoded.",
               "Change the database password and read the URL from DATABASE_URL.",
               "const pool = new Pool({ connectionString: process.env.DATABASE_URL });"),
        rule("secret-session-secret", Secrets, High, "CWE-798", JS, "Hardcoded session secret", r#"session\s*\(\s*\{[^}]*secret\s*:\s*["'][^"']+["']"#)
            .auto(r#"(secret\s*:\s*)["'][^"']+["']"#, "${1}process.env.SESSION_SECRET")
            .d("A hardcoded session secret lets attackers forge session cookies and log in as any user.",
               "Use a long random secret from the environment.", "app.use(session({ secret: process.env.SESSION_SECRET!, ... }));"),
        rule("secret-framework-secret-key", Secrets, High, "CWE-798", PY, "Hardcoded framework SECRET_KEY", r#"(\bSECRET_KEY\s*=\s*|secret_key\s*=\s*|\[["']SECRET_KEY["']\]\s*=\s*)["'][^"']+["']"#)
            .ex(r"os\.environ|getenv|config\(")
            .auto(r#"(\bSECRET_KEY\s*=\s*|secret_key\s*=\s*|\[["']SECRET_KEY["']\]\s*=\s*)["'][^"']+["']"#, r#"${1}os.environ["SECRET_KEY"]"#)
            .d("Django/Flask SECRET_KEY signs sessions, CSRF tokens and password-reset links. If it leaks, attackers can forge all of them (and sometimes get RCE via pickle sessions).",
               "Generate a new random key and load it from the environment (remember to `import os`).", r#"SECRET_KEY = os.environ["SECRET_KEY"]"#),
        rule("secret-public-env-exposure", Secrets, High, "CWE-200", ANY, "Secret exposed through a public (browser) env variable", r"\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|STRIPE_SK|OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|DEEPSEEK|REPLICATE|HUGGINGFACE|HF_TOKEN|ELEVENLABS|RESEND)[A-Z0-9_]*")
            .d("Variables prefixed with NEXT_PUBLIC_/VITE_/REACT_APP_ are bundled into the JavaScript shipped to every visitor. A secret here is public.",
               "Remove the public prefix and only use the value in server code (API routes, server actions, edge functions).",
               "// server-only: app/api/chat/route.ts\nconst key = process.env.OPENAI_API_KEY;"),
        rule("secret-generic", Secrets, High, "CWE-798", ANY, "Hardcoded password / API key", r#"(?i)\b(?P<k>[a-z0-9_]*(password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token|client_?secret|private_?key)[a-z0-9_]*)["']?\s*[:=]\s*["'](?P<v>[^"'\s]{8,})["']"#)
            .ex(r"(?i)process\.env|os\.environ|getenv|ENV\[|example|placeholder|your[_-]|changeme|xxxx|\*\*\*|<[a-z_]+>|\$\{|\{\{|dummy|sample|fake|redacted|test|lorem|i18n|label|message|translate|autoComplete|autocomplete|new-password|current-password|one-time-code|\btu_|\bsu_|\bmi_|<Text|codeLine|:'")
            .secret(None)
            .d("A credential is hardcoded as a string literal. Source code gets shared, cloned, logged and bundled; secrets inside it leak.",
               "Move the value to an environment variable / secret manager and rotate it.",
               "const apiKey = process.env.API_KEY;"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ SQL Injection Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("sqli-js-concat", SqlInjection, High, "CWE-89", JS, "SQL query built with string concatenation", r#"(?i)\.(query|execute|raw|exec|run|all|get|prepare)\s*\(\s*("[^"]*\b(select|insert|update|delete)\b[^"]*"|'[^']*\b(select|insert|update|delete)\b[^']*')\s*\+"#)
            .d("User data concatenated into SQL lets attackers change the query (e.g. `' OR 1=1 --`) to dump or destroy the database.",
               "Use parameterized queries / placeholders and pass values separately.",
               "db.query('SELECT * FROM users WHERE id = $1', [req.params.id]);"),
        rule("sqli-js-template", SqlInjection, High, "CWE-89", JS, "SQL query built with template literal interpolation", r"(?i)\.(query|execute|raw|exec|run|all|get|prepare|unsafe)\s*\(\s*`[^`]*\b(select|insert|update|delete)\b[^`]*\$\{")
            .d("Interpolating `${...}` into a SQL string is SQL injection. (Tagged templates like sql`...` from postgres.js / Prisma are safe; plain strings are not.)",
               "Use placeholders or a tagged-template SQL helper that parameterizes.",
               "await sql`SELECT * FROM users WHERE id = ${id}`; // tagged template = parameterized"),
        rule("sqli-prisma-unsafe", SqlInjection, Critical, "CWE-89", JS, "Prisma raw unsafe query", r"\$(queryRawUnsafe|executeRawUnsafe)\s*\(")
            .d("`$queryRawUnsafe` / `$executeRawUnsafe` do not escape input.",
               "Use the tagged `$queryRaw` form, which parameterizes values.",
               "await prisma.$queryRaw`SELECT * FROM users WHERE email = ${email}`;"),
        rule("sqli-python", SqlInjection, High, "CWE-89", PY, "SQL query built with f-string / formatting", r#"(?i)\.(execute|executemany|raw|executescript)\s*\(\s*(f["']|("[^"]*\b(select|insert|update|delete)\b[^"]*"|'[^']*\b(select|insert|update|delete)\b[^']*')\s*(%|\+|\.format))"#)
            .d("Building SQL with f-strings, % or .format() allows SQL injection.",
               "Pass parameters as the second argument to execute().",
               r#"cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))"#),
        rule("sqli-sqlalchemy-text", SqlInjection, High, "CWE-89", PY, "SQLAlchemy text() with f-string", r#"\btext\s*\(\s*f["']"#)
            .d("text() with an f-string bypasses SQLAlchemy's parameter binding.", "Use bound parameters.", r#"db.execute(text("SELECT * FROM u WHERE id=:id"), {"id": uid})"#),
        rule("sqli-php", SqlInjection, Critical, "CWE-89", PHP, "SQL query with user input (PHP)", r#"(?i)(mysql_query|mysqli_query|->query|->exec|pg_query)\s*\(.*(\$_(GET|POST|REQUEST|COOKIE)|["'][^"']*\b(select|insert|update|delete)\b[^"']*["']\s*\.\s*\$)"#)
            .d("Request data or variables are concatenated into a SQL query.", "Use PDO prepared statements.",
               "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$stmt->execute([$_GET['id']]);"),
        rule("sqli-java", SqlInjection, High, "CWE-89", JAVA, "SQL query built with string concatenation (Java)", r#"(?i)(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery)\s*\(\s*"[^"]*\b(select|insert|update|delete|from)\b[^"]*"\s*\+"#)
            .d("Concatenating values into SQL/JPQL enables injection, even inside prepareStatement().", "Use `?` placeholders with setX() or named JPA parameters.",
               "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\nps.setInt(1, id);"),
        rule("sqli-go", SqlInjection, High, "CWE-89", GO, "SQL query built with Sprintf/concatenation (Go)", r#"\.(Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext)\s*\(\s*(ctx\s*,\s*)?(fmt\.Sprintf|"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b[^"]*"\s*\+)"#)
            .d("Formatting SQL with fmt.Sprintf or + allows injection.", "Use `$1`/`?` placeholders.", "db.Query(\"SELECT * FROM users WHERE id = $1\", id)"),
        rule("sqli-ruby", SqlInjection, High, "CWE-89", RB, "SQL with string interpolation (Ruby)", r#"\.(where|find_by_sql|execute|order|select|joins)\s*\(\s*"[^"]*#\{"#)
            .d("Interpolating into ActiveRecord SQL fragments is injectable.", "Use hash conditions or `?` placeholders.", "User.where(\"email = ?\", params[:email])"),
        rule("sqli-csharp", SqlInjection, High, "CWE-89", CS, "SQL built with concatenation (C#)", r#"(?i)(new\s+SqlCommand\s*\(\s*("[^"]*"\s*\+|\$")|(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw)\s*\(\s*(?:\$"|"[^"]*"\s*\+))"#)
            .d("SQL built with + or interpolated strings is injectable.", "Use SqlParameter / FromSqlInterpolated.", "cmd.Parameters.AddWithValue(\"@id\", id);"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ NoSQL Injection Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("nosql-where", NoSqlInjection, Medium, "CWE-943", JS_PY, "MongoDB $where operator", r#"["']?\$where["']?\s*:"#)
            .d("$where executes JavaScript on the database server and is a common injection vector.", "Replace $where with normal query operators.", "db.users.find({ age: { $gt: 18 } })"),
        rule("nosql-js-req", NoSqlInjection, High, "CWE-943", JS, "Request object passed directly to a MongoDB query", r"\.(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|count)\s*\(\s*req\.(body|query|params)\b")
            .d("Passing req.body straight into a query lets attackers send operators like {\"password\": {\"$ne\": null}} to bypass login.",
               "Pick and cast individual fields (String(...)) or use express-mongo-sanitize.",
               "User.findOne({ email: String(req.body.email) })"),
        rule("nosql-py-req", NoSqlInjection, High, "CWE-943", PY, "Request data passed directly to a MongoDB query", r"\.(find|find_one|delete_one|delete_many|update_one|update_many)\s*\(\s*request\.(json|args|form|get_json)")
            .d("Raw request data in a Mongo query allows operator injection.", "Build the filter from validated, typed fields.", r#"users.find_one({"email": str(data["email"])})"#),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ XSS Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("xss-react-dangerously", Xss, Medium, "CWE-79", JS, "dangerouslySetInnerHTML used", r"dangerouslySetInnerHTML\s*=\s*\{")
            .ex(r"(?i)DOMPurify|sanitize|__html:\s*JSON\.stringify")
            .d("Raw HTML rendered with dangerouslySetInnerHTML runs any injected <script>/event handlers.", "Render text normally, or sanitize with DOMPurify first.",
               "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />"),
        rule("xss-innerhtml", Xss, Medium, "CWE-79", JS, "Assignment to innerHTML/outerHTML", r"\.(innerHTML|outerHTML)\s*\+?=[^=]")
            .ex(r#"(?i)DOMPurify|sanitize|=\s*(""|''|``)\s*;?\s*$"#)
            .auto(r"\.innerHTML\s*=", ".textContent =")
            .d("Writing untrusted data to innerHTML executes injected scripts.", "Use textContent for text, or sanitize HTML with DOMPurify.", "el.textContent = userInput;"),
        rule("xss-document-write", Xss, Medium, "CWE-79", WEB, "document.write() usage", r"document\.(write|writeln)\s*\(")
            .d("document.write with dynamic data is a classic DOM XSS sink.", "Create elements with DOM APIs and set textContent.", "const p = document.createElement('p'); p.textContent = msg; document.body.append(p);"),
        rule("xss-vue-vhtml", Xss, Medium, "CWE-79", WEB, "Vue v-html directive", r"\bv-html\s*=")
            .d("v-html renders raw HTML and bypasses Vue's escaping.", "Use {{ }} interpolation or sanitize first.", "<p>{{ comment }}</p>"),
        rule("xss-svelte-html", Xss, Medium, "CWE-79", WEB, "Svelte {@html} block", r"\{@html\s")
            .d("{@html} renders unescaped HTML.", "Render as text or sanitize with DOMPurify.", "<p>{comment}</p>"),
        rule("xss-express-reflected", Xss, High, "CWE-79", JS, "Reflected XSS: request data echoed in response", r"res\.(send|write|end)\s*\(.*req\.(query|params|body)")
            .d("Echoing request parameters into an HTML response executes attacker-supplied scripts in the victim's browser.",
               "Return JSON (res.json) or HTML-escape the value.", "res.json({ q: req.query.q });"),
        rule("xss-php-echo", Xss, High, "CWE-79", PHP, "Reflected XSS: $_GET/$_POST echoed", r"(?i)(echo|print)\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)")
            .auto(r"\$_(GET|POST|REQUEST|COOKIE)(\[[^\]]+\])", "htmlspecialchars($$_${1}${2}, ENT_QUOTES, 'UTF-8')")
            .d("Request data printed without escaping executes injected HTML/JS.", "Wrap output in htmlspecialchars().", "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');"),
        rule("xss-ejs-unescaped", Xss, Medium, "CWE-79", &[Template], "EJS unescaped output <%-", r"<%-")
            .ex(r"include")
            .auto(r"<%-", "<%=")
            .d("<%- outputs raw HTML. <%= escapes it.", "Use <%= unless the value is trusted HTML.", "<p><%= user.name %></p>"),
        rule("xss-handlebars-triple", Xss, Medium, "CWE-79", &[Template], "Handlebars triple-stash {{{ }}}", r"\{\{\{[^}]+\}\}\}")
            .d("Triple braces disable HTML escaping.", "Use {{ value }}.", "<p>{{ comment }}</p>"),
        rule("xss-jinja-safe", Xss, Medium, "CWE-79", &[Template, Py], "Autoescape disabled (|safe / Markup / autoescape false)", r"\|\s*safe\b|\bMarkup\s*\(|autoescape\s*(=\s*False|false)|\{%\s*autoescape\s+false")
            .d("Marking data as safe disables Jinja/Django auto-escaping.", "Remove |safe or sanitize with bleach first.", "{{ comment }}"),
        rule("xss-go-template", Xss, Medium, "CWE-79", GO, "template.HTML/JS/URL type conversion", r"template\.(HTML|JS|URL|HTMLAttr)\s*\(")
            .d("Converting data to template.HTML bypasses html/template escaping.", "Pass plain strings to the template.", "tmpl.Execute(w, data) // with string fields"),
        rule("xss-ruby-raw", Xss, Medium, "CWE-79", RB_TPL, "html_safe / raw() bypasses escaping", r"\.html_safe\b|\braw\s*\(")
            .d("html_safe/raw disable Rails escaping.", "Use sanitize() or plain output.", "<%= sanitize(@comment.body) %>"),
        rule("xss-javascript-url", Xss, Medium, "CWE-79", WEB, "javascript: URL in href", r#"(?i)href\s*=\s*\{?\s*["'`]\s*javascript:"#)
            .d("javascript: URLs execute code and are often combined with user input.", "Use an onClick handler and validate URLs to http(s) only.", "<button onClick={handle}>Go</button>"),
        rule("cmdi-js-exec", CommandInjection, Critical, "CWE-78", JS, "Shell command built from dynamic input", r#"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+|[\w.]*req\.)"#)
            .d("child_process.exec runs a shell. Interpolated input like `; rm -rf /` executes arbitrary commands on your server.",
               "Use execFile/spawn with an argument array (no shell) and validate input against an allow-list.",
               "execFile('convert', [inputPath, outputPath]);"),
        rule("cmdi-js-spawn-shell", CommandInjection, High, "CWE-78", JS, "spawn() with shell: true", r"spawn(Sync)?\s*\([^)]*shell\s*:\s*true")
            .auto(r"shell\s*:\s*true", "shell: false")
            .d("shell:true makes spawn interpret arguments through a shell.", "Remove shell:true and pass arguments as an array.", "spawn('git', ['clone', url]);"),
        rule("cmdi-py-os-system", CommandInjection, High, "CWE-78", PY, "os.system / os.popen usage", r"\bos\.(system|popen)\s*\(")
            .d("os.system/os.popen run commands through the shell; any user input in the string is injectable.",
               "Use subprocess.run([...]) with a list and shell=False.", r#"subprocess.run(["ls", path], check=True)"#),
        rule("cmdi-py-shell-true", CommandInjection, High, "CWE-78", PY, "subprocess with shell=True", r"subprocess\.\w+\s*\(.*shell\s*=\s*True")
            .ex(r#"subprocess\.\w+\s*\(\s*["'][^"'{}%]*["']\s*,"#)
            .d("shell=True passes the command through /bin/sh, enabling injection.", "Pass a list of arguments and drop shell=True.", r#"subprocess.run(["ping", "-c", "1", host])"#),
        rule("cmdi-php", CommandInjection, Critical, "CWE-78", PHP, "Shell execution with request data (PHP)", r"(?i)\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)")
            .d("Request data is passed to a shell function: direct remote command execution.", "Avoid shell calls; if unavoidable use escapeshellarg() and an allow-list.", "system('ping -c 1 ' . escapeshellarg($host));"),
        rule("cmdi-java", CommandInjection, High, "CWE-78", JAVA, "Runtime.exec() usage", r"Runtime\.getRuntime\(\)\.exec\s*\(")
            .d("Runtime.exec with concatenated strings can be abused for command injection.", "Use ProcessBuilder with a fixed command and separate arguments.", "new ProcessBuilder(\"ls\", dir).start();"),
        rule("cmdi-go", CommandInjection, High, "CWE-78", GO, "exec.Command through a shell", r#"exec\.Command\s*\(\s*"(sh|bash|cmd|cmd\.exe|powershell)""#)
            .d("Invoking a shell with -c and dynamic input enables command injection.", "Call the binary directly with separate args.", "exec.Command(\"git\", \"clone\", url)"),
        rule("cmdi-ruby", CommandInjection, High, "CWE-78", RB, "Shell call with interpolation (Ruby)", r#"\b(system|exec|spawn)\s*\(?\s*"[^"]*#\{|`[^`]*#\{"#)
            .d("Interpolated shell commands are injectable.", "Use the multi-argument form: system('ls', dir).", "system(\"ls\", dir)"),
        rule("cmdi-csharp", CommandInjection, Medium, "CWE-78", CS, "Process.Start usage", r"Process\.Start\s*\(")
            .d("Starting processes with user-controlled arguments can lead to command injection.", "Use a fixed executable and ArgumentList.", "psi.ArgumentList.Add(file);"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Code Injection Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("code-js-eval", CodeInjection, High, "CWE-95", JS, "eval() usage", r"(^|[^.\w$])eval\s*\(")
            .d("eval executes strings as code; with any user influence this is remote code execution (server) or XSS (browser).", "Use JSON.parse for data, or a lookup table for dynamic behavior.", "const data = JSON.parse(input);"),
        rule("code-js-new-function", CodeInjection, High, "CWE-95", JS, "new Function() usage", r"new\s+Function\s*\(")
            .d("new Function compiles strings into code, equivalent to eval.", "Avoid dynamic code generation.", "const handlers = { add: (a,b)=>a+b };"),
        rule("code-js-timer-string", CodeInjection, Medium, "CWE-95", JS, "setTimeout/setInterval with string argument", r#"\b(setTimeout|setInterval)\s*\(\s*["'`]"#)
            .d("Passing a string to setTimeout evaluates it like eval.", "Pass a function instead.", "setTimeout(() => run(), 1000);"),
        rule("code-js-vm", CodeInjection, High, "CWE-94", JS, "Node vm module running code", r"\bvm\.(runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(")
            .d("The vm module is NOT a security sandbox; untrusted code can escape it.", "Use an isolated process/container (e.g. isolated-vm) for untrusted code.", "// use isolated-vm or a separate container"),
        rule("code-py-eval", CodeInjection, High, "CWE-95", PY, "eval()/exec() usage", r"(^|[^.\w])(eval|exec)\s*\(")
            .d("eval/exec run arbitrary Python code.", "Use ast.literal_eval for literals or json.loads for data.", "value = ast.literal_eval(text)"),
        rule("code-php-eval", CodeInjection, High, "CWE-95", PHP, "eval()/assert()/create_function()", r"(?i)(^|[^>\w])(eval|assert|create_function)\s*\(")
            .d("These functions execute PHP code from strings.", "Remove dynamic code execution.", "// use a switch/lookup instead of eval"),
        rule("code-php-preg-e", CodeInjection, Critical, "CWE-95", PHP, "preg_replace with /e modifier", r#"preg_replace\s*\(\s*["'].*/[a-z]*e[a-z]*["']"#)
            .d("The /e modifier evaluates the replacement as PHP code.", "Use preg_replace_callback.", "preg_replace_callback($re, fn($m) => strtoupper($m[1]), $s);"),
        rule("code-ruby-eval", CodeInjection, High, "CWE-95", RB, "eval / instance_eval / class_eval", r"\b(eval|instance_eval|class_eval)\b")
            .d("Evaluating strings as Ruby code is dangerous.", "Use public_send with an allow-list.", "obj.public_send(m) if ALLOWED.include?(m)"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ SSTI Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("ssti-flask", TemplateInjection, High, "CWE-1336", PY, "render_template_string() usage", r"render_template_string\s*\(")
            .d("If user input reaches the template string, attackers execute code via {{ config.__class__... }}.", "Use render_template with a file and pass data as variables.", "return render_template('page.html', name=name)"),
        rule("ssti-jinja-request", TemplateInjection, High, "CWE-1336", PY, "Template built from request data", r"(Template|from_string)\s*\(.*request\.")
            .d("Compiling a template from user input enables server-side template injection.", "Never build templates from input; pass input as context.", "tmpl.render(name=request.args['name'])"),
        rule("ssti-js", TemplateInjection, High, "CWE-1336", JS, "Template engine rendering request data as a template", r"\b(ejs|pug|jade|handlebars|Handlebars|nunjucks|mustache|Mustache)\.(render|compile|renderString)\s*\(\s*req\.")
            .d("Rendering request input as a template allows code execution.", "Render a fixed template and pass input as data.", "res.render('page', { name: req.query.name });"),
        rule("ssti-java", TemplateInjection, Medium, "CWE-1336", JAVA, "Dynamic template evaluation (Java)", r"Velocity\.evaluate\s*\(|new\s+Template\s*\(.*new\s+StringReader")
            .d("Evaluating dynamic templates can lead to RCE.", "Load templates from trusted files only.", "// use fixed templates"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Path Traversal Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("path-js", PathTraversal, High, "CWE-22", JS, "File access with request input", r"(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile|download|readdir|readdirSync)\s*\(.*req\.(query|params|body)")
            .ex(r"basename")
            .d("Attackers can pass ../../etc/passwd to read or overwrite arbitrary files.", "Resolve the path, verify it stays inside an allowed directory, or map IDs to files.",
               "const p = path.resolve(BASE, path.basename(req.params.name));\nif (!p.startsWith(BASE)) return res.sendStatus(400);"),
        rule("path-js-join", PathTraversal, Medium, "CWE-22", JS, "path.join/resolve with request input", r"path\.(join|resolve)\s*\(.*req\.(query|params|body)")
            .ex(r"basename")
            .d("path.join does not stop ../ sequences.", "Use path.basename() and check the result starts with the base directory.", "const p = path.join(BASE, path.basename(name));"),
        rule("path-python", PathTraversal, High, "CWE-22", PY, "File access with request input (Python)", r"(open|send_file|send_from_directory|os\.path\.join|FileResponse)\s*\(.*request\.(args|form|GET|POST|values|files|json|query_params)")
            .ex(r"secure_filename|basename")
            .d("User-controlled paths allow reading arbitrary files.", "Use werkzeug.secure_filename and keep files in one directory.", "send_from_directory(UPLOADS, secure_filename(name))"),
        rule("lfi-php", PathTraversal, Critical, "CWE-98", PHP, "File inclusion with request input (LFI/RFI)", r"(?i)\b(include|require|include_once|require_once)\b\s*\(?.*\$_(GET|POST|REQUEST|COOKIE)")
            .d("Including a file chosen by the user lets attackers execute arbitrary PHP or read files.", "Map allowed page names to files with an allow-list.", "$pages = ['home'=>'home.php']; include $pages[$_GET['p']] ?? 'home.php';"),
        rule("path-php", PathTraversal, High, "CWE-22", PHP, "File function with request input (PHP)", r"(?i)\b(file_get_contents|fopen|readfile|file|unlink|file_put_contents)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)")
            .d("User-controlled file paths allow reading/writing arbitrary files.", "Use basename() and a fixed base directory.", "readfile(__DIR__.'/files/'.basename($_GET['f']));"),
        rule("path-java", PathTraversal, High, "CWE-22", JAVA, "File access with request parameter (Java)", r"new\s+File(InputStream|Reader|OutputStream)?\s*\(.*request\.getParameter")
            .d("Unvalidated file paths allow directory traversal.", "Normalize and verify the canonical path stays under a base dir.", "if (!f.getCanonicalPath().startsWith(BASE)) throw ..."),
        rule("path-go", PathTraversal, High, "CWE-22", GO, "File access with request input (Go)", r"(os\.Open|os\.ReadFile|http\.ServeFile|ioutil\.ReadFile)\s*\(.*(URL\.Query|FormValue|Param\()")
            .d("Request input used as a file path enables traversal.", "Use filepath.Base and a fixed root, or http.FS with a restricted dir.", "os.Open(filepath.Join(root, filepath.Base(name)))"),
        rule("upload-unrestricted-php", PathTraversal, Medium, "CWE-434", PHP, "File upload without visible validation", r"move_uploaded_file\s*\(")
            .ex(r"(?i)extension|mime|finfo|pathinfo")
            .d("Uploading files without type checks can let attackers upload a .php web shell.", "Validate extension + MIME, rename files, store outside the web root.", "$ext = pathinfo($name, PATHINFO_EXTENSION); if (!in_array($ext, ['png','jpg'])) die();"),
        rule("upload-multer-nolimits", PathTraversal, Low, "CWE-434", JS, "multer upload without limits/fileFilter", r"multer\s*\(\s*\{[^}]*\bdest\b")
            .ex(r"limits|fileFilter")
            .d("Unlimited uploads allow disk-filling DoS and dangerous file types.", "Add limits and a fileFilter.", "multer({ dest, limits: { fileSize: 5e6 }, fileFilter })"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ SSRF Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("ssrf-js", Ssrf, High, "CWE-918", JS, "Outgoing request to a user-supplied URL", r"\b(fetch|axios(\.(get|post|put|delete|request|head))?|got|needle|http\.get|https\.get|http\.request|https\.request|request)\s*\(\s*(req\.(query|body|params)|`[^`]*\$\{\s*req\.)")
            .d("Fetching a URL chosen by the user lets attackers reach internal services and cloud metadata (169.254.169.254) to steal credentials.",
               "Allow-list hostnames, block private IP ranges, and disable redirects.",
               "const u = new URL(input); if (!ALLOWED_HOSTS.has(u.hostname)) throw new Error('blocked');"),
        rule("ssrf-python", Ssrf, High, "CWE-918", PY, "Outgoing request to a user-supplied URL (Python)", r"(requests\.(get|post|put|delete|head|request)|urlopen|httpx\.(get|post))\s*\(.*request\.(args|form|json|GET|POST|values|get_json|query_params)")
            .d("User-controlled URLs allow requests to internal networks.", "Validate scheme/host against an allow-list and block private IPs.", "if urlparse(u).hostname not in ALLOWED: abort(400)"),
        rule("ssrf-php", Ssrf, High, "CWE-918", PHP, "cURL with user-supplied URL", r"(?i)curl_(init|setopt)\s*\(.*\$_(GET|POST|REQUEST)")
            .d("cURL to a user-chosen URL enables SSRF (and file:// reads).", "Allow-list hosts and restrict protocols with CURLOPT_PROTOCOLS.", "curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);"),
        rule("ssrf-go", Ssrf, High, "CWE-918", GO, "HTTP request to user-supplied URL (Go)", r"http\.(Get|Post|NewRequest)\s*\(.*(URL\.Query|FormValue)")
            .d("Requests to user URLs enable SSRF.", "Validate host and block internal ranges with a custom Dialer.", "// check u.Hostname() against allow-list"),
        rule("ssrf-java", Ssrf, High, "CWE-918", JAVA, "URL built from request parameter (Java)", r"new\s+URL\s*\(\s*request\.getParameter")
            .d("Opening a connection to a user-chosen URL enables SSRF.", "Allow-list hosts.", "if (!ALLOWED.contains(url.getHost())) throw ..."),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Open Redirect Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("redirect-js", OpenRedirect, Medium, "CWE-601", JS, "Redirect to user-supplied URL", r"res\.redirect\s*\(\s*(\d+\s*,\s*)?req\.(query|body|params)")
            .d("Attackers craft links on your domain that redirect to phishing sites.", "Only redirect to relative paths or allow-listed hosts.", "const to = req.query.next?.startsWith('/') ? req.query.next : '/';"),
        rule("redirect-js-dom", OpenRedirect, Medium, "CWE-601", JS, "Client-side redirect from URL parameter", r"(window\.)?location(\.href)?\s*=[^=].*(searchParams\.get|location\.(search|hash)|router\.query|useSearchParams)")
            .d("Redirecting to a URL from the query string enables phishing and javascript: XSS.", "Validate the target is a relative path.", "if (next.startsWith('/') && !next.startsWith('//')) location.href = next;"),
        rule("redirect-python", OpenRedirect, Medium, "CWE-601", PY, "Redirect to user-supplied URL (Python)", r"redirect\s*\(\s*request\.(args|form|GET|POST)")
            .d("Unvalidated redirect target.", "Use url_has_allowed_host_and_scheme (Django) or check for relative paths.", "if url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}): ..."),
        rule("redirect-php", OpenRedirect, Medium, "CWE-601", PHP, "Location header from request data", r#"(?i)header\s*\(\s*["']Location:.*\$_(GET|POST|REQUEST)"#)
            .d("Redirect target taken from the request.", "Allow-list redirect destinations.", "header('Location: /dashboard');"),
        rule("redirect-java", OpenRedirect, Medium, "CWE-601", JAVA, "sendRedirect with request parameter", r"sendRedirect\s*\(\s*request\.getParameter")
            .d("Unvalidated redirect.", "Allow-list destinations.", "response.sendRedirect(\"/home\");"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ XXE Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("xxe-java", Xxe, Medium, "CWE-611", JAVA, "XML parser factory (verify XXE protections)", r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(")
            .ex(r"disallow-doctype-decl|SUPPORT_DTD")
            .d("Java XML parsers resolve external entities by default, allowing file reads and SSRF via crafted XML.",
               "Disable DOCTYPEs on the factory.", "dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);"),
        rule("xxe-python-lxml", Xxe, High, "CWE-611", PY, "lxml parser with entity resolution", r"resolve_entities\s*=\s*True|no_network\s*=\s*False")
            .auto(r"resolve_entities\s*=\s*True", "resolve_entities=False")
            .d("Entity resolution enables XXE.", "Set resolve_entities=False or use defusedxml.", "etree.XMLParser(resolve_entities=False)"),
        rule("xxe-python-stdlib", Xxe, Low, "CWE-611", PY, "Standard library XML parser on untrusted data", r"^\s*(from|import)\s+xml\.(etree|dom|sax)")
            .d("Python's stdlib XML modules are vulnerable to billion-laughs DoS.", "Use defusedxml for untrusted XML.", "import defusedxml.ElementTree as ET"),
        rule("xxe-php", Xxe, High, "CWE-611", PHP, "PHP XML external entity loading enabled", r"(?i)LIBXML_NOENT|libxml_disable_entity_loader\s*\(\s*false")
            .d("LIBXML_NOENT substitutes external entities (XXE).", "Remove LIBXML_NOENT.", "$doc->loadXML($xml, LIBXML_NONET);"),
        rule("xxe-js", Xxe, High, "CWE-611", JS, "libxmljs with noent: true", r"noent\s*:\s*true")
            .auto(r"noent\s*:\s*true", "noent: false")
            .d("noent:true expands external entities.", "Set noent:false.", "libxmljs.parseXml(xml, { noent: false })"),
        rule("xxe-csharp", Xxe, High, "CWE-611", CS, "DtdProcessing.Parse enabled", r"DtdProcessing\s*=\s*DtdProcessing\.Parse")
            .auto(r"DtdProcessing\.Parse", "DtdProcessing.Prohibit")
            .d("Parsing DTDs enables XXE.", "Use DtdProcessing.Prohibit.", "settings.DtdProcessing = DtdProcessing.Prohibit;"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Deserialization Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("deser-pickle", Deserialization, High, "CWE-502", PY, "pickle/dill/shelve deserialization", r"\b(pickle|cPickle|dill|shelve|joblib)\.(loads?|open)\s*\(")
            .ex(r#"\.(?:loads?|open)\s*\(\s*(?:[A-Z][A-Z0-9_]*\s*[,)]|["'][^"']*["']|open\(\s*(?:[A-Z][A-Z0-9_]*|["'][^"']*["']))"#)
            .d("Unpickling untrusted data executes arbitrary code.", "Use JSON for untrusted data.", "data = json.loads(raw)"),
        rule("deser-yaml-load", Deserialization, High, "CWE-502", PY, "yaml.load without SafeLoader", r"\byaml\.load\s*\(")
            .ex(r"SafeLoader|CSafeLoader|safe_load")
            .auto(r"yaml\.load\s*\(([^,()]+)\)", "yaml.safe_load(${1})")
            .d("yaml.load can construct arbitrary Python objects (RCE).", "Use yaml.safe_load.", "cfg = yaml.safe_load(f)"),
        rule("deser-yaml-unsafe", Deserialization, High, "CWE-502", PY, "Unsafe YAML loader", r"yaml\.unsafe_load|Loader\s*=\s*yaml\.(Loader|UnsafeLoader|FullLoader)")
            .d("Unsafe loaders allow object construction from YAML.", "Use yaml.safe_load.", "yaml.safe_load(text)"),
        rule("deser-php", Deserialization, High, "CWE-502", PHP, "unserialize() usage", r"(?i)\bunserialize\s*\(")
            .d("unserialize on attacker input enables PHP object injection (often RCE).", "Use json_decode.", "$data = json_decode($raw, true);"),
        rule("deser-java", Deserialization, High, "CWE-502", JAVA, "Java native deserialization", r"new\s+ObjectInputStream\s*\(|new\s+XMLDecoder\s*\(")
            .d("Java deserialization of untrusted data is a common RCE vector.", "Use JSON with explicit types, or an ObjectInputFilter allow-list.", "ois.setObjectInputFilter(filter);"),
        rule("deser-node-serialize", Deserialization, Critical, "CWE-502", JS, "node-serialize library (known RCE)", r#"require\(\s*["']node-serialize["']\s*\)|from\s+["']node-serialize["']|\bserialize\.unserialize\s*\("#)
            .d("node-serialize's unserialize executes functions embedded in data (CVE-2017-5941).", "Remove node-serialize; use JSON.", "JSON.parse(cookie)"),
        rule("deser-csharp", Deserialization, High, "CWE-502", CS, "Dangerous .NET deserializer", r"BinaryFormatter|LosFormatter|NetDataContractSerializer|TypeNameHandling\s*=\s*TypeNameHandling\.(All|Auto|Objects)")
            .d("These serializers allow type confusion leading to RCE.", "Use System.Text.Json without polymorphic type handling.", "JsonSerializer.Deserialize<Dto>(json)"),
        rule("deser-ruby", Deserialization, High, "CWE-502", RB, "Marshal.load / YAML.load", r"Marshal\.load|YAML\.load\s*\(")
            .ex(r"safe")
            .d("Marshal/YAML.load on untrusted data can execute code.", "Use JSON or YAML.safe_load.", "YAML.safe_load(str)"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Auth & JWT Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("jwt-alg-none", AuthJwt, Critical, "CWE-347", CODE, "JWT 'none' algorithm allowed", r#"(?i)algorithms?\s*[:=]\s*\[?[^\]\n]*["']none["']"#)
            .d("Accepting alg=none means tokens are not verified at all: anyone can forge an admin token.", "Allow only a specific algorithm (HS256/RS256).", "jwt.verify(token, secret, { algorithms: ['HS256'] });"),
        rule("jwt-decode-no-verify", AuthJwt, Medium, "CWE-347", JS, "jwt.decode() does not verify signatures", r"\bjwt\.decode\s*\(")
            .d("jsonwebtoken's decode() only base64-decodes. Using it for auth decisions lets attackers forge tokens.", "Use jwt.verify() for anything security related.", "const payload = jwt.verify(token, process.env.JWT_SECRET!);"),
        rule("jwt-py-no-verify", AuthJwt, Critical, "CWE-347", PY, "JWT signature verification disabled", r#"(?i)["']verify_signature["']\s*:\s*False|jwt\.decode\s*\(.*verify\s*=\s*False"#)
            .auto(r#"(["']verify_signature["']\s*:\s*)False"#, "${1}True")
            .d("Verification is disabled, so any forged token is accepted.", "Always verify signatures.", r#"jwt.decode(token, key, algorithms=["HS256"])"#),
        rule("jwt-hardcoded-secret-js", AuthJwt, High, "CWE-798", JS, "Hardcoded JWT signing secret", r#"\bjwt\.(sign|verify)\s*\([^,]+,\s*["'][^"']+["']"#)
            .auto(r#"(jwt\.(sign|verify)\s*\([^,]+,\s*)["'][^"']+["']"#, "${1}process.env.JWT_SECRET!")
            .d("With the signing secret in source, anyone can mint valid tokens for any user.", "Load a long random secret from the environment.", "jwt.sign(payload, process.env.JWT_SECRET!, { expiresIn: '1h' });"),
        rule("jwt-hardcoded-secret-py", AuthJwt, High, "CWE-798", PY, "Hardcoded JWT signing secret (Python)", r#"jwt\.(encode|decode)\s*\([^,]+,\s*["'][^"']+["']"#)
            .auto(r#"(jwt\.(encode|decode)\s*\([^,]+,\s*)["'][^"']+["']"#, r#"${1}os.environ["JWT_SECRET"]"#)
            .d("Hardcoded signing secret allows token forgery.", "Use an environment variable.", r#"jwt.encode(payload, os.environ["JWT_SECRET"], algorithm="HS256")"#),
        rule("auth-plaintext-password-compare", AuthJwt, High, "CWE-256", CODE, "Plaintext password comparison", r"(?i)[\w.\[\]']*password\w*['\]]*\s*(===|==|!==|!=)\s*[\w.\[\]']*password")
            .ex(r"(?i)confirm|repeat|retype|length|null|undefined|None|hash|bcrypt|compare|verify|new_?password|old_?password|current_?password|password_?code|otp|\bpin\b")
            .d("Comparing passwords directly means they are stored in plaintext (or can be). A DB leak exposes every user's password.",
               "Store bcrypt/argon2 hashes and compare with the library's constant-time verify.", "const ok = await bcrypt.compare(input, user.passwordHash);"),
        rule("auth-weak-bcrypt", AuthJwt, Medium, "CWE-916", JS, "bcrypt cost factor below 10", r"bcrypt\.(hash|hashSync|genSalt|genSaltSync)\s*\([^)]*\b[1-9]\s*\)")
            .auto(r"(bcrypt\.(hash|hashSync|genSalt|genSaltSync)\s*\([^)]*\b)[1-9](\s*\))", "${1}12${3}")
            .d("Low bcrypt cost makes password cracking fast.", "Use a cost of at least 12.", "await bcrypt.hash(pw, 12);"),
        rule("auth-token-localstorage", AuthJwt, Low, "CWE-922", JS, "Auth token stored in localStorage", r#"(?i)localStorage\.setItem\s*\(\s*["'](token|jwt|access_?token|auth_?token|id_?token|refresh_?token|session)["']"#)
            .d("Any XSS can read localStorage and steal the session token.", "Use httpOnly, Secure, SameSite cookies for session tokens.", "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"),
        rule("auth-client-side-role", AuthJwt, High, "CWE-602", JS, "Authorization decided on the client", r#"(?i)localStorage\.getItem\s*\(\s*["'](isAdmin|is_admin|role|userRole|admin|isLoggedIn|isAuthenticated|plan|isPro|isPremium)["']"#)
            .d("Roles/flags read from localStorage can be edited by any user in DevTools (e.g. set isAdmin=true). Common in AI-generated apps.",
               "Enforce roles on the server / in database policies; the client should only reflect them.", "// server: if (session.user.role !== 'admin') return 403"),
        rule("auth-csrf-disabled", AuthJwt, Medium, "CWE-352", CODE_CFG, "CSRF protection disabled", r"@csrf_exempt|csrf\(\)\.disable\(\)|csrf\s*\(\s*\w*\s*->\s*\w*\.disable\(\)\s*\)|WTF_CSRF_ENABLED\s*=\s*False")
            .d("Without CSRF protection, other sites can submit authenticated requests on behalf of logged-in users.", "Keep CSRF enabled for cookie-authenticated endpoints.", "# remove @csrf_exempt and send the CSRF token"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Access Control Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("ac-firebase-open-rules", AccessControl, Critical, "CWE-284", FB_RULES, "Firebase rules allow public read/write", r"allow\s+(read|write|read\s*,\s*write|write\s*,\s*read)\s*:\s*if\s+true")
            .d("Anyone on the internet can read or wipe your Firestore/Storage data.", "Require authentication AND ownership checks. Note: `request.auth != null` alone still lets every user read everyone's data, so this is not auto-fixed.", "allow read, write: if request.auth != null && request.auth.uid == userId;"),
        rule("ac-firebase-rtdb-open", AccessControl, Critical, "CWE-284", CFG, "Realtime Database rules are public", r#""\.(read|write)"\s*:\s*(true|"true")"#)
            .d("Public RTDB rules expose the whole database.", "Require auth and restrict each user to their own data (rules depend on your data layout, so this is not auto-fixed).", r#""users": { "$uid": { ".read": "$uid === auth.uid", ".write": "$uid === auth.uid" } }"#),
        rule("ac-supabase-rls-disabled", AccessControl, High, "CWE-284", SQLF, "Row Level Security disabled", r"(?i)disable\s+row\s+level\s+security")
            .auto(r"(?i)disable(\s+row\s+level\s+security)", "enable${1}")
            .d("Without RLS, the public anon key can read/modify every row in the table.", "Enable RLS and add per-user policies.", "alter table profiles enable row level security;"),
        rule("ac-supabase-policy-true", AccessControl, High, "CWE-284", SQLF, "RLS policy lets anyone write or change rows", r"(?i)using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)")
            .ex(r"(?i)\bfor\s+select\b")
            .d("A policy of `true` for insert/update/delete (or all commands) lets every visitor with your public key create, change or delete rows.", "Restrict writes to the owner.", "create policy \"own rows\" on profiles for update using (auth.uid() = user_id);"),
        rule("ac-supabase-public-read", AccessControl, Low, "CWE-284", SQLF, "Table is readable by everyone (public select policy)", r"(?i)\bfor\s+select\b.*using\s*\(\s*true\s*\)")
            .d("Anyone can read every row of this table. That's fine for public content (blog posts, products) but a leak for anything personal.", "If the table holds private data, restrict reads to the owner.", "create policy \"own rows\" on orders for select using (auth.uid() = user_id);"),
        rule("ac-idor", AccessControl, Low, "CWE-639", CODE, "Object fetched by ID from request (check ownership)", r"(findById|findByPk|findUnique|get_object_or_404|objects\.get)\s*\(.*(req\.params|req\.query|request\.args|kwargs\[)")
            .d("If ownership isn't checked, users can access others' records by changing the ID (IDOR).", "Filter by both id AND the current user's id.", "Order.findOne({ _id: req.params.id, userId: req.user.id })"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Crypto Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("crypto-weak-hash-js", Crypto, Medium, "CWE-328", JS, "Weak hash algorithm (MD5/SHA1)", r#"createHash\s*\(\s*["'](md5|sha1)["']"#)
            .auto(r#"createHash\s*\(\s*["'](md5|sha1)["']"#, r#"createHash("sha256""#)
            .d("MD5 and SHA-1 are broken for collision resistance.", "Use SHA-256+ (and bcrypt/argon2 for passwords).", "crypto.createHash('sha256')"),
        rule("crypto-weak-hash-py", Crypto, Medium, "CWE-328", PY, "Weak hash algorithm (MD5/SHA1)", r"hashlib\.(md5|sha1)\s*\(")
            .ex(r"usedforsecurity\s*=\s*False")
            .auto(r"hashlib\.(md5|sha1)\s*\(", "hashlib.sha256(")
            .d("MD5/SHA-1 are cryptographically broken.", "Use hashlib.sha256 (bcrypt/argon2 for passwords).", "hashlib.sha256(data).hexdigest()"),
        rule("crypto-weak-password-hash-php", Crypto, High, "CWE-916", PHP, "Password hashed with MD5/SHA1", r"(?i)\b(md5|sha1)\s*\(\s*\$\w*pass")
            .auto(r"(?i)\b(md5|sha1)\s*\(\s*(\$\w+)\s*\)", "password_hash(${2}, PASSWORD_DEFAULT)")
            .d("MD5/SHA1 password hashes crack in seconds. (Update login to use password_verify after this fix.)", "Use password_hash/password_verify.", "password_hash($password, PASSWORD_DEFAULT)"),
        rule("crypto-weak-hash-java", Crypto, Medium, "CWE-328", JAVA, "Weak MessageDigest algorithm", r#"MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)""#)
            .auto(r#"MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-?1)""#, r#"MessageDigest.getInstance("SHA-256""#)
            .d("MD5/SHA-1 are broken.", "Use SHA-256.", "MessageDigest.getInstance(\"SHA-256\")"),
        rule("crypto-weak-hash-go", Crypto, Medium, "CWE-328", GO, "Weak hash (crypto/md5, crypto/sha1)", r"\b(md5|sha1)\.(New|Sum)\s*\(")
            .d("MD5/SHA-1 are broken.", "Use crypto/sha256.", "sha256.Sum256(data)"),
        rule("crypto-weak-cipher", Crypto, High, "CWE-327", CODE, "Weak cipher or ECB mode", r#"(?i)["'](des|3des|des-ede3?|des-cbc|rc4|rc2|bf-cbc|blowfish|aes-\d+-ecb)["']|AES/ECB|Cipher\.getInstance\s*\(\s*"(AES|DES)"\s*\)|MODE_ECB|createCipher\s*\("#)
            .d("DES/RC4 are broken and ECB mode leaks patterns. createCipher() derives keys insecurely.", "Use AES-256-GCM with a random IV via createCipheriv.", "crypto.createCipheriv('aes-256-gcm', key, iv)"),
        rule("crypto-insecure-random-js", Crypto, Medium, "CWE-338", JS, "Math.random() used for security values", r"(?i)(token|secret|passw|otp|nonce|salt|session|apikey|api_key|reset|invite|verif).*Math\.random\s*\(|Math\.random\s*\(.*(token|secret|passw|otp|nonce|salt|session)")
            .d("Math.random is predictable; tokens/OTPs derived from it can be guessed.", "Use crypto.randomBytes / crypto.randomUUID / crypto.getRandomValues.", "const token = crypto.randomBytes(32).toString('hex');"),
        rule("crypto-insecure-random-py", Crypto, Medium, "CWE-338", PY, "random module used for security values", r"(?i)(token|secret|passw|otp|nonce|salt|session|reset|code).*\brandom\.(random|randint|choice|choices|randrange|getrandbits)\s*\(")
            .d("The random module is not cryptographically secure.", "Use the secrets module.", "token = secrets.token_urlsafe(32)"),
        rule("crypto-tls-js", Crypto, High, "CWE-295", JS, "TLS certificate validation disabled", r"rejectUnauthorized\s*:\s*false")
            .auto(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true")
            .d("Disabling certificate checks allows man-in-the-middle attacks.", "Keep validation on; add the CA if using self-signed certs.", "new https.Agent({ ca: fs.readFileSync('ca.pem') })"),
        rule("crypto-tls-env", Crypto, High, "CWE-295", ANY, "NODE_TLS_REJECT_UNAUTHORIZED=0", r#"NODE_TLS_REJECT_UNAUTHORIZED["']?\]?\s*[=:]\s*["']?0"#)
            .d("Globally disables TLS verification for the whole Node process.", "Remove it.", "// delete NODE_TLS_REJECT_UNAUTHORIZED"),
        rule("crypto-tls-python", Crypto, High, "CWE-295", PY, "requests with verify=False", r"\bverify\s*=\s*False")
            .auto(r"\bverify\s*=\s*False", "verify=True")
            .d("verify=False disables certificate validation (MITM).", "Remove it or point verify to a CA bundle.", "requests.get(url, verify=True)"),
        rule("crypto-tls-go", Crypto, High, "CWE-295", GO, "InsecureSkipVerify: true", r"InsecureSkipVerify\s*:\s*true")
            .auto(r"InsecureSkipVerify\s*:\s*true", "InsecureSkipVerify: false")
            .d("Skips certificate verification.", "Set to false and configure RootCAs.", "&tls.Config{RootCAs: pool}"),
        rule("crypto-tls-java", Crypto, High, "CWE-295", JAVA, "Trust-all certificates / hostname verifier", r"(?i)TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|getAcceptedIssuers\(\)\s*\{\s*return\s+null")
            .d("Trust-all managers disable TLS security.", "Use the default TrustManager.", "// use default SSLContext"),
        rule("crypto-tls-php", Crypto, High, "CWE-295", PHP, "cURL SSL verification disabled", r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(false|0)")
            .auto(r"(CURLOPT_SSL_VERIFYPEER\s*,\s*)(false|0)", "${1}true")
            .d("Disables certificate validation.", "Enable verification.", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"),
        rule("crypto-cleartext-http", Crypto, Low, "CWE-319", CODE, "Cleartext HTTP URL", r#"["'`]http://[a-zA-Z0-9]"#)
            .ex(r"(?i)localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(com|org|net)|schemas?\.|w3\.org|xmlns|\.local\b|\[::1\]|//10\.|//192\.168\.|//172\.(1[6-9]|2\d|3[01])\.|apache\.org|openxmlformats|purl\.org|xml\.org|json-schema|svg|dtd")
            .auto(r#"(["'`])http://"#, "${1}https://")
            .d("Data sent over plain HTTP can be read and modified in transit.", "Use HTTPS.", "fetch('https://api.example.com')"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Misconfiguration Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("misconfig-cors-reflect", Misconfig, High, "CWE-942", JS, "CORS reflects any origin (origin: true)", r"\borigin\s*:\s*true\b")
            .d("origin: true echoes back whatever site is calling. With credentials, any website can make logged-in requests and read the responses.", "Allow-list your own frontend origins.", "cors({ origin: ['https://app.example.com'], credentials: true })"),
        rule("misconfig-cors-wildcard", Misconfig, Low, "CWE-942", CODE_CFG, "CORS allows any origin", r#"(?i)Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|\borigin\s*:\s*["']\*["']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*["']\*["']|@CrossOrigin\s*\(\s*(origins\s*=\s*)?"\*"|AllowAnyOrigin\s*\(\s*\)"#)
            .d("Any website can call your API from a visitor's browser. Combined with credentials this leaks user data.", "Allow-list your frontend origins.", "cors({ origin: ['https://app.example.com'], credentials: true })"),
        rule("misconfig-cors-default", Misconfig, Medium, "CWE-942", JS, "cors() with default (allow all) config", r"\bcors\s*\(\s*\)")
            .auto(r"\bcors\s*\(\s*\)", "cors({ origin: process.env.ALLOWED_ORIGIN })")
            .d("cors() with no options reflects Access-Control-Allow-Origin: * for every route.", "Pass an explicit origin allow-list.", "app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));"),
        rule("misconfig-django-debug", Misconfig, Medium, "CWE-489", PY, "DEBUG = True", r"^\s*DEBUG\s*=\s*True")
            .auto(r"DEBUG\s*=\s*True", "DEBUG = False")
            .d("Debug mode exposes stack traces, settings and SQL to visitors.", "Disable in production (read from env).", "DEBUG = os.environ.get('DEBUG') == '1'"),
        rule("misconfig-flask-debug", Misconfig, High, "CWE-489", PY, "Flask app run with debug=True", r"\.run\s*\(.*debug\s*=\s*True")
            .auto(r"debug\s*=\s*True", "debug=False")
            .d("The Werkzeug debugger allows remote code execution from the browser.", "Never enable debug in deployed apps.", "app.run(debug=False)"),
        rule("misconfig-php-display-errors", Misconfig, Low, "CWE-209", &[Php, Config], "display_errors enabled", r#"(?i)display_errors["']?\s*(,|=)\s*["']?(1|on|true)"#)
            .d("Errors shown to users leak paths and internals.", "Log errors instead of displaying them.", "ini_set('display_errors', '0');"),
        rule("misconfig-stack-trace-leak", Misconfig, Low, "CWE-209", JS, "Stack trace sent to client", r"res\.[^;]*\b(err|error|e)\.stack")
            .d("Stack traces reveal file paths, libraries and logic.", "Log details server-side; return a generic message.", "res.status(500).json({ error: 'Internal error' });"),
        rule("misconfig-cookie-httponly", Misconfig, Medium, "CWE-1004", JS, "Cookie httpOnly disabled", r"(?i)httpOnly\s*:\s*false")
            .auto(r"(?i)httpOnly\s*:\s*false", "httpOnly: true")
            .d("Cookies readable by JavaScript can be stolen with XSS.", "Set httpOnly: true for session cookies.", "{ httpOnly: true, secure: true, sameSite: 'lax' }"),
        rule("misconfig-cookie-secure", Misconfig, Low, "CWE-614", JS, "Cookie secure flag disabled", r"(?i)cookie.*\bsecure\s*:\s*false|^\s*secure\s*:\s*false")
            .ex(r"(?i)smtp|mail|port|transport")
            .auto(r"(?i)\bsecure\s*:\s*false", "secure: process.env.NODE_ENV === 'production'")
            .d("Cookies without Secure are sent over plain HTTP.", "Enable secure in production.", "secure: process.env.NODE_ENV === 'production'"),
        rule("misconfig-cookie-py", Misconfig, Medium, "CWE-614", PY, "Insecure cookie settings", r"(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY)\s*=\s*False")
            .auto(r"=\s*False", "= True")
            .d("Session/CSRF cookies without Secure/HttpOnly can be intercepted or stolen.", "Set them to True.", "SESSION_COOKIE_SECURE = True"),
        rule("misconfig-graphql-introspection", Misconfig, Low, "CWE-200", JS, "GraphQL introspection enabled", r"introspection\s*:\s*true")
            .auto(r"introspection\s*:\s*true", "introspection: process.env.NODE_ENV !== 'production'")
            .d("Introspection gives attackers a full map of your API.", "Disable in production.", "introspection: process.env.NODE_ENV !== 'production'"),
        rule("misconfig-next-remote-images", Misconfig, Low, "CWE-918", JS, "next/image allows any remote host", r#"hostname\s*:\s*["']\*\*?["']"#)
            .d("A wildcard image host lets anyone use your image optimizer as a proxy (bandwidth abuse, SSRF-like behavior).", "List the exact domains.", "remotePatterns: [{ protocol: 'https', hostname: 'cdn.example.com' }]"),
        rule("misconfig-sourcemaps", Misconfig, Low, "CWE-540", JS, "Production browser source maps enabled", r"productionBrowserSourceMaps\s*:\s*true")
            .auto(r"productionBrowserSourceMaps\s*:\s*true", "productionBrowserSourceMaps: false")
            .d("Shipping source maps publishes your original source code.", "Disable them.", "productionBrowserSourceMaps: false"),
        rule("misconfig-csp-disabled", Misconfig, Medium, "CWE-693", JS, "Content-Security-Policy disabled in helmet", r"contentSecurityPolicy\s*:\s*false")
            .d("Without CSP, any XSS gets full power.", "Configure a CSP instead of disabling it.", "helmet({ contentSecurityPolicy: { directives: {...} } })"),
        rule("misconfig-express-static-root", Misconfig, Medium, "CWE-538", JS, "Serving the project root as static files", r#"express\.static\s*\(\s*(__dirname|["']\.\/?["'])\s*\)"#)
            .d("Serving the project root exposes .env, source code and config files.", "Serve only a dedicated public/ folder.", "app.use(express.static(path.join(__dirname, 'public')));"),
        rule("misconfig-chmod-777", Misconfig, Medium, "CWE-732", ANY, "World-writable permissions (777)", r"(?i)chmod\s*(\(|\s)[^)\n]*\b0?o?777\b")
            .d("777 lets any user on the system modify the files.", "Use least privilege (e.g. 644/755).", "chmod 755 script.sh"),
        rule("misconfig-php-url-include", Misconfig, High, "CWE-98", CFG, "allow_url_include enabled", r"(?i)allow_url_include\s*=\s*(on|1|true)")
            .d("Allows remote file inclusion.", "Set allow_url_include = Off.", "allow_url_include = Off"),
        rule("misconfig-docker-latest", Misconfig, Low, "CWE-1104", DOCKER, "Docker base image not pinned", r"(?i)^\s*FROM\s+\S+:latest\b|^\s*FROM\s+[^:\s@]+\s*$")
            .d("Unpinned images change silently and can pull in vulnerabilities.", "Pin a specific version or digest.", "FROM node:20.11-alpine"),
        rule("misconfig-docker-secret-env", Misconfig, High, "CWE-798", DOCKER, "Secret baked into Docker image", r"(?i)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE)\w*[\s=]+\S+")
            .d("ENV/ARG values are stored in image layers and visible to anyone who pulls the image.", "Pass secrets at runtime or use BuildKit secrets.", "RUN --mount=type=secret,id=npmrc ..."),
        rule("misconfig-curl-pipe-shell", Misconfig, Medium, "CWE-494", DOCKER_SH, "curl | sh (unverified remote script)", r"(?i)(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba)?sh")
            .d("Piping remote scripts into a shell runs unverified code.", "Download, verify checksum, then run.", "curl -o install.sh URL && sha256sum -c sums && sh install.sh"),
        rule("misconfig-k8s-privileged", Misconfig, High, "CWE-250", CFG, "Privileged container", r"privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true")
            .auto(r"(privileged|allowPrivilegeEscalation)\s*:\s*true", "${1}: false")
            .d("Privileged containers can take over the host node.", "Disable privilege.", "securityContext: { privileged: false, allowPrivilegeEscalation: false }"),
        rule("misconfig-gha-injection", Misconfig, High, "CWE-78", CFG, "GitHub Actions script injection", r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|discussion)\.(?:[\w]+\.)*(title|body|message|name|ref|label)\b")
            .ex(r"^\s*-?\s*[A-Za-z_][A-Za-z0-9_]*\s*:\s*\$\{\{|base\.ref")
            .d("Untrusted PR/issue text interpolated into `run:` executes as shell code in your CI (can steal secrets).", "Pass it through an env variable and quote it.", "env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo \"$TITLE\""),
        rule("misconfig-gha-prt", Misconfig, Low, "CWE-829", CFG, "pull_request_target workflow trigger", r"^\s*-?\s*pull_request_target\b|^\s*on\s*:.*\bpull_request_target\b")
            .d("pull_request_target runs with secrets; checking out PR code there lets forks steal them.", "Use pull_request, or never check out the PR head.", "on: pull_request"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Mass Assignment / Prototype Pollution Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("mass-assign-js", MassAssignment, High, "CWE-915", JS, "Request body passed directly to create/update", r"\.(create|update|insert|insertOne|insertMany|updateOne|findByIdAndUpdate|findOneAndUpdate|upsert|build)\s*\([^)]*\breq\.body\s*[),]|data\s*:\s*req\.body\b")
            .d("Users can set fields you didn't intend, e.g. {\"role\":\"admin\",\"isPaid\":true}.", "Whitelist fields with a schema (zod) before saving.",
               "const { name, email } = schema.parse(req.body);\nawait User.create({ name, email });"),
        rule("mass-assign-py", MassAssignment, High, "CWE-915", PY, "Request data unpacked into a model", r"\*\*\s*request\.(json|form|data|get_json\(\)|POST)")
            .d("Unpacking request data into a model lets users set any column.", "Validate with a schema (pydantic) and pick fields.", "User(name=data.name, email=data.email)"),
        rule("mass-assign-rails", MassAssignment, High, "CWE-915", RB, "params.permit! allows all attributes", r"params\.permit!")
            .d("permit! disables strong parameters.", "Permit explicit attributes.", "params.require(:user).permit(:name, :email)"),
        rule("mass-assign-django-all", MassAssignment, Medium, "CWE-915", PY, "ModelForm/Serializer exposes all fields", r#"fields\s*=\s*["']__all__["']"#)
            .d("Exposing all fields lets users edit sensitive columns (is_staff, balance...).", "List fields explicitly.", "fields = ['name', 'email']"),
        rule("mass-assign-laravel", MassAssignment, Medium, "CWE-915", PHP, "Laravel $guarded = []", r"\$guarded\s*=\s*\[\s*\]")
            .d("An empty $guarded makes every attribute mass-assignable.", "Use $fillable with explicit fields.", "protected $fillable = ['name', 'email'];"),
        rule("proto-pollution-merge", MassAssignment, Medium, "CWE-1321", JS, "Deep merge of request data (prototype pollution)", r"\b(merge|extend|defaultsDeep|assign|setWith|mergeWith|deepmerge)\s*\([^)]*req\.(body|query)")
            .d("Merging user JSON can set __proto__ properties that affect every object in your app (auth bypass, RCE).", "Validate input with a schema and avoid deep-merging untrusted objects.", "const safe = schema.parse(req.body);"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ ReDoS Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("redos-regex-injection-js", Redos, High, "CWE-1333", JS, "RegExp built from user input", r"new\s+RegExp\s*\(\s*(req\.|request\.|params\.|query\.|body\.|input|userInput|search|term)")
            .d("User-controlled regex patterns can hang the event loop (ReDoS) and match unintended data.", "Escape input before building a RegExp.", "new RegExp(escapeRegExp(term), 'i')"),
        rule("redos-regex-injection-py", Redos, High, "CWE-1333", PY, "Regex built from request input", r"re\.(compile|match|search|findall|sub|fullmatch)\s*\(\s*request\.")
            .d("User-controlled regex enables ReDoS.", "Use re.escape().", "re.search(re.escape(term), text)"),
        rule("redos-nested-quantifier", Redos, Medium, "CWE-1333", JS_PY, "Regex with nested quantifiers (catastrophic backtracking)", r"(?:RegExp\(|re\.(?:compile|match|search|fullmatch|sub|findall|split)\(|[=(,:]\s*/[^/\s*]|\.(?:match|test|replace|search|split|exec)\(\s*/).*\([^()]*[+*]\)[+*{]")
            .d("Patterns like (a+)+ take exponential time on crafted input, freezing the server.", "Rewrite without nested quantifiers or use a linear-time engine (RE2).", "/^[a-z]+$/"),

        // Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬ Logging Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        rule("log-sensitive-js", Logging, Low, "CWE-532", JS, "Sensitive data written to logs", r"(?i)console\.(?:log|info|debug|warn|error)\s*\(.*(?:[,+(]\s*|\$\{)(?:[\w.]*\.)?(?:password|passwd|secret|token|accessToken|refreshToken|idToken|apiKey|api_key|authorization|cardNumber|cvv|ssn)\b")
            .auto(r"^(\s*)(console\.\w+\s*\(.*\)\s*;?)\s*$", "${1}// [SlopToSecure] removed sensitive log: ${2}")
            .d("Secrets in logs end up in log aggregators, CI output and browser consoles.", "Never log credentials; redact sensitive fields.", "logger.info({ userId }, 'login ok');"),
        rule("log-sensitive-py", Logging, Low, "CWE-532", PY, "Sensitive data written to logs (Python)", r"(?i)(?:print|logging\.\w+|logger\.\w+)\s*\(.*(?:[,+(%]\s*|\{)(?:[\w.]*\.)?(?:password|passwd|secret|token|access_token|refresh_token|api_key|authorization)\b")
            .d("Credentials in logs leak.", "Redact before logging.", "logger.info('login ok for %s', user_id)"),

        // ───────────────────────── More secrets ─────────────────────────
        rule("secret-groq", Secrets, Critical, "CWE-798", ANY, "Groq API key exposed", r"\b(?P<v>gsk_[A-Za-z0-9]{40,})")
            .secret(Some("GROQ_API_KEY"))
            .d("A Groq API key is hardcoded and can be abused for paid inference.", "Revoke it and load it from a server-side env var.", "const groq = new Groq({ apiKey: process.env.GROQ_API_KEY });"),
        rule("secret-huggingface", Secrets, High, "CWE-798", ANY, "Hugging Face token exposed", r"\b(?P<v>hf_[A-Za-z0-9]{30,})")
            .secret(Some("HF_TOKEN"))
            .d("A Hugging Face token can access private models/datasets and inference billing.", "Revoke it at huggingface.co/settings/tokens.", "token = os.environ[\"HF_TOKEN\"]"),
        rule("secret-replicate", Secrets, High, "CWE-798", ANY, "Replicate API token exposed", r"\b(?P<v>r8_[A-Za-z0-9]{30,})")
            .secret(Some("REPLICATE_API_TOKEN"))
            .d("A Replicate token lets anyone run models on your bill.", "Revoke and move server-side.", "process.env.REPLICATE_API_TOKEN"),
        rule("secret-npm-token", Secrets, Critical, "CWE-798", ANY, "npm access token exposed", r"\b(?P<v>npm_[A-Za-z0-9]{36})\b")
            .secret(Some("NPM_TOKEN"))
            .d("An npm token can publish malicious versions of your packages (supply-chain attack).", "Revoke it on npmjs.com and use CI secrets.", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}"),
        rule("secret-telegram-bot", Secrets, High, "CWE-798", ANY, "Telegram bot token exposed", r#"["'](?P<v>\d{8,10}:AA[A-Za-z0-9_\-]{33})["']"#)
            .secret(Some("TELEGRAM_BOT_TOKEN"))
            .d("Anyone with the bot token controls your bot and can read its messages.", "Regenerate with @BotFather and use an env var.", "process.env.TELEGRAM_BOT_TOKEN"),
        rule("secret-discord-webhook", Secrets, Medium, "CWE-798", ANY, "Discord webhook URL exposed", r"(?P<v>https://(ptb\.|canary\.)?discord(app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+)")
            .secret(Some("DISCORD_WEBHOOK_URL"))
            .d("Anyone can post into your Discord channel with this URL.", "Delete and recreate the webhook; store it server-side.", "process.env.DISCORD_WEBHOOK_URL"),
        rule("secret-mailgun", Secrets, High, "CWE-798", ANY, "Mailgun API key exposed", r"\b(?P<v>key-[0-9a-f]{32})\b")
            .secret(Some("MAILGUN_API_KEY"))
            .d("A Mailgun key allows sending email from your domain.", "Rotate the key and use an env var.", "process.env.MAILGUN_API_KEY"),

        // ───────────────────────── AI / LLM (OWASP LLM Top 10) ─────────────────────────
        rule("llm-browser-key", AiLlm, Critical, "CWE-522", JS, "LLM SDK used directly in the browser (dangerouslyAllowBrowser)", r"dangerouslyAllowBrowser\s*:\s*true")
            .d("This ships your OpenAI/Anthropic API key to every visitor. Anyone can copy it from DevTools and burn your credits. (LLM02: Sensitive Information Disclosure)",
               "Call the model from a server route (API route / server action / edge function) and keep the key server-side.",
               "// app/api/chat/route.ts\nconst client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });"),
        rule("llm-prompt-injection-system-js", AiLlm, Medium, "CWE-1427", JS, "User input inserted into the system prompt", r#"role\s*:\s*["']system["']\s*,\s*content\s*:\s*`[^`]*\$\{"#)
            .d("Interpolating user-controlled text into the system prompt makes prompt injection trivial: users can override your instructions, leak the prompt or abuse tools. (LLM01: Prompt Injection)",
               "Keep the system prompt static. Put user input only in a `user` message, clearly delimited, and never trust it for authorization.",
               "messages: [{ role: 'system', content: SYSTEM_PROMPT }, { role: 'user', content: userInput }]"),
        rule("llm-prompt-injection-system-py", AiLlm, Medium, "CWE-1427", PY, "User input inserted into the system prompt (Python)", r#"["']role["']\s*:\s*["']system["']\s*,\s*["']content["']\s*:\s*(f["']|.*\.format\()"#)
            .d("Formatting user data into the system prompt enables prompt injection (LLM01).", "Use a constant system prompt; send user input as a separate user message.", r#"[{"role": "system", "content": SYSTEM}, {"role": "user", "content": text}]"#),
        rule("llm-output-exec", AiLlm, Critical, "CWE-94", CODE, "LLM output executed as code", r"(?i)\b(eval|exec|execSync|new\s+Function|subprocess\.\w+|os\.system)\s*\(.*(completion|choices\[0\]|message\.content|output_text|llm_?(output|response)|ai_?(output|response)|generated_?code|response\.text)")
            .d("Executing model output gives anyone who can influence the prompt (including content the model reads) remote code execution. (LLM05: Improper Output Handling)",
               "Never execute model output. If you must run generated code, use an isolated sandbox with no secrets or network.", "// run generated code only inside an isolated container / e2b sandbox"),
        rule("llm-output-html", AiLlm, High, "CWE-79", JS, "LLM output rendered as raw HTML", r"(?i)(innerHTML\s*=|dangerouslySetInnerHTML|v-html|\{@html).*(completion|choices|message\.content|aiResponse|ai_response|llm|output_text|generated|answer)")
            .d("Model output can contain attacker-injected HTML/JS (via prompt injection from web pages, documents or users). Rendering it raw is XSS. (LLM05)",
               "Render as text or markdown with a sanitizer (react-markdown without rehype-raw, or DOMPurify).", "<ReactMarkdown>{answer}</ReactMarkdown>"),
        rule("llm-output-sql", AiLlm, High, "CWE-89", CODE, "LLM output used in a database query", r"(?i)\.(query|execute|raw|executemany|\$queryRawUnsafe)\s*\(.*(completion|choices\[0\]|message\.content|output_text|llm_?(output|response)|generated_?sql|ai_?sql)")
            .d("Text-to-SQL output run directly lets prompt injection drop tables or read other users' data. (LLM05/LLM06 Excessive Agency)",
               "Use a read-only DB role, an allow-list of query shapes, and row-level security; never run generated SQL with admin rights.", "-- connect with a read-only role scoped by RLS"),
        rule("llm-langchain-dangerous", AiLlm, High, "CWE-94", JS_PY, "Agent tool allows arbitrary code / requests", r"allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True|allowDangerousRequests\s*:\s*true|PythonREPLTool|PythonAstREPLTool|ShellTool\s*\(|LLMMathChain|PALChain")
            .d("Giving an agent a Python/shell tool or unrestricted HTTP means a prompt injection becomes RCE or SSRF. (LLM06: Excessive Agency)",
               "Remove the tool, or run it in a locked-down sandbox and require human approval for side effects.", "# tools = [search_docs]  # only narrow, read-only tools"),
        rule("llm-trust-remote-code", AiLlm, High, "CWE-829", PY, "trust_remote_code=True when loading a model", r"trust_remote_code\s*=\s*True")
            .d("This runs arbitrary Python shipped inside a model repository. A malicious or compromised model = code execution. (LLM03: Supply Chain)",
               "Only enable for models you have reviewed and pinned to a commit hash.", "AutoModel.from_pretrained(name, revision=\"<commit-sha>\")"),
        rule("llm-unsafe-model-load", AiLlm, Medium, "CWE-502", PY, "torch.load without weights_only (pickle RCE)", r"torch\.load\s*\(")
            .ex(r"weights_only\s*=\s*True")
            .auto(r"torch\.load\s*\(([^()]*)\)", "torch.load(${1}, weights_only=True)")
            .d("torch.load unpickles arbitrary objects; a malicious checkpoint executes code. (LLM03/LLM04)", "Use weights_only=True or safetensors.", "torch.load(path, weights_only=True)"),
        rule("llm-no-output-limit", AiLlm, Low, "CWE-770", JS_PY, "LLM call without max tokens (denial of wallet)", r"(chat\.completions\.create|messages\.create|responses\.create|generateText|streamText)\s*\(")
            .ex(r"(?i)max_?tokens|maxTokens|max_output_tokens|maxOutputTokens")
            .d("Unbounded generations let users run up your AI bill (LLM10: Unbounded Consumption). Combine with per-user rate limits.",
               "Set max tokens and rate-limit the endpoint per user.", "await openai.chat.completions.create({ model, messages, max_tokens: 800 })"),

        // ───────────────────────── Other injection ─────────────────────────
        rule("inj-ldap", OtherInjection, High, "CWE-90", CODE, "LDAP query with user input", r"(?i)(ldap\w*\.search\w*|search_s|ldap_search|DirectorySearcher).*(req\.|request\.|\$_(GET|POST|REQUEST)|params\[|getParameter)")
            .d("Unescaped input in LDAP filters lets attackers bypass login with `*)(uid=*))(|(uid=*`.", "Escape filter values (ldap-escape / ldap.filter.escape_filter_chars).", "filter = f\"(uid={escape_filter_chars(user)})\""),
        rule("inj-xpath", OtherInjection, High, "CWE-643", CODE, "XPath query with user input", r"(?i)(xpath|selectNodes|selectSingleNode|evaluate)\s*\(.*(\+\s*\w*req|request\.|\$_(GET|POST)|getParameter|\$\{)")
            .d("String-built XPath allows injection like `' or '1'='1` to read the whole document.", "Use parameterized XPath (variables) or validate input strictly.", "xpath.evaluate(\"//user[@name=$name]\", doc, resolver)"),
        rule("inj-header-crlf", OtherInjection, Medium, "CWE-113", JS, "Response header set from request data (CRLF injection)", r"res\.(setHeader|header|set|append)\s*\([^,]+,\s*req\.(query|body|params|headers)")
            .d("Unvalidated header values can split responses, set cookies or poison caches.", "Validate against an allow-list and strip \\r\\n.", "res.setHeader('X-Lang', ALLOWED.has(lang) ? lang : 'en');"),
        rule("inj-header-php", OtherInjection, Medium, "CWE-113", PHP, "header() with request data", r"(?i)\bheader\s*\(.*\$_(GET|POST|REQUEST|COOKIE)")
            .ex(r"(?i)Location:")
            .d("Request data inside header() can inject headers.", "Never put raw input in headers.", "header('Content-Type: text/html');"),
        rule("inj-email-header", OtherInjection, Medium, "CWE-93", PHP, "mail() with request data (email header injection)", r"\bmail\s*\(.*\$_(GET|POST|REQUEST)")
            .d("Attackers inject extra headers (Bcc:) to turn your form into a spam relay.", "Validate addresses with filter_var and use a mail library.", "filter_var($email, FILTER_VALIDATE_EMAIL)"),
        rule("inj-log", OtherInjection, Low, "CWE-117", CODE, "Request data written to logs (log forging)", r"(?i)\b(logger|log|logging)\.(info|warn|warning|error|debug)\s*\(.*(req\.(query|body|params|headers)|request\.(args|form|GET|POST))")
            .ex(r"(?i)password|token|secret")
            .d("Newlines in logged input let attackers forge log entries and hide attacks.", "Log structured fields (JSON) and strip control characters.", "logger.info({ path: req.path }, 'request');"),
        rule("inj-host-header", OtherInjection, Medium, "CWE-644", CODE, "Host header used to build links (password-reset poisoning)", r"(?i)(reset|verify|confirm|invite|magic|activation).*(req\.headers\.host|req\.get\(\s*['\x22]host|request\.host|get_host\(\)|HTTP_HOST)")
            .d("Attackers send a fake Host header so your reset email links point to their server and leak tokens.", "Build URLs from a configured PUBLIC_URL, not the request.", "const link = `${process.env.PUBLIC_URL}/reset?token=${t}`;"),
        rule("crypto-timing-compare", Crypto, Medium, "CWE-208", JS_PY, "Secret compared with == (timing attack)", r"(?i)\b\w*(signature|hmac|digest|api_?key|secret|webhook_?token)\w*\s*(===|!==|==|!=)\s*\w*(req\.|request\.|headers|params|body|provided|incoming|received)")
            .d("Normal string comparison returns early, leaking how many characters matched.", "Use crypto.timingSafeEqual / hmac.compare_digest.", "crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))"),

        // ───────────────────────── Mobile ─────────────────────────
        rule("mobile-android-debuggable", Misconfig, High, "CWE-489", CFG, "Android app is debuggable", r#"android:debuggable\s*=\s*"true""#)
            .auto(r#"android:debuggable\s*=\s*"true""#, r#"android:debuggable="false""#)
            .d("Debuggable release builds let anyone attach a debugger and read app memory/secrets.", "Remove the attribute (release builds default to false).", r#"android:debuggable="false""#),
        rule("mobile-android-cleartext", Misconfig, Medium, "CWE-319", CFG, "Android allows cleartext HTTP", r#"android:usesCleartextTraffic\s*=\s*"true""#)
            .auto(r#"android:usesCleartextTraffic\s*=\s*"true""#, r#"android:usesCleartextTraffic="false""#)
            .d("Cleartext traffic can be intercepted on public Wi-Fi.", "Disable it and use HTTPS.", r#"android:usesCleartextTraffic="false""#),
        rule("mobile-android-backup", Misconfig, Low, "CWE-530", CFG, "Android allowBackup enabled", r#"android:allowBackup\s*=\s*"true""#)
            .d("App data (tokens, DBs) can be extracted via adb backup.", "Set allowBackup=false or define backup rules.", r#"android:allowBackup="false""#),
        rule("mobile-ios-ats", Misconfig, Medium, "CWE-319", CFG, "iOS App Transport Security disabled", r"NSAllowsArbitraryLoads")
            .d("ATS exceptions allow insecure HTTP connections.", "Remove NSAllowsArbitraryLoads; use per-domain exceptions only if unavoidable.", "<key>NSAllowsArbitraryLoads</key><false/>"),
        rule("mobile-insecure-storage", AuthJwt, Medium, "CWE-922", &[Js, Swift, Dart, Java], "Secrets stored in insecure local storage (mobile)", r"(?i)(UserDefaults|SharedPreferences|AsyncStorage|getSharedPreferences).*(password|token|secret|api_?key|session)")
            .d("UserDefaults/SharedPreferences/AsyncStorage are plain files readable on rooted/jailbroken devices and backups.", "Use Keychain (iOS), EncryptedSharedPreferences/Keystore (Android), expo-secure-store / flutter_secure_storage.", "await SecureStore.setItemAsync('token', token);"),
        rule("mobile-webview-js-bridge", CodeInjection, High, "CWE-749", JAVA, "WebView JavaScript interface exposed", r"addJavascriptInterface\s*\(")
            .d("Any page loaded in the WebView can call your exposed Java methods.", "Only load trusted content and annotate minimal methods with @JavascriptInterface.", "webView.loadUrl(\"https://trusted.example.com\")"),
        rule("mobile-dart-bad-cert", Crypto, High, "CWE-295", &[Dart], "Flutter accepts any TLS certificate", r"badCertificateCallback\s*=.*=>\s*true")
            .d("Returning true accepts every certificate (MITM).", "Remove the callback or pin the certificate properly.", "// remove badCertificateCallback"),

        // ───────────────────────── Rust ─────────────────────────
        rule("rust-tls-invalid-certs", Crypto, High, "CWE-295", &[Rust], "TLS certificate validation disabled (Rust)", r"danger_accept_invalid_(certs|hostnames)\s*\(\s*true\s*\)")
            .auto(r"danger_accept_invalid_(certs|hostnames)\s*\(\s*true\s*\)", "danger_accept_invalid_${1}(false)")
            .d("Accepting invalid certificates enables MITM.", "Keep validation on; add your CA with add_root_certificate.", ".add_root_certificate(cert)"),
        rule("rust-sqli-format", SqlInjection, High, "CWE-89", &[Rust], "SQL built with format! (Rust)", r#"format!\s*\(\s*"[^"]*\b(SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b"#)
            .d("format!-built SQL is injectable.", "Use sqlx/diesel bind parameters.", "sqlx::query(\"SELECT * FROM u WHERE id = $1\").bind(id)"),
        rule("rust-shell", CommandInjection, High, "CWE-78", &[Rust], "Command executed through a shell (Rust)", r#"Command::new\s*\(\s*"(sh|bash|cmd|cmd\.exe|powershell)""#)
            .d("Passing dynamic strings to `sh -c` enables command injection.", "Run the program directly with .arg() for each argument.", "Command::new(\"git\").arg(\"clone\").arg(&url)"),
        rule("rust-unsafe", MemorySafety, Low, "CWE-119", &[Rust], "unsafe block", r"\bunsafe\s*\{")
            .d("unsafe disables Rust's memory-safety guarantees; bugs here cause memory corruption.", "Minimize unsafe, document invariants, and test with Miri.", "// SAFETY: explain why this is sound"),

        // ───────────────────────── C / C++ memory safety ─────────────────────────
        rule("c-gets", MemorySafety, Critical, "CWE-242", &[C], "gets() (always overflows)", r"\bgets\s*\(")
            .auto(r"\bgets\s*\(\s*(\w+)\s*\)", "fgets(${1}, sizeof(${1}), stdin)")
            .d("gets() cannot limit input size; any long line overflows the buffer (classic RCE).", "Use fgets with the buffer size.", "fgets(buf, sizeof(buf), stdin);"),
        rule("c-unsafe-string", MemorySafety, High, "CWE-120", &[C], "Unbounded string copy (strcpy/strcat/sprintf)", r"\b(strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat)\s*\(")
            .d("These functions write without bounds checks, causing buffer overflows.", "Use snprintf / strlcpy / std::string.", "snprintf(dst, sizeof(dst), \"%s\", src);"),
        rule("c-scanf-s", MemorySafety, High, "CWE-120", &[C], "scanf with unbounded %s", r#"\b(scanf|sscanf|fscanf)\s*\([^;]*"[^"]*%s"#)
            .d("%s without a width overflows the destination buffer.", "Use a field width like %63s.", "scanf(\"%63s\", name);"),
        rule("c-format-string", MemorySafety, High, "CWE-134", &[C], "Format string vulnerability", r"\b(printf|syslog)\s*\(\s*[a-zA-Z_]\w*\s*\)|\bfprintf\s*\(\s*\w+\s*,\s*[a-zA-Z_]\w*\s*\)")
            .auto(r"\bprintf\s*\(\s*([a-zA-Z_]\w*)\s*\)", "printf(\"%s\", ${1})")
            .d("Passing user data as the format string lets attackers read/write memory with %x/%n.", "Always use a literal format string.", "printf(\"%s\", msg);"),
        rule("c-system", CommandInjection, Medium, "CWE-78", &[C], "system()/popen() call", r"\b(system|popen)\s*\(")
            .d("system() runs a shell; any user data inside is command injection.", "Use execve-family calls with an argument vector.", "execvp(argv[0], argv);"),
        rule("c-tmpfile", MemorySafety, Medium, "CWE-377", &[C, Py], "Insecure temporary file creation", r"\b(tmpnam|tempnam|mktemp)\s*\(")
            .d("Predictable temp names allow symlink attacks / race conditions.", "Use mkstemp() / tempfile.mkstemp().", "int fd = mkstemp(path);"),
        rule("c-alloca", MemorySafety, Low, "CWE-770", &[C], "alloca() usage", r"\balloca\s*\(")
            .d("Large or attacker-controlled sizes overflow the stack.", "Use heap allocation with size checks.", "char *p = malloc(n);"),

        // ───────────────────────── Solidity ─────────────────────────
        rule("sol-tx-origin", SmartContract, High, "SWC-115", &[Solidity], "Authorization via tx.origin", r"tx\.origin")
            .ex(r"msg\.sender\s*==\s*tx\.origin|tx\.origin\s*==\s*msg\.sender")
            .auto(r"tx\.origin", "msg.sender")
            .d("A malicious contract can trick the owner into calling it and pass tx.origin checks (phishing).", "Use msg.sender for authorization.", "require(msg.sender == owner);"),
        rule("sol-delegatecall", SmartContract, High, "SWC-112", &[Solidity], "delegatecall (verify target is trusted)", r"\.delegatecall\s*\(")
            .d("delegatecall runs foreign code with your contract's storage; an untrusted target can take over the contract.", "Only delegatecall to fixed, audited addresses.", "// use OpenZeppelin proxies"),
        rule("sol-selfdestruct", SmartContract, Medium, "SWC-106", &[Solidity], "selfdestruct present", r"\b(selfdestruct|suicide)\s*\(")
            .d("If access control fails, anyone can destroy the contract.", "Remove selfdestruct or guard it with strict access control.", "// remove selfdestruct"),
        rule("sol-reentrancy", SmartContract, Medium, "SWC-107", &[Solidity], "Low-level call with value (check reentrancy)", r"\.call\{\s*value\s*:")
            .ex(r"nonReentrant")
            .d("External calls before state updates allow reentrancy (The DAO hack).", "Use checks-effects-interactions and ReentrancyGuard.", "function withdraw() external nonReentrant { ... }"),
        rule("sol-weak-randomness", SmartContract, High, "SWC-120", &[Solidity], "Randomness from block data", r"keccak256\s*\(.*block\.(timestamp|difficulty|prevrandao|number)|block\.(timestamp|prevrandao|difficulty)\s*%")
            .d("Miners/validators and other contracts can predict or influence block-based randomness.", "Use Chainlink VRF or commit-reveal.", "requestRandomWords(...)"),
        rule("sol-old-compiler", SmartContract, Medium, "SWC-101", &[Solidity], "Solidity < 0.8 (no overflow checks)", r"pragma\s+solidity\s*[\^>=<~]*\s*0\.[4-7]\.")
            .d("Before 0.8, arithmetic silently overflows (integer overflow exploits).", "Upgrade to ^0.8.x or use SafeMath.", "pragma solidity ^0.8.24;"),
        rule("sol-unchecked-call", SmartContract, Medium, "SWC-104", &[Solidity], "Unchecked low-level call return value", r"^\s*[\w.\[\]]+\.(call|send)\s*[({]")
            .d("Ignoring the return value of call/send hides failed transfers.", "Check the returned bool or use Address.sendValue.", "(bool ok, ) = to.call{value: amt}(\"\"); require(ok);"),
    ];
    v.extend(ext::rules());
    v
}
