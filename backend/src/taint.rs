//! Intra-file taint analysis: follows user input (request params/body, form data, URL search
//! params, Server Action / route arguments) through variable assignments into dangerous sinks
//! (SQL, shell, eval, file paths, outbound requests, redirects, HTML, templates, ORM writes,
//! LLM prompts). Also file-level checks for missing authentication in Next.js routes and
//! Server Actions, and unsigned payment webhooks.
//!
//! It is deliberately lightweight (no full parser): lines are analysed in order, string literal
//! contents are blanked (interpolations kept), sanitizer calls are removed before checking, and
//! taint is reset at every top-level function so names don't leak between handlers.

use crate::rules::{Category, Lang, Severity};
use crate::scanner::SourceFile;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub struct Hit {
    /// 0-based line index.
    pub line: usize,
    pub cat: Category,
    pub sev: Severity,
    pub cwe: &'static str,
    pub rule_id: &'static str,
    pub title: String,
    pub desc: String,
    pub fix: &'static str,
    pub example: &'static str,
}

fn re(s: &str) -> Regex {
    Regex::new(s).unwrap_or_else(|e| panic!("taint regex {s}: {e}"))
}

// ── Sources ──
static JS_SRC: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\breq(?:uest)?\.(?:query|body|params|headers|cookies|files?)\b|\bsearchParams\.get\(|\.nextUrl\.searchParams\b|\buseSearchParams\(\)|\bformData\.get(?:All)?\(|\bObject\.fromEntries\(\s*(?:await\s+)?\w*[fF]orm[dD]ata|\breq(?:uest)?\.(?:json|formData|text)\(\)|\blocation\.(?:search|hash)\b|\bevent\.(?:body|queryStringParameters|pathParameters)\b|\bctx\.(?:query|params|request\.body)\b|\buseParams\(\)|\bc\.req\.(?:query|queries|param|json|parseBody|header|formData|text)\(|\bc\.req\.valid\(")
});
static PY_SRC: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\brequest\.(?:args|form|json|values|data|files|cookies|headers|query_params|path_params|GET|POST|body|get_json)\b|\binput\(")
});
static PHP_SRC: LazyLock<Regex> = LazyLock::new(|| re(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$request->(?:input|get|query|all|post|file)\("));
static GO_SRC: LazyLock<Regex> = LazyLock::new(|| re(r"\br\.URL\.Query\(\)|\br\.(?:Form|PostForm)Value\(|\br\.Body\b|\bc\.(?:Query|Param|PostForm|FormValue|DefaultQuery|GetHeader)\("));
static RUBY_SRC: LazyLock<Regex> = LazyLock::new(|| re(r"\bparams\[|\bparams\.(?:require|permit|fetch)\b|\brequest\.(?:params|body)\b"));
static JAVA_SRC: LazyLock<Regex> = LazyLock::new(|| re(r"\brequest\.get(?:Parameter|Header|QueryString|InputStream)\(|@RequestParam|@PathVariable|@RequestBody"));

/// A whole request object (not a single field): passing it to an ORM write is mass assignment.
static WHOLE_OBJ: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^\s*(?:await\s+)?(?:req(?:uest)?\.body|Object\.fromEntries\(\s*(?:await\s+)?\w*[fF]orm[dD]ata\w*\s*\)|req(?:uest)?\.json\(\)|ctx\.request\.body|request\.get_json\(\)|request\.json|await\s+request\.json\(\)|\$request->all\(\)|params\.permit!)\s*;?\s*$")
});

// Calls that make a value safe for the sink (their arguments are removed before checking).
static SANITIZER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI|escape|escapeHtml|escapeHTML|sanitize\w*|DOMPurify\.sanitize|purify\.sanitize|xss|validator\.\w+|path\.basename|basename|int|float|bool|html\.escape|markupsafe\.escape|bleach\.clean|secure_filename|shlex\.quote|uuid\.UUID|isValidUUID|\w*[sS]chema\.(?:safe)?[pP]arse(?:Async)?|z\.\w+\(\)(?:\.\w+\([^)]*\))*\.parse|intval|floatval|htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|filter_var|strconv\.Atoi|strconv\.ParseInt|url\.QueryEscape|filepath\.Base|Integer\.parseInt|Long\.parseLong|isSafeUrl|isAllowed\w*|allowlist\w*|ALLOWED_\w+\.has)\s*\(")
});

// ── Assignments ──
static JS_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=\s*(.+)$"));
static JS_DESTRUCT: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(?:const|let|var)\s*\{([^}]*)\}\s*(?::\s*[^=]+?)?=\s*(.+)$"));
static JS_REASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*([A-Za-z_$][\w$]*)\s*\+?=\s*([^=].*)$"));
static PY_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*([A-Za-z_]\w*)\s*(?::\s*[\w\[\], .|]+)?\s*\+?=\s*([^=].*)$"));
static PHP_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*\$(\w+)\s*\.?=\s*([^=].*)$"));
static GO_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)?\s*:?=\s*([^=].*)$"));
static RUBY_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*([a-z_]\w*)\s*\+?=\s*([^=~].*)$"));
static JAVA_ASSIGN: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(?:final\s+)?[\w<>\[\],.?]+\s+([a-z]\w*)\s*=\s*(.+?);?\s*$"));

// ── Function boundaries (top level) ──
static JS_FN_START: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|^(?:export\s+)?const\s+\w+\s*=\s*(?:async\s*)?(?:\(|\w+\s*=>)|^(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use|route)\(")
});
static GENERIC_FN_START: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:func|def|function|public|private|protected)\b"));

// Parameters that are attacker-controlled.
static JS_EXPORTED_FN: LazyLock<Regex> = LazyLock::new(|| re(r"^export\s+(?:default\s+)?(?:async\s+)?function\s+\w*\s*\(([^)]*)\)"));
static PY_ROUTE_DECORATOR: LazyLock<Regex> = LazyLock::new(|| re(r"^@\w+\.(?:get|post|put|patch|delete|route|api_route|websocket)\("));
static PY_DEF: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:async\s+)?def\s+\w+\s*\((.*)\)\s*(?:->.*)?:"));

struct Sink {
    langs: &'static [Lang],
    re: Regex,
    /// true: check only the first argument; false: everything after the match.
    first_arg: bool,
    cat: Category,
    sev: Severity,
    cwe: &'static str,
    id: &'static str,
    what: &'static str,
    fix: &'static str,
    example: &'static str,
}

use Lang::*;
const JS: &[Lang] = &[Js];
const PY: &[Lang] = &[Py];
const PHP: &[Lang] = &[Php];
const GO: &[Lang] = &[Go];
const RB: &[Lang] = &[Ruby];
const JAVA: &[Lang] = &[Java];

fn sink(langs: &'static [Lang], pat: &str, first_arg: bool, cat: Category, sev: Severity, cwe: &'static str, id: &'static str, what: &'static str, fix: &'static str, example: &'static str) -> Sink {
    Sink { langs, re: re(pat), first_arg, cat, sev, cwe, id, what, fix, example }
}

static SINKS: LazyLock<Vec<Sink>> = LazyLock::new(|| {
    use Category::*;
    use Severity::*;
    let sql_fix = "Use parameterized queries (placeholders) and pass user input as separate values. Never build SQL with string concatenation or template literals.";
    vec![
        // SQL
        sink(JS, r"(?:\.|\b)(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|whereRaw|orderByRaw)\s*\(", true, SqlInjection, Critical, "CWE-89", "taint-sqli-js",
             "a SQL query", sql_fix, "await db.query('SELECT * FROM users WHERE id = $1', [userId]);"),
        sink(PY, r"\.(?:execute|executemany|executescript|raw)\s*\(|\btext\s*\(", true, SqlInjection, Critical, "CWE-89", "taint-sqli-py",
             "a SQL query", sql_fix, "cur.execute(\"SELECT * FROM items WHERE name = %s\", (q,))"),
        sink(PHP, r"(?:->query|->exec|mysqli_query|pg_query|DB::(?:select|statement|raw)|->whereRaw|->selectRaw)\s*\(", false, SqlInjection, Critical, "CWE-89", "taint-sqli-php",
             "a SQL query", sql_fix, "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]);"),
        sink(GO, r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(", false, SqlInjection, Critical, "CWE-89", "taint-sqli-go",
             "a SQL query", sql_fix, "db.Query(\"SELECT * FROM users WHERE id = $1\", id)"),
        sink(RB, r"\.(?:find_by_sql|where|order|execute|exec_query)\s*\(", true, SqlInjection, High, "CWE-89", "taint-sqli-ruby",
             "a SQL query", sql_fix, "User.where(id: params[:id])"),
        sink(JAVA, r"\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(", true, SqlInjection, Critical, "CWE-89", "taint-sqli-java",
             "a SQL query", sql_fix, "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\"); ps.setString(1, id);"),
        // Shell
        sink(JS, r"\b(?:exec|execSync)\s*\(", true, CommandInjection, Critical, "CWE-78", "taint-cmdi-js",
             "a shell command", "Use execFile/spawn with an argument array (no shell) and validate the input against an allowlist.", "execFile('convert', [path.basename(file), 'out.png']);"),
        sink(JS, r#"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*["'](?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)["']"#, false, CommandInjection, Critical, "CWE-78", "taint-cmdi-js-shell",
             "a shell command", "Don't run user input through `sh -c`. Call the program directly with an argument array and validate the input.", "spawnSync('zip', ['-r', 'out.zip', safeFolder]);"),
        sink(PY, r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(", true, CommandInjection, Critical, "CWE-78", "taint-cmdi-py",
             "a shell command", "Pass an argument list to subprocess.run (shell=False) and validate the input.", "subprocess.run([\"convert\", name, \"out.png\"], check=True)"),
        sink(PHP, r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", true, CommandInjection, Critical, "CWE-78", "taint-cmdi-php",
             "a shell command", "Avoid the shell; if unavoidable wrap every argument in escapeshellarg().", "exec('convert ' . escapeshellarg($file) . ' out.png');"),
        sink(GO, r"\bexec\.Command(?:Context)?\s*\(", false, CommandInjection, High, "CWE-78", "taint-cmdi-go",
             "a command", "Never pass user input to a shell (sh -c); validate arguments against an allowlist.", "exec.Command(\"convert\", filepath.Base(name), \"out.png\")"),
        sink(RB, r"\b(?:system|exec|spawn|%x)\s*\(|`", true, CommandInjection, Critical, "CWE-78", "taint-cmdi-ruby",
             "a shell command", "Use the multi-argument form of system() so no shell is involved.", "system(\"convert\", file, \"out.png\")"),
        // Code execution
        sink(JS, r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(|\bsetTimeout\s*\(\s*(?:[^,()]*\+|`)", true, CodeInjection, Critical, "CWE-94", "taint-code-js",
             "code evaluation", "Never evaluate user-controlled strings as code. Parse data with JSON.parse or use a lookup table of allowed actions.", "const handler = ACTIONS[action]; if (handler) handler();"),
        sink(PY, r"\b(?:eval|exec|compile)\s*\(", true, CodeInjection, Critical, "CWE-94", "taint-code-py",
             "code evaluation", "Never eval user input. Use ast.literal_eval for literals or a dispatch table.", "value = ast.literal_eval(text)"),
        sink(PHP, r"\b(?:eval|assert|create_function)\s*\(", true, CodeInjection, Critical, "CWE-94", "taint-code-php",
             "code evaluation", "Never evaluate user input as PHP code.", "$handler = $handlers[$action] ?? null;"),
        // Path traversal
        sink(JS, r"\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|rm|rmSync|readdir|sendFile|download|open)\s*\(", true, PathTraversal, High, "CWE-22", "taint-path-js",
             "a file path", "Resolve the path, then verify it stays inside the intended folder (or use path.basename and an allowlist).", "const p = path.resolve(UPLOADS, name);\nif (!p.startsWith(UPLOADS + path.sep)) throw new Error('bad path');"),
        sink(PY, r"\bopen\s*\(|\b(?:FileResponse|send_file|send_from_directory)\s*\(|\bos\.(?:remove|unlink|rmdir|listdir)\s*\(|\bshutil\.\w+\s*\(", true, PathTraversal, High, "CWE-22", "taint-path-py",
             "a file path", "Use werkzeug's secure_filename / os.path.basename and check the resolved path stays inside the base folder.", "p = (BASE / name).resolve()\nif BASE.resolve() not in p.parents: abort(400)"),
        sink(PHP, r"\b(?:include|require|include_once|require_once|file_get_contents|fopen|readfile|unlink|file_put_contents)\b\s*\(?", true, PathTraversal, High, "CWE-22", "taint-path-php",
             "a file path", "Use basename() and an allowlist of files; never include user-supplied paths.", "$file = basename($_GET['f']);"),
        sink(GO, r"\b(?:os\.(?:Open|ReadFile|Create|Remove|WriteFile)|ioutil\.ReadFile|http\.ServeFile)\s*\(", false, PathTraversal, High, "CWE-22", "taint-path-go",
             "a file path", "Clean the path with filepath.Clean + filepath.Base and verify it stays under the base directory.", "name := filepath.Base(r.URL.Query().Get(\"f\"))"),
        // SSRF
        sink(JS, r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|request|head))?|got(?:\.\w+)?|needle|superagent\.\w+|https?\.(?:get|request))\s*\(", true, Ssrf, High, "CWE-918", "taint-ssrf-js",
             "an outbound HTTP request", "Only fetch URLs whose host is on an allowlist; block private/internal IP ranges and cloud metadata (169.254.169.254).", "const u = new URL(raw);\nif (!ALLOWED_HOSTS.has(u.hostname)) throw new Error('host not allowed');"),
        sink(PY, r"\b(?:requests|httpx|session|client)\.(?:get|post|put|delete|head|request|stream)\s*\(|\burlopen\s*\(|\burllib\.request\.urlopen\s*\(", true, Ssrf, High, "CWE-918", "taint-ssrf-py",
             "an outbound HTTP request", "Validate the host against an allowlist and block internal address ranges before requesting.", "if urlparse(url).hostname not in ALLOWED_HOSTS: abort(400)"),
        sink(PHP, r"\b(?:file_get_contents|curl_init|curl_setopt\s*\([^,]+,\s*CURLOPT_URL)\s*[,(]", true, Ssrf, High, "CWE-918", "taint-ssrf-php",
             "an outbound HTTP request", "Validate the host against an allowlist before requesting.", "if (!in_array(parse_url($url, PHP_URL_HOST), $allowed, true)) exit;"),
        sink(GO, r"\bhttp\.(?:Get|Post|Head|NewRequest)\s*\(", false, Ssrf, High, "CWE-918", "taint-ssrf-go",
             "an outbound HTTP request", "Validate the host against an allowlist before requesting.", "if !allowed[u.Hostname()] { return }"),
        // Open redirect
        sink(JS, r"\b(?:res\.redirect|router\.(?:push|replace)|redirect|permanentRedirect|NextResponse\.redirect|location\.(?:assign|replace)|window\.open)\s*\(", true, OpenRedirect, Medium, "CWE-601", "taint-redirect-js",
             "a redirect", "Only redirect to relative paths that start with a single '/', or to an allowlist of URLs.", "const safe = next?.startsWith('/') && !next.startsWith('//') ? next : '/dashboard';\nrouter.push(safe);"),
        sink(JS, r"\b(?:window\.)?location(?:\.href)?\s*=\s*", false, OpenRedirect, Medium, "CWE-601", "taint-redirect-js-assign",
             "a redirect", "Only redirect to relative paths that start with a single '/', or to an allowlist of URLs.", "if (next.startsWith('/') && !next.startsWith('//')) location.href = next;"),
        sink(PY, r"\b(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(", true, OpenRedirect, Medium, "CWE-601", "taint-redirect-py",
             "a redirect", "Use url_has_allowed_host_and_scheme / only allow relative paths.", "if not next.startswith('/') or next.startswith('//'): next = '/'"),
        sink(PHP, r#"\bheader\s*\(\s*["']Location:"#, false, OpenRedirect, Medium, "CWE-601", "taint-redirect-php",
             "a redirect", "Only allow relative paths or an allowlist.", "header('Location: /dashboard');"),
        sink(RB, r"\bredirect_to\s*\(?", false, OpenRedirect, Medium, "CWE-601", "taint-redirect-ruby",
             "a redirect", "Use only_path: true or an allowlist.", "redirect_to params[:next], allow_other_host: false"),
        // XSS
        sink(JS, r"\.(?:innerHTML|outerHTML)\s*=\s*|\binsertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(", false, Xss, High, "CWE-79", "taint-xss-dom",
             "HTML in the page", "Use textContent, or sanitize with DOMPurify before inserting HTML.", "el.textContent = value;"),
        sink(JS, r"\bres\.(?:send|write|end)\s*\(", true, Xss, High, "CWE-79", "taint-xss-response",
             "an HTML response", "Escape user input before putting it in HTML (or render with a template engine that auto-escapes, or return JSON).", "res.json({ greeting: `Hello ${name}` });"),
        sink(PHP, r"\b(?:echo|print)\b", false, Xss, High, "CWE-79", "taint-xss-php",
             "HTML output", "Escape output with htmlspecialchars($v, ENT_QUOTES, 'UTF-8').", "echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');"),
        sink(PY, r"\b(?:HTMLResponse|make_response|Markup|HttpResponse)\s*\(", true, Xss, High, "CWE-79", "taint-xss-py",
             "an HTML response", "Render through an auto-escaping template or escape with markupsafe.escape.", "return HTMLResponse(f\"<h1>{escape(name)}</h1>\")"),
        sink(GO, r"\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\s*,", false, Xss, Medium, "CWE-79", "taint-xss-go",
             "an HTTP response", "Use html/template, which escapes automatically.", "tmpl.Execute(w, data)"),
        // Template injection
        sink(PY, r"\b(?:Template|render_template_string|from_string|Environment\(\)\.from_string)\s*\(", true, TemplateInjection, Critical, "CWE-1336", "taint-ssti-py",
             "a template that gets compiled", "Never compile user input as a template; pass it as a variable to a fixed template.", "render_template('page.html', name=name)"),
        sink(JS, r"\b(?:ejs\.render|pug\.render|pug\.compile|Handlebars\.compile|handlebars\.compile|nunjucks\.renderString|_\.template|lodash\.template)\s*\(", true, TemplateInjection, Critical, "CWE-1336", "taint-ssti-js",
             "a template that gets compiled", "Never compile user input as a template; pass it as data to a fixed template.", "res.render('page', { name });"),
        // Header / log injection
        sink(JS, r"\bres\.(?:setHeader|header|set)\s*\(", false, OtherInjection, Medium, "CWE-113", "taint-header-js",
             "an HTTP response header", "Reject CR/LF characters and validate header values.", "if (/[\\r\\n]/.test(v)) throw new Error('bad header');"),
        // LDAP / XPath
        sink(&[Js, Py, Java, Php], r"\b(?:search_s|search|ldap_search|xpath|evaluate|selectNodes)\s*\(", false, OtherInjection, High, "CWE-90", "taint-ldap-xpath",
             "an LDAP/XPath query", "Escape special characters for the query language or use parameterized APIs.", "filter = '(uid=' + ldap.filter.escape_filter_chars(user) + ')'"),
    ]
});

/// NoSQL: request values inside a MongoDB query object allow operator injection ({"$ne": null}).
static NOSQL_SINK: LazyLock<Regex> = LazyLock::new(|| re(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate|where)\s*\("));
static MONGO_FILE: LazyLock<Regex> = LazyLock::new(|| re(r#"mongoose|mongodb|MongoClient|require\(\s*["'][./]+models|from\s+["'][./@\w/]*models|pymongo|motor\."#));
/// ORM writes that take a whole object (mass assignment when that object is the raw request).
static ORM_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?:\.|->|::)(?:create|createMany|update|updateMany|upsert|insert|insertOne|insertMany|updateOne|findOneAndUpdate|findByIdAndUpdate|bulkCreate|save|fill|forceFill|update_attributes|assign_attributes|new)\s*\(|\bObject\.assign\s*\(")
});
/// A whole request object used inline as the first argument of a write.
static WHOLE_INLINE: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(?:req(?:uest)?\.body|\$request->all\(\)|\$request->input\(\)|request\.get_json\(\)|request\.json|params\.permit!|Object\.fromEntries\(\s*(?:await\s+)?\w*[fF]orm[dD]ata\w*\s*\))\s*$"));
/// Ternary/guard validation of a redirect target, e.g. `x?.startsWith("/") && !x.startsWith("//") ? x : "/"`.
static VALIDATED: LazyLock<Regex> = LazyLock::new(|| re(r#"\.startsWith\(\s*["'`]/["'`]\s*\).*\?|(?:isSafeUrl|isRelative\w*|isAllowed\w*|ALLOWED_\w+\.(?:has|includes))\("#));
static PROMPT_VAR: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)prompt|system|instruction|persona"));

fn source_re(lang: Lang) -> Option<&'static Regex> {
    Some(match lang {
        Js => &JS_SRC,
        Py => &PY_SRC,
        Php => &PHP_SRC,
        Go => &GO_SRC,
        Ruby => &RUBY_SRC,
        Java => &JAVA_SRC,
        _ => return None,
    })
}

/// Blanks string literal contents but keeps interpolated expressions (`${x}`, f"{x}", "#{x}", PHP "$x").
fn strip_strings(line: &str, lang: Lang) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let is_quote = c == '"' || c == '\'' || (c == '`' && lang == Js);
        if !is_quote {
            out.push(c);
            i += 1;
            continue;
        }
        let fstring = lang == Py && i > 0 && matches!(chars[i - 1], 'f' | 'F') && (i < 2 || !chars[i - 2].is_alphanumeric() || matches!(chars[i - 2], 'r' | 'R'));
        let interp = (c == '`') || fstring || (lang == Php && c == '"') || (lang == Ruby && c == '"');
        out.push(c);
        i += 1;
        let mut depth = 0usize;
        while i < chars.len() {
            let d = chars[i];
            if d == '\\' && depth == 0 {
                out.push(' ');
                if i + 1 < chars.len() {
                    out.push(' ');
                }
                i += 2;
                continue;
            }
            if depth == 0 && d == c {
                out.push(c);
                i += 1;
                break;
            }
            if interp {
                let opens = (c == '`' && d == '$' && chars.get(i + 1) == Some(&'{'))
                    || (fstring && d == '{' && chars.get(i + 1) != Some(&'{'))
                    || (lang == Ruby && d == '#' && chars.get(i + 1) == Some(&'{'));
                if depth == 0 && opens {
                    depth = 1;
                    let skip = if d == '{' { 1 } else { 2 };
                    for _ in 0..skip {
                        out.push(chars[i]);
                        i += 1;
                    }
                    continue;
                }
                if depth > 0 {
                    if d == '{' {
                        depth += 1;
                    } else if d == '}' {
                        depth -= 1;
                    }
                    out.push(d);
                    i += 1;
                    continue;
                }
                if lang == Php && d == '$' {
                    out.push(d);
                    i += 1;
                    while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                        out.push(chars[i]);
                        i += 1;
                    }
                    continue;
                }
            }
            out.push(' ');
            i += 1;
        }
    }
    out
}

/// Removes sanitizer calls (name and balanced argument list).
fn remove_sanitized(code: &str) -> String {
    let mut out = String::new();
    let mut rest = code;
    while let Some(m) = SANITIZER.find(rest) {
        out.push_str(&rest[..m.start()]);
        let after = &rest[m.end()..];
        let mut depth = 1i32;
        let mut end = after.len();
        for (k, ch) in after.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push_str(" __safe__ ");
        rest = &after[end.min(after.len())..];
    }
    out.push_str(rest);
    out
}

/// Text of the first call argument starting at `s` (just after the opening parenthesis).
fn first_arg(s: &str) -> &str {
    let mut depth = 0i32;
    for (k, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return &s[..k];
                }
                depth -= 1;
            }
            ',' if depth == 0 => return &s[..k],
            _ => {}
        }
    }
    s
}

struct State {
    lang: Lang,
    /// tainted variable -> (line it became tainted, description of origin)
    vars: HashMap<String, (usize, String)>,
    whole: HashSet<String>,
}

impl State {
    fn var_re(&self, name: &str) -> Regex {
        let n = regex::escape(name);
        if self.lang == Php {
            re(&format!(r"\${n}\b"))
        } else {
            re(&format!(r"(?:^|[^\w$.]){n}\b"))
        }
    }
    /// Returns a description of what makes `code` tainted, if anything.
    fn taint_of(&self, code: &str) -> Option<(usize, String)> {
        let code = remove_sanitized(code);
        if let Some(m) = source_re(self.lang).and_then(|r| r.find(&code)) {
            return Some((usize::MAX, format!("`{}`", m.as_str().trim_end_matches('('))));
        }
        let mut best: Option<(usize, String)> = None;
        for (name, (line, _)) in &self.vars {
            if self.var_re(name).is_match(&code) && best.as_ref().is_none_or(|b| *line < b.0) {
                best = Some((*line, format!("`{name}`")));
            }
        }
        best
    }
}

fn param_names(params: &str) -> Vec<String> {
    let mut names = Vec::new();
    let cleaned = params.replace(['{', '}', '[', ']'], ",");
    for p in cleaned.split(',') {
        let p = p.trim().trim_start_matches("...").trim_start_matches('*');
        let name: String = p.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
        if !name.is_empty() && !p.contains("Depends(") && !matches!(name.as_str(), "self" | "cls" | "request" | "req" | "res" | "response" | "db" | "session" | "background_tasks" | "current_user" | "user" | "ctx" | "next") {
            names.push(name);
        }
    }
    names
}

pub fn trace(f: &SourceFile) -> Vec<Hit> {
    let lang = f.lang;
    if source_re(lang).is_none() {
        return Vec::new();
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let use_server = lines.iter().take(5).any(|l| l.trim().trim_end_matches(';') == "\"use server\"" || l.trim().trim_end_matches(';') == "'use server'");
    let next_handler = lang == Js && (f.content.contains("{ params }") || f.content.contains("{ searchParams }"));
    let mongo = MONGO_FILE.is_match(&f.content);
    let mut st = State { lang, vars: HashMap::new(), whole: HashSet::new() };
    let seed = |st: &mut State, line: usize| {
        st.vars.clear();
        st.whole.clear();
        if next_handler {
            for n in ["params", "searchParams"] {
                st.vars.insert(n.to_string(), (line, format!("the route's `{n}`")));
            }
        }
    };
    seed(&mut st, 0);
    let mut hits: Vec<Hit> = Vec::new();
    let mut pending_route = false;

    for (i, raw) in lines.iter().enumerate() {
        if raw.len() > 2000 {
            continue;
        }
        let trimmed = raw.trim_start();
        if lang.is_comment(trimmed) {
            continue;
        }
        let top_level = !raw.starts_with([' ', '\t']);

        // ── function boundaries & attacker-controlled parameters ──
        if top_level {
            match lang {
                Py => {
                    if PY_ROUTE_DECORATOR.is_match(raw) {
                        seed(&mut st, i);
                        pending_route = true;
                    } else if let Some(c) = PY_DEF.captures(raw) {
                        if pending_route {
                            for n in param_names(&c[1]) {
                                st.vars.insert(n.clone(), (i, format!("route parameter `{n}`")));
                            }
                        } else {
                            seed(&mut st, i);
                        }
                        pending_route = false;
                    }
                }
                Js => {
                    if JS_FN_START.is_match(raw) {
                        seed(&mut st, i);
                    }
                    if use_server {
                        if let Some(c) = JS_EXPORTED_FN.captures(raw) {
                            for n in param_names(&c[1]) {
                                if n != "formData" {
                                    st.vars.insert(n.clone(), (i, format!("Server Action argument `{n}`")));
                                }
                            }
                        }
                    }
                }
                _ => {
                    if GENERIC_FN_START.is_match(raw) {
                        seed(&mut st, i);
                    }
                }
            }
        }

        let code = strip_strings(raw, lang);

        // ── sinks ──
        for s in SINKS.iter().filter(|s| s.langs.contains(&lang)) {
            // Sinks that identify the program by a string literal (e.g. spawn("sh", ...)) are matched on the raw line.
            let m = match s.re.find(&code) {
                Some(m) => m,
                None if s.id.ends_with("-shell") && code.len() == raw.len() => match s.re.find(raw) {
                    Some(m) => m,
                    None => continue,
                },
                None => continue,
            };
            let after = &code[m.end()..];
            let arg = if s.first_arg { first_arg(after) } else { after };
            if s.id == "taint-xss-response" && !raw.contains('<') {
                continue; // res.send of plain data is JSON/text, not HTML
            }
            if s.id == "taint-cmdi-py" && arg.trim_start().starts_with('[') && !raw.contains("shell=True") {
                continue; // argument list without a shell: no shell injection
            }
            if let Some((origin, what)) = st.taint_of(arg) {
                hits.push(hit_for(s.cat, s.sev, s.cwe, s.id, s.what, s.fix, s.example, i, origin, &what));
            }
        }
        if lang == Js && mongo {
            if let Some(m) = NOSQL_SINK.find(&code) {
                let arg = first_arg(&code[m.end()..]);
                if arg.trim_start().starts_with('{') {
                    if let Some((origin, what)) = st.taint_of(arg) {
                        hits.push(hit_for(
                            Category::NoSqlInjection, Severity::High, "CWE-943", "taint-nosql", "a MongoDB query object",
                            "Cast every value to the expected type (String(...)) or validate with a schema so objects like {\"$ne\": null} are rejected.",
                            "User.findOne({ email: String(req.body.email) })", i, origin, &what,
                        ));
                    }
                }
            }
        }
        if let Some(m) = ORM_WRITE.find(&code) {
            let args = &code[m.end()..];
            let inline = WHOLE_INLINE.find(first_arg(args)).map(|x| x.as_str().to_string());
            if let Some(w) = st.whole.iter().find(|w| st.var_re(w).is_match(args)).cloned().or(inline) {
                hits.push(Hit {
                    line: i,
                    cat: Category::MassAssignment,
                    sev: Severity::High,
                    cwe: "CWE-915",
                    rule_id: "taint-mass-assignment",
                    title: "Mass assignment: the whole request object is written to the database".into(),
                    desc: format!("`{w}` holds the complete request body/form and is passed straight into a database write. An attacker can add fields you never meant to accept, such as role: \"admin\", isPaid: true or another user's id."),
                    fix: "Pick the allowed fields explicitly (or validate with a schema that strips unknown keys) before writing.",
                    example: "const { name, bio } = schema.parse(Object.fromEntries(formData));\nawait prisma.user.update({ where: { id: session.user.id }, data: { name, bio } });",
                });
            }
        }

        // ── assignments (propagate or clear taint) ──
        let mut assigned: Vec<(String, String)> = Vec::new();
        let mut destructured = false;
        match lang {
            Js => {
                if let Some(c) = JS_DESTRUCT.captures(raw) {
                    destructured = true;
                    for part in c[1].split(',') {
                        let part = part.split('=').next().unwrap_or("");
                        let name = part.rsplit(':').next().unwrap_or("").trim().trim_start_matches("...");
                        if !name.is_empty() {
                            assigned.push((name.to_string(), c[2].to_string()));
                        }
                    }
                } else if let Some(c) = JS_ASSIGN.captures(raw).or_else(|| JS_REASSIGN.captures(raw)) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            Py => {
                if let Some(c) = PY_ASSIGN.captures(raw) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            Php => {
                if let Some(c) = PHP_ASSIGN.captures(raw) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            Go => {
                if let Some(c) = GO_ASSIGN.captures(raw) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            Ruby => {
                if let Some(c) = RUBY_ASSIGN.captures(raw) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            Java => {
                if let Some(c) = JAVA_ASSIGN.captures(raw) {
                    assigned.push((c[1].to_string(), c[2].to_string()));
                }
            }
            _ => {}
        }
        for (name, rhs) in assigned {
            if matches!(name.as_str(), "const" | "let" | "var" | "return" | "if" | "else") {
                continue;
            }
            let rhs_code = strip_strings(&rhs, lang);
            let validated = VALIDATED.is_match(&rhs);
            match st.taint_of(&rhs_code).filter(|_| !validated) {
                Some((origin, what)) => {
                    // Prompt built from user input
                    if PROMPT_VAR.is_match(&name) && (rhs.contains('"') || rhs.contains('\'') || rhs.contains('`')) {
                        hits.push(Hit {
                            line: i,
                            cat: Category::AiLlm,
                            sev: Severity::High,
                            cwe: "CWE-1427",
                            rule_id: "taint-prompt-injection",
                            title: "Prompt injection: user input is mixed into the system prompt".into(),
                            desc: format!("{what} is concatenated into `{name}`. Whatever the user types becomes part of your instructions, so they can override them (\"ignore previous instructions…\"), leak the prompt or abuse tools."),
                            fix: "Keep the system prompt constant. Put user content only in a separate user message, and treat model output as untrusted.",
                            example: "messages: [{ role: 'system', content: SYSTEM_PROMPT }, { role: 'user', content: message }]",
                        });
                    }
                    let origin_line = if origin == usize::MAX { i } else { origin };
                    st.vars.insert(name.clone(), (origin_line, what));
                    if !destructured && WHOLE_OBJ.is_match(&rhs) {
                        st.whole.insert(name);
                    }
                }
                None => {
                    st.vars.remove(&name);
                    st.whole.remove(&name);
                }
            }
        }
    }
    hits.extend(file_checks(f, &lines, use_server));
    hits
}

#[allow(clippy::too_many_arguments)]
fn hit_for(cat: Category, sev: Severity, cwe: &'static str, id: &'static str, what: &str, fix: &'static str, example: &'static str, line: usize, origin: usize, src: &str) -> Hit {
    let from = if origin == usize::MAX || origin == line { String::new() } else { format!(" (from line {})", origin + 1) };
    Hit {
        line,
        cat,
        sev,
        cwe,
        rule_id: id,
        title: format!("{}: user input reaches {what}", cat.short()),
        desc: format!("Data-flow trace: {src}{from} is controlled by the user and flows into {what} on this line without validation."),
        fix,
        example,
    }
}

// ── File-level checks ──
static NEXT_ROUTE_FILE: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|/)(?:app/.*/route\.[jt]sx?|pages/api/.*\.[jt]sx?)$"));
static MUTATING_EXPORT: LazyLock<Regex> = LazyLock::new(|| re(r"^export\s+(?:async\s+)?(?:function\s+|const\s+)(POST|PUT|PATCH|DELETE)\b"));
static PAGES_API_DEFAULT: LazyLock<Regex> = LazyLock::new(|| re(r"^export\s+default\s+(?:async\s+)?function"));
static AUTH_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(?:^|[^.\w])auth\(\)|getServerSession|getAuth\(|currentUser\(|\.getUser\(|getSession\(|getToken\(|verify\w*Token|jwt\.verify|jwtVerify|\bclerk|requireAuth|withAuth|requireUser|requireSession|isAuthenticated|supabase\.auth\.(?:getUser|getSession|getClaims)|authorization|x-api-key|ensureAdmin|checkAuth|protect\(|validateRequest|lucia|iron-session|getIronSession|unstable_getServerSession|verifyIdToken|context\.auth|request\.auth|req\.user\b")
});
static WEBHOOK_VERIFY: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)constructEvent|verifySignature|webhooks?\.verify|svix|x-hub-signature|createHmac|timingSafeEqual|verifyWebhook|validateWebhook|signature"));
static WEBHOOK_HINT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)webhook|checkout\.session|payment_intent|invoice\.paid|event\.type"));
static SERVER_ACTION_FN: LazyLock<Regex> = LazyLock::new(|| re(r"^export\s+(?:async\s+)?function\s+(\w+)"));
static DATA_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(?:prisma|db|sql|knex|drizzle|supabase|mongoose|collection|kv|redis)\b[\w.]*\.(?:create|update|upsert|delete|insert|query|execute|from|set|del|remove|destroy)|\$executeRaw|\$queryRaw")
});

static SERVERLESS_HANDLER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bDeno\.serve\s*\(|^\s*serve\s*\(\s*async|\bfunctions\.(?:https\.onRequest|region\([^)]*\)\.https\.onRequest)\s*\(|\bonRequest\s*\(|^export\s+(?:const|async\s+function)\s+handler\b|^exports\.handler\s*=")
});
static PRIVILEGED_OP: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bauth\.admin\.|setCustomUserClaims|admin\.auth\(\)\.(?:delete|update|create)|\.(?:insert|update|upsert|delete)\s*\(|\.(?:set|update|delete|add)\s*\(\s*\{?|firestore\(\)\.|\bservice_role\b|SERVICE_ROLE")
});

fn file_checks(f: &SourceFile, lines: &[&str], use_server: bool) -> Vec<Hit> {
    let mut out = Vec::new();
    if f.lang != Js {
        return out;
    }
    let has_auth = AUTH_CHECK.is_match(&f.content);
    if NEXT_ROUTE_FILE.is_match(&f.rel) {
        let is_webhook = WEBHOOK_HINT.is_match(&f.rel) || WEBHOOK_HINT.is_match(&f.content);
        for (i, l) in lines.iter().enumerate() {
            let mutating = MUTATING_EXPORT.captures(l).map(|c| c[1].to_string()).or_else(|| (f.rel.contains("pages/api/") && PAGES_API_DEFAULT.is_match(l)).then(|| "handler".to_string()));
            let Some(method) = mutating else { continue };
            if is_webhook {
                if !WEBHOOK_VERIFY.is_match(&f.content) {
                    out.push(Hit {
                        line: i,
                        cat: Category::AuthJwt,
                        sev: Severity::Critical,
                        cwe: "CWE-345",
                        rule_id: "webhook-no-signature",
                        title: "Webhook accepts events without verifying the signature".into(),
                        desc: "This webhook trusts whatever JSON is POSTed to it. Anyone can send a fake \"payment succeeded\" event and get orders marked as paid or plans upgraded for free.".into(),
                        fix: "Verify the provider's signature on the raw body before trusting the event (Stripe: stripe.webhooks.constructEvent).",
                        example: "const sig = req.headers.get('stripe-signature')!;\nconst event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!);",
                    });
                }
            } else if !has_auth {
                out.push(Hit {
                    line: i,
                    cat: Category::AccessControl,
                    sev: Severity::High,
                    cwe: "CWE-862",
                    rule_id: "next-route-no-auth",
                    title: format!("API route {method} handler has no authentication check"),
                    desc: format!("This {method} endpoint changes data but never checks who is calling it. Anyone on the internet can call it directly with curl, for any id."),
                    fix: "Get the session at the top of the handler, return 401 if missing, and check the user owns the resource.",
                    example: "const session = await auth();\nif (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });",
                });
            }
        }
    }
    // Serverless functions (Supabase Edge, Firebase, Netlify/Lambda) doing privileged work with no auth check.
    if !has_auth && !NEXT_ROUTE_FILE.is_match(&f.rel) && !WEBHOOK_HINT.is_match(&f.content) {
        let handlers: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| SERVERLESS_HANDLER.is_match(l)).map(|(i, _)| i).collect();
        for (k, &start) in handlers.iter().enumerate() {
            let end = handlers.get(k + 1).copied().unwrap_or(lines.len());
            let body = lines[start..end].join("\n");
            if let Some(op) = PRIVILEGED_OP.find(&body) {
                let critical = op.as_str().contains("setCustomUserClaims") || op.as_str().contains("auth.admin");
                let op_line = start + body[..op.start()].matches('\n').count();
                out.push(Hit {
                    line: op_line,
                    cat: Category::AccessControl,
                    sev: if critical { Severity::Critical } else { Severity::High },
                    cwe: "CWE-862",
                    rule_id: "serverless-no-auth",
                    title: "Serverless function does privileged work without checking who is calling".into(),
                    desc: format!("This function is a public URL and performs `{}` without verifying the caller's identity. Anyone can invoke it directly (curl) - e.g. to grant themselves admin, invite users or modify data with admin privileges.", op.as_str().trim()),
                    fix: "Verify the caller first (Supabase: supabase.auth.getUser(jwt from the Authorization header); Firebase: admin.auth().verifyIdToken or use onCall with context.auth) and check their role.",
                    example: "const { data: { user } } = await supabase.auth.getUser(req.headers.get('Authorization')!.replace('Bearer ', ''));\nif (!user) return new Response('Unauthorized', { status: 401 });",
                });
            }
        }
    }
    if use_server && !has_auth {
        let mut fn_starts: Vec<(usize, String)> = lines.iter().enumerate().filter_map(|(i, l)| SERVER_ACTION_FN.captures(l).map(|c| (i, c[1].to_string()))).collect();
        fn_starts.push((lines.len(), String::new()));
        for w in fn_starts.windows(2) {
            let (start, name) = (&w[0].0, &w[0].1);
            let body = lines[*start..w[1].0].join("\n");
            if DATA_WRITE.is_match(&body) {
                out.push(Hit {
                    line: *start,
                    cat: Category::AccessControl,
                    sev: Severity::High,
                    cwe: "CWE-862",
                    rule_id: "server-action-no-auth",
                    title: format!("Server Action `{name}` has no authentication check"),
                    desc: "Server Actions are public HTTP endpoints: anyone can call them with any arguments, even if the button is only shown to logged-in users. This action touches the database without checking the session.".into(),
                    fix: "Check the session (and ownership) at the start of every Server Action.",
                    example: "const session = await auth();\nif (!session?.user) throw new Error('Unauthorized');",
                });
            }
        }
    }
    out
}
