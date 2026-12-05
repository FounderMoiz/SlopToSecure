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

#[derive(Clone)]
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
    re(r"\breq(?:uest)?\.(?:query|body|params|headers|cookies|files?)\b|\bsearchParams\.get\(|\.nextUrl\.searchParams\b|\buseSearchParams\(\)|\bformData\.get(?:All)?\(|\bObject\.fromEntries\(\s*(?:await\s+)?\w*[fF]orm[dD]ata|\breq(?:uest)?\.(?:json|formData|text)\(\)|\blocation\.(?:search|hash)\b|\bevent\.(?:body|queryStringParameters|pathParameters)\b|\bctx\.(?:query|params|request\.body)\b|\buseParams\(\)|\bc\.req\.(?:query|queries|param|json|parseBody|header|formData|text)\(|\bc\.req\.valid\(|\breq\.get\(|\.originalname\b|\bgetQuery\(\s*event|\breadBody\(\s*event|\bgetRouterParams?\(\s*event|\breadValidatedBody\(|\bgetValidatedQuery\(")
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
    re(r"\b(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI|escape|escapeHtml|escapeHTML|sanitize\w*|DOMPurify\.sanitize|purify\.sanitize|xss|validator\.\w+|path\.basename|basename|int|float|bool|html\.escape|markupsafe\.escape|bleach\.clean|secure_filename|shlex\.quote|uuid\.UUID|isValidUUID|\w*[sS]chema\.(?:safe)?[pP]arse(?:Async)?|z\.\w+\(\)(?:\.\w+\([^)]*\))*\.parse|intval|floatval|htmlspecialchars|htmlentities|escapeshellarg|escapeshellcmd|filter_var|strconv\.Atoi|strconv\.ParseInt|url\.QueryEscape|filepath\.Base|Integer\.parseInt|Long\.parseLong|isSafeUrl|isAllowed\w*|allowlist\w*|ALLOWED_\w+\.has|jwt\.verify|jwtVerify|verifyToken|verifyIdToken)\s*\(")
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
        sink(GO, r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|Raw)\s*\(", false, SqlInjection, Critical, "CWE-89", "taint-sqli-go",
             "a SQL query", sql_fix, "db.Query(\"SELECT * FROM users WHERE id = $1\", id)"),
        sink(RB, r"\.(?:find_by_sql|where|order|execute|exec_query)\s*\(", true, SqlInjection, High, "CWE-89", "taint-sqli-ruby",
             "a SQL query", sql_fix, "User.where(id: params[:id])"),
        sink(JAVA, r"\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|queryForList|queryForObject|queryForMap|queryForRowSet|query|update|batchUpdate)\s*\(", true, SqlInjection, Critical, "CWE-89", "taint-sqli-java",
             "a SQL query", sql_fix, "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\"); ps.setString(1, id);"),
        // Shell
        sink(JS, r"(?:^|[^.\w$])(?:exec|execSync)\s*\(|\b(?:child_process|childProcess|cp|proc)\.(?:exec|execSync)\s*\(", true, CommandInjection, Critical, "CWE-78", "taint-cmdi-js",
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
        sink(PY, r"\.save\s*\(", true, PathTraversal, High, "CWE-22", "taint-path-py-save",
             "a file path", "Save uploads under a generated name (uuid) or werkzeug's secure_filename, never the client's filename.", "f.save(os.path.join(UPLOADS, secure_filename(f.filename)))"),
        sink(PY, r"\bopen\s*\(|\b(?:FileResponse|send_file|send_from_directory)\s*\(|\bos\.(?:remove|unlink|rmdir|listdir)\s*\(|\bshutil\.\w+\s*\(", true, PathTraversal, High, "CWE-22", "taint-path-py",
             "a file path", "Use werkzeug's secure_filename / os.path.basename and check the resolved path stays inside the base folder.", "p = (BASE / name).resolve()\nif BASE.resolve() not in p.parents: abort(400)"),
        sink(PHP, r"\b(?:include|require|include_once|require_once|file_get_contents|fopen|readfile|unlink|file_put_contents)\b\s*\(?", true, PathTraversal, High, "CWE-22", "taint-path-php",
             "a file path", "Use basename() and an allowlist of files; never include user-supplied paths.", "$file = basename($_GET['f']);"),
        sink(GO, r"\b(?:os\.(?:Open|ReadFile|Create|Remove|WriteFile)|ioutil\.ReadFile|http\.ServeFile|c\.File|c\.FileAttachment|ctx\.File)\s*\(", false, PathTraversal, High, "CWE-22", "taint-path-go",
             "a file path", "Clean the path with filepath.Clean + filepath.Base and verify it stays under the base directory.", "name := filepath.Base(r.URL.Query().Get(\"f\"))"),
        // SSRF
        sink(JS, r"(?:\$fetch|\bofetch|\bky(?:\.\w+)?|\b(?:fetch|axios(?:\.(?:get|post|put|delete|request|head))?|got(?:\.\w+)?|needle|superagent\.\w+|https?\.(?:get|request)))\s*\(", true, Ssrf, High, "CWE-918", "taint-ssrf-js",
             "an outbound HTTP request", "Only fetch URLs whose host is on an allowlist; block private/internal IP ranges and cloud metadata (169.254.169.254).", "const u = new URL(raw);\nif (!ALLOWED_HOSTS.has(u.hostname)) throw new Error('host not allowed');"),
        sink(PY, r"\b(?:requests|httpx|session|client)\.(?:get|post|put|delete|head|request|stream)\s*\(|\burlopen\s*\(|\burllib\.request\.urlopen\s*\(", true, Ssrf, High, "CWE-918", "taint-ssrf-py",
             "an outbound HTTP request", "Validate the host against an allowlist and block internal address ranges before requesting.", "if urlparse(url).hostname not in ALLOWED_HOSTS: abort(400)"),
        sink(PHP, r"\b(?:file_get_contents|curl_init|curl_setopt\s*\([^,]+,\s*CURLOPT_URL)\s*[,(]", true, Ssrf, High, "CWE-918", "taint-ssrf-php",
             "an outbound HTTP request", "Validate the host against an allowlist before requesting.", "if (!in_array(parse_url($url, PHP_URL_HOST), $allowed, true)) exit;"),
        sink(GO, r"\bhttp\.(?:Get|Post|Head|NewRequest)\s*\(", false, Ssrf, High, "CWE-918", "taint-ssrf-go",
             "an outbound HTTP request", "Validate the host against an allowlist before requesting.", "if !allowed[u.Hostname()] { return }"),
        // Open redirect
        sink(JS, r"\b(?:res\.redirect|router\.(?:push|replace)|redirect|permanentRedirect|NextResponse\.redirect|location\.(?:assign|replace)|window\.open)\s*\(", false, OpenRedirect, Medium, "CWE-601", "taint-redirect-js",
             "a redirect", "Only redirect to relative paths that start with a single '/', or to an allowlist of URLs.", "const safe = next?.startsWith('/') && !next.startsWith('//') ? next : '/dashboard';\nrouter.push(safe);"),
        sink(JS, r"\b(?:window\.)?location(?:\.href)?\s*=\s*", false, OpenRedirect, Medium, "CWE-601", "taint-redirect-js-assign",
             "a redirect", "Only redirect to relative paths that start with a single '/', or to an allowlist of URLs.", "if (next.startsWith('/') && !next.startsWith('//')) location.href = next;"),
        sink(PY, r"\b(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(", true, OpenRedirect, Medium, "CWE-601", "taint-redirect-py",
             "a redirect", "Use url_has_allowed_host_and_scheme / only allow relative paths.", "if not next.startswith('/') or next.startswith('//'): next = '/'"),
        sink(PHP, r"\bredirect\s*\(|->away\s*\(", true, OpenRedirect, Medium, "CWE-601", "taint-redirect-laravel",
             "a redirect", "Only allow relative paths or an allowlist.", "return redirect()->to('/dashboard');"),
        sink(PHP, r#"\bheader\s*\(\s*["']Location:"#, false, OpenRedirect, Medium, "CWE-601", "taint-redirect-php",
             "a redirect", "Only allow relative paths or an allowlist.", "header('Location: /dashboard');"),
        sink(RB, r"\bredirect_to\s*\(?", false, OpenRedirect, Medium, "CWE-601", "taint-redirect-ruby",
             "a redirect", "Use only_path: true or an allowlist.", "redirect_to params[:next], allow_other_host: false"),
        // XSS
        sink(JS, r"\.(?:innerHTML|outerHTML)\s*=\s*|\binsertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(", false, Xss, High, "CWE-79", "taint-xss-dom",
             "HTML in the page", "Use textContent, or sanitize with DOMPurify before inserting HTML.", "el.textContent = value;"),
        sink(JS, r"\bnew\s+Response\s*\(", true, Xss, High, "CWE-79", "taint-xss-web-response",
             "an HTML response", "Escape user input before building HTML, or render with a framework component that escapes automatically.", "return new Response(escapeHtml(name), { headers: { 'Content-Type': 'text/plain' } });"),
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
static VALIDATED: LazyLock<Regex> = LazyLock::new(|| re(r#"\.startsWith\(\s*["'`]/["'`]\s*\).*\?|\b(?:isSafeUrl|isRelative\w*|isAllowed\w*|ALLOWED_\w+\.(?:has|includes))\("#));
static STRING_CALL: LazyLock<Regex> = LazyLock::new(|| re(r"\bString\([^()]*\)|[\w.]+\.toString\(\)"));
static STRINGIFY: LazyLock<Regex> = LazyLock::new(|| re(r"\breq(?:uest)?\.params\b|\bString\(|\.toString\(\)|\.trim\(\)|\.to(?:Lower|Upper)Case\(\)|\.normalize\(|^\s*`|\.slice\(|\.substring\("));
static NEST_PARAM: LazyLock<Regex> = LazyLock::new(|| re(r"@(?:Query|Body|Param|Headers|UploadedFile|UploadedFiles|Req)\([^)]*\)\s*([A-Za-z_$][\w$]*)"));
/// Real verification of a caller (not just reading the Authorization header).
static AUTH_VERIFY: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\.auth\.getUser\(|getClaims\(|verifyIdToken|jwt\.verify|jwtVerify|verifyToken|getServerSession|currentUser\(|requireAuth|withAuth|(?:^|[^.\w])auth\(\)|context\.auth")
});
static PY_WEBHOOK_ROUTE: LazyLock<Regex> = LazyLock::new(|| re(r#"^@\w+\.(?:post|route|api_route)\(\s*["'][^"']*webhook"#));
static PY_ADMIN_ROUTE: LazyLock<Regex> = LazyLock::new(|| re(r#"^@\w+\.(?:route|post|put|patch|delete)\(\s*["'][^"']*/admin"#));
static PY_AUTH_DECORATOR: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^@\w*(?:login_required|admin_required|auth|jwt_required|permission|roles?_required|requires?_)|Depends\(\s*\w*(?:user|admin|auth)"));
static PY_WRITE_METHOD: LazyLock<Regex> = LazyLock::new(|| re(r#"methods\s*=\s*\[[^\]]*["'](?:DELETE|POST|PUT|PATCH)["']|^@\w+\.(?:post|put|patch|delete)\("#));
static IDOR_WRITE: LazyLock<Regex> = LazyLock::new(|| re(r"\.(?:update|delete|destroy)\s*\(|\.(?:where|eq)\s*\("));
static OWNER_CHECK: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)session\??\.user\??\.id|user\??\.id\b|userId|user_id|ownerId|owner_id|authorId|createdBy|\.can\(|\bauthorize\w*\(|\bpolicy\w*\("));
static TOOL_EXECUTE: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:execute|func|handler)\s*:\s*(?:async\s*)?\(\s*\{([^}]*)\}"));
static SPRING_PARAM: LazyLock<Regex> = LazyLock::new(|| re(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|ModelAttribute)(?:\([^)]*\))?\s+(?:final\s+)?[\w<>\[\],.?]+\s+(\w+)"));
static TRPC_BUILDER: LazyLock<Regex> = LazyLock::new(|| re(r"[Pp]rocedure\b[^;]*\.(?:query|mutation|subscription)\s*\(|\.input\([^)]*\)\s*\.(?:query|mutation)\s*\("));
static LOOKUP_TABLE: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*[A-Za-z_$][\w$]*\s*\["));
static WRITE_OP: LazyLock<Regex> = LazyLock::new(|| re(r"\.(?:insert|update|upsert|delete|create|createMany|updateMany|deleteMany|destroy|remove|set|del|rpc)\s*\(|\$executeRaw|\b(?:INSERT|UPDATE|DELETE)\b"));
static HTML_HINT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)html|markup|render|template|page|view"));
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
    /// Tainted values already converted to strings (can't carry NoSQL operators).
    stringy: HashSet<String>,
}

impl State {
    fn new(lang: Lang) -> State {
        State { lang, vars: HashMap::new(), whole: HashSet::new(), stringy: HashSet::new() }
    }
    /// Does `code` mention variable `name` (as a whole identifier, not a property `.name`)?
    fn uses(&self, code: &str, name: &str) -> bool {
        uses_var(code, name, self.lang == Php)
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

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Whole-word occurrence of `w` in `text`.
fn has_word(text: &str, w: &str) -> bool {
    text.match_indices(w).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(is_ident) && !text[i + w.len()..].chars().next().is_some_and(is_ident)
    })
}

/// Variable use: whole identifier, not preceded by '.' (property access); PHP variables need '$'.
fn uses_var(code: &str, name: &str, php: bool) -> bool {
    code.match_indices(name).any(|(i, _)| {
        let before = code[..i].chars().next_back();
        let after_ok = !code[i + name.len()..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_');
        let before_ok = if php { before == Some('$') } else { !before.is_some_and(|c| is_ident(c) || c == '.') };
        // `{ name: value }` / `, name: value`: an object key, not a use of the variable.
        let rest = code[i + name.len()..].trim_start();
        let key = !php && rest.starts_with(':') && !rest.starts_with("::") && code[..i].trim_end().ends_with(['{', ',']);
        before_ok && after_ok && !key
    })
}

// ── Interprocedural (cross-file) summaries ──

/// What a function does with its arguments, computed without knowing the callers.
#[derive(Clone, Default)]
pub struct FnSummary {
    pub file: String,
    #[allow(dead_code)]
    pub params: Vec<String>,
    /// (parameter index, file of the sink, hit at the sink)
    pub sinks: Vec<(usize, String, Hit)>,
    /// returns[i]: parameter i flows into the return value
    pub returns: Vec<bool>,
    /// the function returns request data by itself (e.g. `return req.query.next`)
    pub returns_source: bool,
}

pub type Summaries = HashMap<String, Vec<FnSummary>>;

/// Per-file context for one analysis pass.
struct Ctx<'a> {
    lang: Lang,
    rel: &'a str,
    mongo: bool,
    summaries: &'a Summaries,
    /// Summarized function names this file can call (imported or defined here).
    callable: HashSet<String>,
    /// Browser-side code (SSRF does not apply).
    client: bool,
}

static SERVER_MARKERS: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"from\s+["'](?:express|fastify|hono|koa|next/server|@nestjs/[\w-]+|node:http|http|@remix-run/node)["']|require\(\s*["'](?:express|fastify|koa|http)["']|Deno\.serve|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|loader|action)\b|["']use server["']|onRequest\(|createServer\("#)
});
static CLIENT_DIRS: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|/)(?:components|hooks|contexts?|stores?)/"));

static CALL: LazyLock<Regex> = LazyLock::new(|| re(r"([A-Za-z_$][\w$]*)\s*\("));

/// Every call in `code` as (function name, text after the opening parenthesis), including calls
/// nested inside other calls' arguments.
fn calls(code: &str) -> Vec<(&str, &str)> {
    CALL.captures_iter(code)
        .filter(|c| {
            let start = c.get(1).unwrap().start();
            start == 0 || !code[..start].chars().next_back().is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$')
        })
        .map(|c| (c.get(1).unwrap().as_str(), &code[c.get(0).unwrap().end()..]))
        .collect()
}
static RETURN_JS: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*return\s+(.+?);?\s*$"));
static RETURN_PY: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*return\s+(.+)$"));
static IMPORT_LINE: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*import\b|\brequire\s*\(|^\s*from\s+\S+\s+import\b|^\s*(?:export\s+)?\{[^}]*\}\s*=\s*require"));
static JS_DEF: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)|^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]+)?=>\s*\{?\s*$|^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)")
});
static PY_DEF_ANY: LazyLock<Regex> = LazyLock::new(|| re(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\((.*)\)\s*(?:->.*)?:\s*$"));

/// Top-level comma-separated arguments of a call, given the text right after "(".
fn split_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    for (k, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    if !s[start..k].trim().is_empty() {
                        out.push(&s[start..k]);
                    }
                    return out;
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                out.push(&s[start..k]);
                start = k + 1;
            }
            _ => {}
        }
    }
    if !s[start..].trim().is_empty() {
        out.push(&s[start..]);
    }
    out
}

/// Positional parameter names (destructured parameters keep their slot as "_").
fn positional_params(params: &str, lang: Lang) -> Vec<String> {
    let mut v: Vec<String> = split_args(params)
        .into_iter()
        .map(|p| {
            let p = p.trim().trim_start_matches("...").trim_start_matches('*');
            if p.starts_with('{') || p.starts_with('[') {
                return "_".to_string();
            }
            p.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect()
        })
        .collect();
    if lang == Py && v.first().is_some_and(|f| f == "self" || f == "cls") {
        v.remove(0);
    }
    v
}

/// (name, params, def line, last body line) of every function in a file.
fn functions(f: &SourceFile, lines: &[&str]) -> Vec<(String, Vec<String>, usize, usize)> {
    let mut out = Vec::new();
    match f.lang {
        Js => {
            for (i, l) in lines.iter().enumerate() {
                let Some(c) = JS_DEF.captures(l) else { continue };
                let (name, params) = match (c.get(1), c.get(3), c.get(5)) {
                    (Some(n), _, _) => (n.as_str(), c.get(2).map_or("", |m| m.as_str())),
                    (_, Some(n), _) => (n.as_str(), c.get(4).map_or("", |m| m.as_str())),
                    (_, _, Some(n)) => (n.as_str(), c.get(6).map_or("", |m| m.as_str())),
                    _ => continue,
                };
                // Body ends where the braces opened on the definition line close again.
                let mut depth = 0i32;
                let mut opened = false;
                let mut end = i;
                for (j, l2) in lines.iter().enumerate().skip(i).take(400) {
                    for ch in strip_strings(l2, Js).chars() {
                        match ch {
                            '{' => {
                                depth += 1;
                                opened = true;
                            }
                            '}' => depth -= 1,
                            _ => {}
                        }
                    }
                    end = j;
                    if opened && depth <= 0 {
                        break;
                    }
                }
                if opened {
                    out.push((name.to_string(), positional_params(params, Js), i, end));
                }
            }
        }
        Py => {
            for (i, l) in lines.iter().enumerate() {
                let Some(c) = PY_DEF_ANY.captures(l) else { continue };
                let indent = c[1].len();
                let mut end = i;
                for (j, l2) in lines.iter().enumerate().skip(i + 1).take(400) {
                    if l2.trim().is_empty() {
                        continue;
                    }
                    if l2.len() - l2.trim_start().len() <= indent {
                        break;
                    }
                    end = j;
                }
                out.push((c[2].to_string(), positional_params(&c[3], Py), i, end));
            }
        }
        _ => {}
    }
    out
}

fn ctx_for<'a>(f: &'a SourceFile, summaries: &'a Summaries) -> Ctx<'a> {
    // Names this file can call: identifiers on import lines plus functions defined here.
    let mut callable = HashSet::new();
    if !summaries.is_empty() {
        for l in f.content.lines() {
            let is_import = IMPORT_LINE.is_match(l);
            let def = if is_import { None } else { JS_DEF.captures(l).or_else(|| PY_DEF_ANY.captures(l)) };
            if is_import {
                for w in l.split(|c: char| !is_ident(c)).filter(|w| !w.is_empty()) {
                    if summaries.contains_key(w) {
                        callable.insert(w.to_string());
                    }
                }
            } else if let Some(c) = def {
                for g in [1usize, 2, 3, 5] {
                    if let Some(m) = c.get(g) {
                        if summaries.contains_key(m.as_str()) {
                            callable.insert(m.as_str().to_string());
                        }
                    }
                }
            }
        }
    }
    let client = f.lang == Js
        && !SERVER_MARKERS.is_match(&f.content)
        && !f.rel.contains("pages/api/")
        && (f.content.contains("\"use client\"") || f.content.contains("'use client'") || CLIENT_DIRS.is_match(&f.rel) || (f.rel.ends_with(".tsx") || f.rel.ends_with(".jsx")) && !f.rel.contains("app/"));
    Ctx { lang: f.lang, rel: &f.rel, mongo: MONGO_FILE.is_match(&f.content), summaries, callable, client }
}

/// Is `code` tainted? Considers request sources, tainted variables and calls whose summary says
/// the return value carries user input.
fn taint_of(st: &State, cx: &Ctx, code: &str) -> Option<(usize, String)> {
    let code = remove_sanitized(code);
    if let Some(m) = source_re(st.lang).and_then(|r| r.find(&code)) {
        return Some((usize::MAX, format!("`{}`", m.as_str().trim_end_matches('('))));
    }
    let mut best: Option<(usize, String)> = None;
    for (name, (line, _)) in &st.vars {
        if st.uses(&code, name) && best.as_ref().is_none_or(|b| *line < b.0) {
            best = Some((*line, format!("`{name}`")));
        }
    }
    if best.is_some() {
        return best;
    }
    for (name, after) in calls(&code) {
        if !cx.callable.contains(name) {
            continue;
        }
        let args = split_args(after);
        for d in cx.summaries.get(name).into_iter().flatten() {
            if d.returns_source {
                return Some((usize::MAX, format!("the value returned by `{name}()` (request data)")));
            }
            for (k, a) in args.iter().enumerate() {
                if d.returns.get(k).copied().unwrap_or(false) {
                    let mut st2 = State::new(st.lang);
                    st2.vars = st.vars.clone();
                    if let Some((line, what)) = taint_of_simple(&st2, a) {
                        return Some((line, format!("{what} via `{name}()`")));
                    }
                }
            }
        }
    }
    None
}

fn taint_of_simple(st: &State, code: &str) -> Option<(usize, String)> {
    let code = remove_sanitized(code);
    if let Some(m) = source_re(st.lang).and_then(|r| r.find(&code)) {
        return Some((usize::MAX, format!("`{}`", m.as_str().trim_end_matches('('))));
    }
    st.vars.iter().filter(|(n, _)| st.uses(&code, n)).map(|(n, (l, _))| (*l, format!("`{n}`"))).min_by_key(|x| x.0)
}

enum HostPart<'a> {
    /// URL starts with literal text, so the host is fixed by the code.
    Fixed,
    /// URL starts with an interpolation; only this expression decides the host.
    Expr(&'a str),
    /// The whole argument is an expression.
    Whole,
}

/// `arg` is string-stripped code: literal text is blanked but quotes and interpolations remain.
fn host_part(arg: &str) -> HostPart<'_> {
    let a = arg.strip_prefix('f').filter(|r| r.starts_with(['"', '\''])).unwrap_or(arg);
    let mut chars = a.chars();
    let Some(q) = chars.next().filter(|c| matches!(c, '"' | '\'' | '`')) else { return HostPart::Whole };
    let rest = &a[q.len_utf8()..];
    let open = if q == '`' { "${" } else { "{" };
    if let Some(inner) = rest.strip_prefix(open) {
        let end = inner.find('}').unwrap_or(inner.len());
        return HostPart::Expr(&inner[..end]);
    }
    if rest.starts_with(q) {
        return HostPart::Whole; // empty literal, e.g. "" + url
    }
    HostPart::Fixed
}

#[derive(Default)]
struct StepOut {
    hits: Vec<Hit>,
    /// Hits located in another file (reached through a call).
    remote: Vec<(String, Hit)>,
    /// Taint of a `return` expression on this line.
    returned: Option<(usize, String)>,
}

/// Number of letters inside string literals on a line (instruction text, not just "" defaults).
fn literal_text_len(s: &str) -> usize {
    let mut n = 0;
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) if c.is_alphabetic() => n += 1,
            Some(_) => {}
            None if matches!(c, '"' | '\'' | '`') => quote = Some(c),
            None => {}
        }
    }
    n
}

/// Analyses one line: sinks, calls into summarized functions, then assignments.
fn step(st: &mut State, cx: &Ctx, i: usize, raw: &str) -> StepOut {
    let lang = cx.lang;
    let mut out = StepOut::default();
    let code = strip_strings(raw, lang);

    // ── sinks (prefiltered with one RegexSet pass) ──
    let mut matched: Vec<usize> = SINK_ONLY_SETS.get(&lang).map(|(set, ids)| set.matches(&code).into_iter().map(|k| ids[k]).collect()).unwrap_or_default();
    if let Some((set, ids)) = SINK_ONLY_SETS.get(&lang) {
        if code.len() == raw.len() && (raw.contains("spawn") || raw.contains("execFile")) {
            matched.extend(set.matches(raw).into_iter().map(|k| ids[k]).filter(|&i| SINKS[i].id.ends_with("-shell")));
            matched.sort_unstable();
            matched.dedup();
        }
    }
    for s in matched.iter().map(|&i| &SINKS[i]) {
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
        if s.id == "taint-xss-response" && !raw.contains('<') && !HTML_HINT.is_match(arg) {
            continue; // res.send of plain data is JSON/text, not HTML
        }
        if s.id == "taint-xss-web-response" && !raw.contains("text/html") {
            continue;
        }
        if s.id == "taint-cmdi-py" && arg.trim_start().starts_with('[') && !raw.contains("shell=True") {
            continue; // argument list without a shell: no shell injection
        }
        let mut arg = arg;
        if s.cat == Category::SqlInjection && TRPC_BUILDER.is_match(raw) {
            continue;
        }
        // Inline validation inside the sink call, e.g. redirect(v.startsWith('/') && !v.startsWith('//') ? v : '/').
        if s.cat == Category::OpenRedirect && VALIDATED.is_match(raw) {
            continue;
        }
        if s.cat == Category::Ssrf {
            if cx.client {
                continue; // a browser fetch can't reach the server's internal network
            }
            // Only the part of the URL that decides the host matters.
            if LOOKUP_TABLE.is_match(arg) {
                continue; // URL picked from a fixed table, e.g. URLS[source]
            }
            match host_part(arg.trim_start()) {
                HostPart::Fixed => continue,
                HostPart::Expr(e) => arg = e,
                HostPart::Whole => {}
            }
        }
        if let Some((origin, what)) = taint_of(st, cx, arg) {
            out.hits.push(hit_for(s.cat, s.sev, s.cwe, s.id, s.what, s.fix, s.example, i, origin, &what));
        }
    }
    if lang == Js && cx.mongo {
        if let Some(m) = NOSQL_SINK.find(&code) {
            let arg = first_arg(&code[m.end()..]);
            // String(x) / x.toString() inside the query object can't carry operators.
            let arg_owned = STRING_CALL.replace_all(arg, " __str__ ").into_owned();
            let arg = arg_owned.as_str();
            let only_strings = source_re(lang).is_none_or(|r| r.find_iter(arg).all(|m| m.as_str().contains("params")))
                && st.vars.keys().filter(|v| st.uses(arg, v)).all(|v| st.stringy.contains(v));
            if arg.trim_start().starts_with('{') && !only_strings {
                if let Some((origin, what)) = taint_of(st, cx, arg) {
                    out.hits.push(hit_for(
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
        if let Some(w) = st.whole.iter().find(|w| st.uses(args, w)).cloned().or(inline) {
            out.hits.push(Hit {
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

    // ── calls into summarized functions: user input passed as an argument that reaches a sink ──
    for (name, after) in calls(&code) {
        if !cx.callable.contains(name) {
            continue;
        }
        let args = split_args(after);
        for d in cx.summaries.get(name).into_iter().flatten() {
            for (k, sink_file, h) in &d.sinks {
                let Some(arg) = args.get(*k) else { continue };
                if h.rule_id == "taint-mass-assignment" {
                    // Only a whole request object (not a single field) makes this mass assignment.
                    let whole = st.whole.iter().any(|w| st.uses(arg, w)) || WHOLE_INLINE.is_match(arg);
                    if !whole {
                        continue;
                    }
                }
                let Some((origin, what)) = taint_of(st, cx, arg) else { continue };
                let from = if origin == usize::MAX || origin == i { String::new() } else { format!(" (from line {})", origin + 1) };
                let mut h2 = h.clone();
                h2.desc = format!(
                    "Cross-file data-flow: {what}{from} in {}:{} is passed to `{name}()` as argument {}, and that value reaches this line without validation. {}",
                    cx.rel,
                    i + 1,
                    k + 1,
                    h.title
                );
                if sink_file == cx.rel {
                    out.hits.push(h2);
                } else {
                    out.remote.push((sink_file.clone(), h2));
                }
            }
        }
    }

    // ── return value ──
    let ret = if lang == Py { RETURN_PY.captures(raw) } else { RETURN_JS.captures(raw) };
    if let Some(c) = ret {
        out.returned = taint_of(st, cx, &strip_strings(&c[1], lang));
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
        match taint_of(st, cx, &rhs_code).filter(|_| !validated) {
            Some((origin, what)) => {
                // Prompt built from user input
                if PROMPT_VAR.is_match(&name) && literal_text_len(&rhs) >= 12 {
                    out.hits.push(Hit {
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
                if STRINGIFY.is_match(&rhs) {
                    st.stringy.insert(name.clone());
                } else {
                    st.stringy.remove(&name);
                }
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
    out
}

/// Summaries for every function in the project, refined over a few rounds so chains
/// (route -> service -> repository) are followed.
static SINK_SETS: LazyLock<Vec<(Lang, regex::RegexSet)>> = LazyLock::new(|| {
    [Js, Py]
        .into_iter()
        .map(|l| {
            let mut pats: Vec<String> = SINKS.iter().filter(|s| s.langs.contains(&l)).map(|s| s.re.as_str().to_string()).collect();
            pats.push(ORM_WRITE.as_str().to_string());
            pats.push(NOSQL_SINK.as_str().to_string());
            (l, regex::RegexSet::new(pats).unwrap())
        })
        .collect()
});

/// Per language: a RegexSet over the SINKS patterns and the SINKS index of each entry.
static SINK_ONLY_SETS: LazyLock<HashMap<Lang, (regex::RegexSet, Vec<usize>)>> = LazyLock::new(|| {
    [Js, Py, Php, Go, Ruby, Java]
        .into_iter()
        .map(|l| {
            let ids: Vec<usize> = SINKS.iter().enumerate().filter(|(_, s)| s.langs.contains(&l)).map(|(i, _)| i).collect();
            (l, (regex::RegexSet::new(ids.iter().map(|&i| SINKS[i].re.as_str())).unwrap(), ids))
        })
        .collect()
});

struct FnInfo {
    file: usize,
    name: String,
    params: Vec<String>,
    start: usize,
    end: usize,
    /// Body can reach a sink or return something on its own (worth summarizing in round 0).
    interesting: bool,
    /// Names called in the body.
    calls: HashSet<String>,
}

/// Summaries for every function in the project, refined over a few rounds so chains
/// (route -> service -> repository) are followed. Functions with no sink, no return of their
/// inputs and no calls into summarized functions are skipped.
pub fn summarize(files: &[SourceFile]) -> Summaries {
    let mut fns: Vec<FnInfo> = Vec::new();
    for (fi, f) in files.iter().enumerate().filter(|(_, f)| matches!(f.lang, Js | Py)) {
        let lines: Vec<&str> = f.content.lines().collect();
        let set = &SINK_SETS.iter().find(|(l, _)| *l == f.lang).unwrap().1;
        for (name, params, start, end) in functions(f, &lines) {
            if params.len() > 8 || end - start > 400 {
                continue;
            }
            let body: Vec<String> = lines[start + 1..=end.min(lines.len() - 1)].iter().map(|l| strip_strings(l, f.lang)).collect();
            let text = body.join("\n");
            let ret_param = body.iter().any(|l| l.trim_start().starts_with("return") && params.iter().any(|p| p != "_" && uses_var(l, p, false)));
            let returns_src = source_re(f.lang).is_some_and(|r| r.is_match(&text)) && text.contains("return");
            let interesting = set.is_match(&text) || ret_param || returns_src;
            let calls: HashSet<String> = calls(&text).into_iter().map(|(n, _)| n.to_string()).collect();
            fns.push(FnInfo { file: fi, name, params, start, end, interesting, calls });
        }
    }

    let mut current: HashMap<usize, FnSummary> = HashMap::new();
    let mut summaries: Summaries = HashMap::new();
    for round in 0..3 {
        let mut changed = false;
        let mut ctx_cache: HashMap<usize, Ctx> = HashMap::new();
        for (id, info) in fns.iter().enumerate() {
            let relevant = if round == 0 { info.interesting } else { info.calls.iter().any(|c| summaries.contains_key(c)) };
            if !relevant {
                continue;
            }
            let f = &files[info.file];
            let cx = ctx_cache.entry(info.file).or_insert_with(|| ctx_for(f, &summaries));
            let lines: Vec<&str> = f.content.lines().collect();
            let sum = summarize_fn(f, &lines, cx, info);
            let useful = sum.returns_source || sum.returns.iter().any(|x| *x) || !sum.sinks.is_empty();
            let before = current.get(&id).map(|s| (s.sinks.len(), s.returns.clone(), s.returns_source));
            if useful {
                if before != Some((sum.sinks.len(), sum.returns.clone(), sum.returns_source)) {
                    changed = true;
                }
                current.insert(id, sum);
            }
        }
        summaries = HashMap::new();
        for (id, sum) in &current {
            summaries.entry(fns[*id].name.clone()).or_default().push(sum.clone());
        }
        if round > 0 && !changed {
            break;
        }
    }
    summaries
}

fn summarize_fn(f: &SourceFile, lines: &[&str], cx: &Ctx, info: &FnInfo) -> FnSummary {
    let (start, end) = (info.start, info.end);
    let params = &info.params;
    let mut sum = FnSummary { file: f.rel.clone(), params: params.clone(), returns: vec![false; params.len()], ..Default::default() };
    let body = |st: &mut State, on: &mut dyn FnMut(StepOut)| {
        for (i, raw) in lines.iter().enumerate().take(end + 1).skip(start + 1) {
            if raw.len() > 2000 || f.lang.is_comment(raw.trim_start()) {
                continue;
            }
            on(step(st, cx, i, raw));
        }
    };
    // Does it return request data on its own?
    let mut st = State::new(f.lang);
    let mut rs = false;
    body(&mut st, &mut |o| rs |= o.returned.is_some());
    sum.returns_source = rs;
    // Each parameter on its own.
    for (k, p) in params.iter().enumerate() {
        if p == "_" || p.is_empty() {
            continue;
        }
        let mut st = State::new(f.lang);
        st.vars.insert(p.clone(), (start, format!("`{p}`")));
        st.whole.insert(p.clone());
        let mut sinks = Vec::new();
        let mut returns = false;
        body(&mut st, &mut |o| {
            returns |= o.returned.is_some();
            sinks.extend(o.hits.into_iter().map(|h| (f.rel.clone(), h)));
            sinks.extend(o.remote);
        });
        sum.returns[k] = returns;
        sum.sinks.extend(sinks.into_iter().map(|(file, h)| (k, file, h)));
    }
    sum
}

/// Taint analysis for the whole project. Result is indexed like `files`; hits reached through
/// calls are attributed to the file that contains the sink.
/// Auth enforced in Next.js middleware, and the path prefixes it covers (empty = everything).
#[derive(Default, Clone)]
pub struct Middleware {
    pub auth: bool,
    pub prefixes: Vec<String>,
}

static MW_FILE: LazyLock<Regex> = LazyLock::new(|| re(r"^(?:src/)?middleware\.[jt]s$"));
static MW_PATH: LazyLock<Regex> = LazyLock::new(|| re(r#"["'](/[^"'\s]*)["']"#));
static PUBLIC_ROUTE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)contact|feedback|newsletter|subscribe|waitlist|sign-?up|register|login|logout|sign-?in|auth|webhook|cron|health|track|analytics|/og|unsubscribe|forgot|reset|verify|callback|public|views?|likes?|clicks?|votes?|reactions?|impressions?|share|csp|report-uri|reports?/csp|beacon|telemetry|vitals")
});

fn middleware_of(files: &[SourceFile]) -> Middleware {
    let Some(f) = files.iter().find(|f| MW_FILE.is_match(&f.rel)) else { return Middleware::default() };
    let auth = AUTH_CHECK.is_match(&f.content) || (f.content.contains("redirect") && f.content.to_lowercase().contains("login"));
    let prefixes = if f.content.contains("matcher") {
        MW_PATH.captures_iter(&f.content).map(|c| c[1].split([':', '(', '*']).next().unwrap_or("").trim_end_matches('/').to_string()).collect()
    } else {
        Vec::new()
    };
    Middleware { auth, prefixes }
}

/// URL path of a Next.js route file, e.g. app/(admin)/api/users/route.ts -> /api/users
fn route_path(rel: &str) -> String {
    let p = rel.split("app/").nth(1).or_else(|| rel.split("pages/").nth(1)).unwrap_or(rel);
    let p = p.trim_end_matches(|c| c != '/').trim_end_matches('/');
    let segs: Vec<&str> = p.split('/').filter(|s| !(s.starts_with('(') && s.ends_with(')'))).collect();
    format!("/{}", segs.join("/"))
}

pub fn trace_all(files: &[SourceFile]) -> Vec<Vec<Hit>> {
    let t0 = std::time::Instant::now();
    let summaries = summarize(files);
    if std::env::var("SCAN_TIMING").is_ok() {
        eprintln!("timing: summaries {} ms ({} names)", t0.elapsed().as_millis(), summaries.len());
    }
    let mw = middleware_of(files);
    let index: HashMap<&str, usize> = files.iter().enumerate().map(|(i, f)| (f.rel.as_str(), i)).collect();
    let mut out: Vec<Vec<Hit>> = vec![Vec::new(); files.len()];
    for (fi, f) in files.iter().enumerate() {
        let (local, remote) = trace_file(f, &summaries, &mw);
        out[fi].extend(local);
        for (file, h) in remote {
            if let Some(&ti) = index.get(file.as_str()) {
                out[ti].push(h);
            }
        }
    }
    out
}

#[allow(dead_code)]
pub fn trace(f: &SourceFile) -> Vec<Hit> {
    trace_file(f, &HashMap::new(), &Middleware::default()).0
}

fn trace_file(f: &SourceFile, summaries: &Summaries, mw: &Middleware) -> (Vec<Hit>, Vec<(String, Hit)>) {
    let lang = f.lang;
    if source_re(lang).is_none() {
        return (Vec::new(), Vec::new());
    }
    let lines: Vec<&str> = f.content.lines().collect();
    let use_server = lines.iter().take(5).any(|l| l.trim().trim_end_matches(';') == "\"use server\"" || l.trim().trim_end_matches(';') == "'use server'");
    let next_handler = lang == Js && (f.content.contains("{ params }") || f.content.contains("{ searchParams }"));
    // tRPC procedures: `input` is client data; with z.any()/z.unknown()/z.record() it is an unchecked whole object.
    let trpc = lang == Js && f.content.contains("Procedure") && f.content.contains(".input(");
    let trpc_whole = trpc && (f.content.contains("z.any()") || f.content.contains("z.unknown()") || f.content.contains("z.record("));
    let cx = ctx_for(f, summaries);
    let mut st = State::new(lang);
    let seed = |st: &mut State, line: usize| {
        st.vars.clear();
        st.whole.clear();
        if next_handler {
            for n in ["params", "searchParams"] {
                st.vars.insert(n.to_string(), (line, format!("the route's `{n}`")));
            }
        }
        if trpc {
            st.vars.insert("input".into(), (line, "the tRPC procedure `input`".into()));
            if trpc_whole {
                st.whole.insert("input".into());
            }
        }
    };
    seed(&mut st, 0);
    let mut hits: Vec<Hit> = Vec::new();
    let mut remote: Vec<(String, Hit)> = Vec::new();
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
        // NestJS: @Query()/@Body()/@Param()/@Headers()/@UploadedFile() parameters are request data.
        if lang == Js {
            for c in NEST_PARAM.captures_iter(raw) {
                st.vars.insert(c[1].to_string(), (i, format!("the `{}` request parameter", &c[1])));
            }
            // AI SDK / LangChain tools: the model chooses these arguments.
            if let Some(c) = TOOL_EXECUTE.captures(raw) {
                for n in param_names(&c[1]) {
                    st.vars.insert(n.clone(), (i, format!("the LLM-chosen tool argument `{n}`")));
                }
            }
        }
        if lang == Java {
            for c in SPRING_PARAM.captures_iter(raw) {
                st.vars.insert(c[1].to_string(), (i, format!("the `{}` request parameter", &c[1])));
            }
        }
        let o = step(&mut st, &cx, i, raw);
        hits.extend(o.hits);
        remote.extend(o.remote);
    }
    hits.extend(file_checks(f, &lines, use_server, mw));
    (hits, remote)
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
static WEBHOOK_HINT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)webhook|checkout\.session|payment_intent|invoice\.paid|stripe-signature|x-hub-signature|svix"));
static SERVER_ACTION_FN: LazyLock<Regex> = LazyLock::new(|| re(r"^export\s+(?:async\s+)?function\s+(\w+)"));
static DATA_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b(?:prisma|db|sql|knex|drizzle|supabase|mongoose|collection|kv|redis)\b[\w.]*\.(?:create|update|upsert|delete|insert|query|execute|from|set|del|remove|destroy)|\$executeRaw|\$queryRaw")
});

static SERVERLESS_HANDLER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bDeno\.serve\s*\(|^\s*serve\s*\(\s*async|\bfunctions\.(?:https\.onRequest|region\([^)]*\)\.https\.onRequest)\s*\(|\bonRequest\s*\(|^export\s+(?:const|async\s+function)\s+handler\b|^exports\.handler\s*=")
});
/// Functions that are meant to run without a user session (scheduled jobs, queues, unsubscribe links, tests).
static INTERNAL_FN: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)cron|queue|schedul|unsubscribe|selftest|self-test|health|test|seed|migrat|backup|digest"));
static CRITICAL_OP: LazyLock<Regex> = LazyLock::new(|| re(r"\bauth\.admin\.\w+|setCustomUserClaims|admin\.auth\(\)\.(?:delete|update|create)\w*"));
static PRIVILEGED_OP: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bauth\.admin\.|setCustomUserClaims|admin\.auth\(\)\.(?:delete|update|create)|\.(?:insert|update|upsert|delete)\s*\(|\.(?:set|update|delete|add)\s*\(\s*\{?|firestore\(\)\.|\bservice_role\b|SERVICE_ROLE")
});

fn file_checks(f: &SourceFile, lines: &[&str], use_server: bool, mw: &Middleware) -> Vec<Hit> {
    let mut out = Vec::new();
    if f.lang == Py {
        let mut decorators: Vec<&str> = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            if l.starts_with('@') {
                decorators.push(l);
                continue;
            }
            if PY_DEF.is_match(l) && !decorators.is_empty() {
                let end = lines.iter().enumerate().skip(i + 1).find(|(_, x)| !x.trim().is_empty() && !x.starts_with([' ', '\t'])).map(|(j, _)| j).unwrap_or(lines.len());
                let body = lines[i..end].join("\n");
                let route = decorators.iter().any(|d| PY_ROUTE_DECORATOR.is_match(d) || d.contains("@api_view"));
                let allow_any = decorators.iter().any(|d| d.contains("AllowAny"));
                let authed = decorators.iter().any(|d| PY_AUTH_DECORATOR.is_match(d)) || PY_AUTH_DECORATOR.is_match(l) || AUTH_VERIFY.is_match(&body);
                if route && decorators.iter().any(|d| PY_WEBHOOK_ROUTE.is_match(d)) && !WEBHOOK_VERIFY.is_match(&body) {
                    out.push(Hit {
                        line: i,
                        cat: Category::AuthJwt,
                        sev: Severity::Critical,
                        cwe: "CWE-345",
                        rule_id: "webhook-no-signature-py",
                        title: "Webhook accepts events without verifying the signature".into(),
                        desc: "This webhook trusts whatever JSON is POSTed to it. Anyone can send a fake \"payment succeeded\" event and get orders marked as paid.".into(),
                        fix: "Verify the provider's signature on the raw body before trusting the event.",
                        example: "event = stripe.Webhook.construct_event(await request.body(), request.headers['stripe-signature'], WEBHOOK_SECRET)",
                    });
                } else if route && (allow_any || decorators.iter().any(|d| PY_ADMIN_ROUTE.is_match(d))) && decorators.iter().any(|d| PY_WRITE_METHOD.is_match(d) || d.contains("\"DELETE\"") || d.contains("\"PUT\"") || d.contains("\"PATCH\"")) && (allow_any || !authed) {
                    out.push(Hit {
                        line: i,
                        cat: Category::AccessControl,
                        sev: Severity::High,
                        cwe: "CWE-862",
                        rule_id: "py-admin-route-no-auth",
                        title: "Admin route changes data without an authentication check".into(),
                        desc: "This /admin endpoint modifies data but has no login/role decorator and never checks the caller. Anyone can call it directly.".into(),
                        fix: "Add an auth decorator (e.g. @login_required plus an admin role check) or a FastAPI dependency that verifies the user.",
                        example: "@bp.route('/admin/users/<int:uid>', methods=['DELETE'])\n@login_required\n@admin_required\ndef delete_user(uid): ...",
                    });
                }
                decorators.clear();
            } else if !l.trim().is_empty() {
                decorators.clear();
            }
        }
        return out;
    }
    if f.lang != Js {
        return out;
    }
    let has_auth = AUTH_CHECK.is_match(&f.content);
    let path = route_path(&f.rel);
    let mw_covers = mw.auth && (mw.prefixes.is_empty() || mw.prefixes.iter().any(|p| !p.is_empty() && path.starts_with(p.as_str())));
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
            } else if !has_auth && !mw_covers && !PUBLIC_ROUTE.is_match(&path) {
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
    let internal_fn = INTERNAL_FN.is_match(&f.rel);
    if !internal_fn && !AUTH_VERIFY.is_match(&f.content) && !NEXT_ROUTE_FILE.is_match(&f.rel) && !WEBHOOK_HINT.is_match(&f.content) {
        let handlers: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| SERVERLESS_HANDLER.is_match(l)).map(|(i, _)| i).collect();
        for (k, &start) in handlers.iter().enumerate() {
            let end = handlers.get(k + 1).copied().unwrap_or(lines.len());
            let body = lines[start..end].join("\n");
            if let Some(op) = CRITICAL_OP.find(&body).or_else(|| PRIVILEGED_OP.find(&body)) {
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
    // Server Actions that check the session but never check the record belongs to the caller (IDOR).
    if use_server && AUTH_VERIFY.is_match(&f.content) {
        let mut fn_starts: Vec<(usize, String, String)> = lines.iter().enumerate().filter_map(|(i, l)| JS_EXPORTED_FN.captures(l).map(|c| (i, SERVER_ACTION_FN.captures(l).map(|n| n[1].to_string()).unwrap_or_default(), c[1].to_string()))).collect();
        fn_starts.push((lines.len(), String::new(), String::new()));
        for w in fn_starts.windows(2) {
            let (start, name, params) = (&w[0].0, &w[0].1, &w[0].2);
            let body = &lines[*start..w[1].0];
            let ids: Vec<String> = param_names(params).into_iter().filter(|p| p.to_lowercase().ends_with("id")).collect();
            if ids.is_empty() || OWNER_CHECK.is_match(&body.join("\n")) {
                continue;
            }
            if let Some((k, _)) = body.iter().enumerate().find(|(_, l)| IDOR_WRITE.is_match(l) && DATA_WRITE.is_match(l) && ids.iter().any(|p| uses_var(l, p, false))) {
                out.push(Hit {
                    line: start + k,
                    cat: Category::AccessControl,
                    sev: Severity::High,
                    cwe: "CWE-639",
                    rule_id: "server-action-idor",
                    title: format!("Server Action `{name}` changes a record by id without checking who owns it"),
                    desc: format!("The action checks that someone is logged in, then updates/deletes the record whose id the caller sent ({}), without checking it belongs to them. Any logged-in user can change other users' data by sending a different id.", ids.join(", ")),
                    fix: "Add the owner to the query (e.g. where id = ? AND userId = session.user.id) or load the record and compare its owner first.",
                    example: "await db.update(projects).set({ name }).where(and(eq(projects.id, projectId), eq(projects.ownerId, session.user.id)));",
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
            if DATA_WRITE.is_match(&body) && WRITE_OP.is_match(&body) {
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
