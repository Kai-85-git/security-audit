#!/usr/bin/env python3
"""
triage_scan.py — セキュリティ監査の「トリアージ（優先度付け）」フェーズを自動化する。

Claude Mythos / Project Glasswing がソースファイルを「脆弱性の存在しそうな度合い」で
1〜5 にランク付けし、高ランクから深掘りするのと同じ発想を、依存ライブラリなしの
パターン照合で再現する補助ツール。

v0.2 の追加:
  - シークレット検出の精度向上（プロバイダ別パターン＋プレースホルダ除外＋エントロピー）
  - 新カテゴリ（XXE / プロトタイプ汚染 / SSTI / オープンリダイレクト / ReDoS /
    マスアサインメント / NoSQLi / 機微情報ロギング / LDAPi）
  - SARIF 2.1.0 出力（--sarif）で GitHub code scanning / CI に連携
  - --files（特定ファイルのみ走査。pre-commit 用）/ --secrets-only / --fail-on（CI 用の非ゼロ終了）

v0.3 の追加:
  - AI/LLM アプリ向けカテゴリ（プロンプトインジェクション素地 / LLM 出力の危険シンク流入 /
    trust_remote_code・pickle 形式モデルの無検証ロード）。catalog の「AI/LLM アプリケーション」節と対応
  - AI 系プロバイダのシークレット検出（Anthropic / OpenAI / Hugging Face / GitLab / npm /
    Supabase / Google OAuth クライアントシークレット）
  - 言語カバレッジ拡充（Go: exec.Command・template.HTML・Sprintf SQL、PHP: スーパーグローバル→
    コマンド/インクルード、Ruby: Marshal.load・constantize・send(params)、JS: spawn shell:true、
    アーカイブ展開の Zip Slip）
  - --exclude（fnmatch パターンでパスを除外。テスト・フィクスチャの誤検知抑制用）

注意:
  - これは検出（detection）専用。エクスプロイトは一切生成しない。
  - パターン照合のためノイズ（誤検知）を含む。深掘り・検証は人/AIが行う前提。
  - 「ヒットしない=安全」ではない。ロジック欠陥やビジネスロジックの不備は拾えない。

使い方:
  python triage_scan.py <対象ディレクトリ> [--top N] [--min-score 1] [--json out.json] [--sarif out.sarif]
  python triage_scan.py --files a.py b.js --secrets-only --fail-on 1   # pre-commit 用
"""

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict

TOOL_NAME = "security-audit-triage"
TOOL_VERSION = "0.3.0"
TOOL_URI = "https://www.anthropic.com/claude/mythos"

# --- 解析対象外（ノイズ・バイナリ・自動生成物）-------------------------------
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
    ".next", ".nuxt", "target", "__pycache__", ".venv", "venv", "env",
    ".mypy_cache", ".pytest_cache", "coverage", ".idea", ".vscode",
    "bower_components", "Pods", ".terraform", "site-packages",
}
SKIP_EXT = {
    ".min.js", ".lock", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".gz",
    ".mp4", ".mp3", ".wav", ".pyc", ".class", ".o", ".so", ".dll", ".exe",
    ".csv", ".parquet",
}
MAX_BYTES = 2_000_000  # 2MB を超えるファイルはスキップ（生成物・データの可能性）

# --- 一般検出パターン ---------------------------------------------------------
# (正規表現, カテゴリ, CWE, 重み) — 重みが高いほど深掘り優先度が上がる。
# パターンは「攻撃者制御の入力が危険なシンクに届きうる箇所」を広めに拾う方針。
PATTERNS = [
    # --- SQL インジェクション (CWE-89) ---
    (r"(?i)(execute|executemany|query|cursor\.execute)\s*\(\s*f?['\"].*(select|insert|update|delete).*\{", "sql_injection", "CWE-89", 4),
    (r"(?i)(select|insert into|update|delete from)\b.*['\"]\s*\+\s*\w", "sql_injection", "CWE-89", 4),
    (r"(?i)(select|update|delete|insert).*%\s*\(?\s*(request|params|args|input|user)", "sql_injection", "CWE-89", 3),

    # --- NoSQL インジェクション (CWE-943) ---
    (r"(?i)\$where\s*[:=]", "nosql_injection", "CWE-943", 3),
    (r"(?i)(find|findone|update|remove|deletemany)\s*\(\s*\{[^}]*(req\.|request\.|params|input)", "nosql_injection", "CWE-943", 3),

    # --- コマンドインジェクション / 任意コード実行 (CWE-78/CWE-94) ---
    (r"(?i)subprocess\.(call|run|popen|check_output)\([^)]*shell\s*=\s*True", "command_injection", "CWE-78", 4),
    (r"\bos\.(system|popen)\s*\(", "command_injection", "CWE-78", 4),
    (r"(?<![\w.])eval\s*\(", "code_exec", "CWE-95", 4),
    (r"(?<![\w.])exec\s*\(", "code_exec", "CWE-95", 3),
    (r"child_process\.(exec|execSync)\s*\(", "command_injection", "CWE-78", 4),
    (r"(?i)\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true", "command_injection", "CWE-78", 4),
    (r"Runtime\.getRuntime\(\)\.exec\s*\(", "command_injection", "CWE-78", 4),
    (r"\bnew Function\s*\(", "code_exec", "CWE-95", 3),
    # Go
    (r"\bexec\.Command(Context)?\s*\(", "command_injection", "CWE-78", 2),
    (r"\btemplate\.(HTML|JS|URL)\s*\(", "xss", "CWE-79", 3),
    (r"(?i)fmt\.Sprintf\s*\(\s*\"[^\"]*\b(select|insert|update|delete)\b", "sql_injection", "CWE-89", 3),
    # PHP
    (r"(?i)\b(system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", "command_injection", "CWE-78", 5),
    (r"(?i)\b(include|include_once|require|require_once)\s*\(?\s*\$_(GET|POST|REQUEST)", "file_inclusion", "CWE-98", 4),
    # Ruby
    (r"(?i)\.constantize\b", "code_exec", "CWE-470", 2),
    (r"\b(public_)?send\s*\(\s*params", "code_exec", "CWE-470", 3),

    # --- SSTI: サーバサイドテンプレートインジェクション (CWE-1336) ---
    (r"render_template_string\s*\(", "ssti", "CWE-1336", 4),
    (r"(?i)(Template|env\.from_string)\s*\([^)]*(request|params|input|user|\+)", "ssti", "CWE-1336", 3),

    # --- XSS / DOM 汚染 (CWE-79) ---
    (r"\.innerHTML\s*=", "xss", "CWE-79", 3),
    (r"dangerouslySetInnerHTML", "xss", "CWE-79", 3),
    (r"document\.write\s*\(", "xss", "CWE-79", 3),
    (r"v-html\b", "xss", "CWE-79", 2),
    (r"(?i)\|\s*safe\b|mark_safe\s*\(|\{!!", "xss", "CWE-79", 2),

    # --- プロトタイプ汚染 (CWE-1321) ---
    (r"\[\s*['\"]__proto__['\"]\s*\]|__proto__\s*[:=]", "prototype_pollution", "CWE-1321", 3),
    (r"(?i)(merge|extend|deepassign|deepmerge|set)\s*\([^)]*(req\.|request\.|params|input)", "prototype_pollution", "CWE-1321", 2),

    # --- 安全でないデシリアライズ (CWE-502) ---
    (r"\bpickle\.(loads?|Unpickler)\b", "deserialization", "CWE-502", 4),
    (r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.(safe|SafeLoader|CSafeLoader))", "deserialization", "CWE-502", 4),
    (r"(ObjectInputStream|readObject\s*\()", "deserialization", "CWE-502", 4),
    (r"(?i)\bunserialize\s*\(", "deserialization", "CWE-502", 3),
    (r"marshal\.loads?\s*\(", "deserialization", "CWE-502", 3),
    (r"\bMarshal\.load\b", "deserialization", "CWE-502", 4),

    # --- XXE: XML 外部実体 (CWE-611) ---
    (r"(?i)(etree\.(parse|fromstring)|sax\.parse|expatreader|XMLReader|DocumentBuilderFactory|SAXParserFactory)", "xxe", "CWE-611", 2),
    (r"(?i)resolve_entities\s*=\s*True|external_general_entities\s*=\s*True", "xxe", "CWE-611", 4),

    # --- 脆弱な暗号 / 乱数 (CWE-327/CWE-330/CWE-326) ---
    (r"(?i)\b(md5|sha1)\s*\(", "weak_crypto", "CWE-327", 2),
    (r"(?i)(DES|RC4|ECB)\b", "weak_crypto", "CWE-327", 3),
    (r"(?i)Math\.random\s*\(\).*(token|key|password|secret|nonce|otp|session)", "weak_crypto", "CWE-330", 3),
    (r"(?i)random\.(random|randint|choice)\(.*(token|key|password|secret|otp)", "weak_crypto", "CWE-330", 2),

    # --- TLS / 証明書検証の無効化 (CWE-295) ---
    (r"(?i)verify\s*=\s*False", "tls_validation", "CWE-295", 4),
    (r"(?i)(rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)", "tls_validation", "CWE-295", 4),
    (r"CERT_NONE|check_hostname\s*=\s*False", "tls_validation", "CWE-295", 3),

    # --- SSRF / 任意 URL アクセス (CWE-918) ---
    (r"(?i)(requests|axios|fetch|urllib|http)\.(get|post|request)\s*\(\s*[^)]*(request|params|query|input|url_param|user)", "ssrf", "CWE-918", 3),

    # --- オープンリダイレクト (CWE-601) ---
    (r"(?i)(redirect|res\.redirect|sendRedirect|location\.href\s*=|location\.assign)\s*\(?[^)]*(request|params|query|req\.|input|next|url|return)", "open_redirect", "CWE-601", 2),

    # --- パストラバーサル / 任意ファイル読み書き (CWE-22) ---
    (r"(?i)(open|readFile|sendFile|fopen|File)\s*\([^)]*(request|params|req\.|input|user|filename)", "path_traversal", "CWE-22", 3),
    (r"\.\./|\.\.\\\\", "path_traversal", "CWE-22", 1),
    (r"(?i)\.extractall\s*\(|shutil\.unpack_archive\s*\(", "path_traversal", "CWE-22", 2),  # Zip/Tar Slip

    # --- マスアサインメント (CWE-915) ---
    (r"(?i)(\.update\(\s*req\.body|Object\.assign\([^,]+,\s*req\.|attributes\s*=\s*request|\.create\(\s*req\.body)", "mass_assignment", "CWE-915", 2),

    # --- ReDoS: 正規表現サービス妨害 (CWE-1333) ---
    (r"new RegExp\s*\([^)]*(req\.|request\.|params|input|user)", "redos", "CWE-1333", 2),

    # --- LDAP インジェクション (CWE-90) ---
    (r"(?i)(search|searchrequest|bind)\s*\([^)]*\(?(uid|cn)=.*(\+|%|\{|req|input)", "ldap_injection", "CWE-90", 2),

    # --- メモリ安全性 (C/C++) (CWE-120/CWE-787/CWE-416/CWE-134) ---
    (r"\b(strcpy|strcat|sprintf|gets|vsprintf)\s*\(", "memory_safety", "CWE-120", 4),
    (r"\b(memcpy|memmove|alloca|realloc)\s*\(", "memory_safety", "CWE-787", 2),
    (r"\bprintf\s*\(\s*\w+\s*\)", "memory_safety", "CWE-134", 3),  # 書式文字列に変数

    # --- 機微情報のロギング (CWE-532) ---
    (r"(?i)(console\.(log|debug|info)|print|println|logger?\.(info|debug|warn|error))\s*\([^)]*(password|passwd|secret|api[_-]?key|token|authorization|credit)", "sensitive_logging", "CWE-532", 2),

    # --- アクセス制御 / 設定不備 (CWE-862/CWE-942/CWE-352) ---
    (r"(?i)(Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]?\*|cors\([^)]*origin\s*:\s*['\"]?\*)", "access_control", "CWE-942", 3),
    (r"(?i)(csrf_exempt|csrf\s*:\s*false|disable.{0,3}csrf|@csrf\.exempt)", "access_control", "CWE-352", 3),
    (r"(?i)(debug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)", "misconfig", "CWE-489", 2),
    (r"(?i)(0\.0\.0\.0|ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*)", "misconfig", "CWE-16", 1),

    # --- JWT / 認証ロジック (CWE-347/CWE-287) ---
    (r"(?i)(algorithms?\s*[:=]\s*\[?\s*['\"]none['\"]|verify\s*[:=]\s*False.*jwt|jwt.*verify\s*[:=]\s*False)", "auth", "CWE-347", 4),
    (r"(?i)jwt\.decode\([^)]*verify_signature\s*[:=]\s*False", "auth", "CWE-347", 4),

    # --- AI/LLM アプリ (CWE-1427/CWE-94/CWE-494/CWE-502) ---
    # プロンプトインジェクション素地: prompt 系変数へ f-string / 連結 / テンプレートリテラルで直接補間
    (r"(?i)\b\w*(prompt|messages)\w*\s*\+?=\s*f['\"][^'\"]*\{", "prompt_injection", "CWE-1427", 2),
    (r"(?i)\b\w*(prompt|messages)\w*\s*\+?=\s*['\"][^'\"]*['\"]\s*\+\s*\w", "prompt_injection", "CWE-1427", 2),
    (r"(?i)\b\w*prompt\w*\s*\+?=\s*`[^`]*\$\{", "prompt_injection", "CWE-1427", 2),
    # LLM 出力の不適切な取り扱い: モデル出力らしき値を eval/exec/コマンドに渡す
    (r"(?i)\b(eval|exec|os\.system|subprocess\.(run|call|Popen|check_output)|child_process\.exec)\s*\([^)]*(completion|response|llm|model_output|choices\[0\]|message\.content|output_text)", "llm_unsafe_output", "CWE-94", 4),
    # モデル/コードのサプライチェーン: リモートコード許可・pickle 形式チェックポイントの無検証ロード
    (r"trust_remote_code\s*=\s*True", "ai_supply_chain", "CWE-494", 3),
    (r"torch\.load\s*\((?![^)]*weights_only)", "ai_supply_chain", "CWE-502", 3),
]
COMPILED = [(re.compile(p), cat, cwe, w) for p, cat, cwe, w in PATTERNS]

# --- シークレット専用パターン -------------------------------------------------
# (正規表現, カテゴリ, CWE, 重み, 値をエントロピー/プレースホルダ判定するか)
# 値判定が True のものは group(1) を検査し、プレースホルダ・低エントロピーを誤検知として除外。
SECRET_PATTERNS = [
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "private_key", "CWE-798", 5, False),
    (r"\bAKIA[0-9A-Z]{16}\b", "aws_access_key", "CWE-798", 5, False),
    (r"\bASIA[0-9A-Z]{16}\b", "aws_temp_key", "CWE-798", 4, False),
    (r"\bAIza[0-9A-Za-z\-_]{35}\b", "gcp_api_key", "CWE-798", 5, False),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "github_token", "CWE-798", 5, False),
    (r"\bglpat-[A-Za-z0-9_\-]{20,}\b", "gitlab_token", "CWE-798", 5, False),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "slack_token", "CWE-798", 5, False),
    (r"\bsk_live_[0-9a-zA-Z]{16,}\b", "stripe_key", "CWE-798", 5, False),
    (r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b", "sendgrid_key", "CWE-798", 5, False),
    # AI 系プロバイダ（IRIS の主要スタック）
    (r"\bsk-ant-[A-Za-z0-9_\-]{24,}\b", "anthropic_api_key", "CWE-798", 5, False),
    (r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b", "openai_api_key", "CWE-798", 5, False),
    (r"\bhf_[A-Za-z0-9]{30,}\b", "hf_token", "CWE-798", 5, False),
    (r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b", "google_oauth_secret", "CWE-798", 5, False),
    (r"\bsbp_[A-Za-z0-9]{32,}\b", "supabase_token", "CWE-798", 5, False),
    (r"\bnpm_[A-Za-z0-9]{36}\b", "npm_token", "CWE-798", 5, False),
    (r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b", "jwt_token", "CWE-798", 3, False),
    # 汎用ハードコード（値をエントロピー/プレースホルダ判定）
    (r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?pass)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]", "hardcoded_credential", "CWE-798", 3, True),
]
COMPILED_SECRET = [(re.compile(p), cat, cwe, w, chk) for p, cat, cwe, w, chk in SECRET_PATTERNS]

PLACEHOLDER = re.compile(
    r"(?i)(your|example|sample|dummy|placeholder|change[_-]?me|xxx+|<[^>]+>|\{\{|\$\{|"
    r"todo|fixme|none|null|true|false|insert|replace|here|redacted|secret|password|"
    r"\*{3,}|\.{3,}|env\.|getenv|process\.env|os\.environ|import\.meta)"
)

# ファイル名そのものがリスク領域を示す場合の加点（認証/決済/管理画面など）
SENSITIVE_NAME = re.compile(
    r"(?i)(auth|login|signin|password|crypto|secret|token|payment|billing|admin|"
    r"upload|deserialz|session|oauth|sql|query|exec|jwt)"
)

# 各カテゴリの短い説明（SARIF のルール記述に使う）
CATEGORY_DESC = {
    "sql_injection": "SQL injection via string-built queries",
    "nosql_injection": "NoSQL injection via attacker-controlled query objects",
    "command_injection": "OS command injection",
    "code_exec": "Arbitrary code execution (eval/exec)",
    "ssti": "Server-side template injection",
    "xss": "Cross-site scripting / unsafe DOM sink",
    "prototype_pollution": "Prototype pollution",
    "deserialization": "Insecure deserialization",
    "xxe": "XML external entity processing",
    "weak_crypto": "Weak cryptography or insecure randomness",
    "tls_validation": "Disabled TLS/certificate validation",
    "ssrf": "Server-side request forgery",
    "open_redirect": "Open redirect",
    "path_traversal": "Path traversal / arbitrary file access",
    "mass_assignment": "Mass assignment of request data",
    "redos": "Regular-expression denial of service",
    "ldap_injection": "LDAP injection",
    "file_inclusion": "PHP local/remote file inclusion",
    "memory_safety": "Memory-safety hazard (C/C++)",
    "sensitive_logging": "Logging of sensitive data",
    "access_control": "Access-control / CORS / CSRF misconfiguration",
    "misconfig": "Insecure configuration",
    "auth": "Authentication / JWT weakness",
    "prompt_injection": "User input interpolated into LLM prompt (prompt injection surface)",
    "llm_unsafe_output": "LLM output passed to dangerous sink (improper output handling)",
    "ai_supply_chain": "Unverified model/code loading (trust_remote_code, pickle checkpoint)",
    "private_key": "Hardcoded private key",
    "aws_access_key": "Hardcoded AWS access key",
    "aws_temp_key": "Hardcoded AWS temporary key",
    "gcp_api_key": "Hardcoded Google API key",
    "github_token": "Hardcoded GitHub token",
    "gitlab_token": "Hardcoded GitLab token",
    "slack_token": "Hardcoded Slack token",
    "stripe_key": "Hardcoded Stripe key",
    "sendgrid_key": "Hardcoded SendGrid key",
    "anthropic_api_key": "Hardcoded Anthropic API key",
    "openai_api_key": "Hardcoded OpenAI API key",
    "hf_token": "Hardcoded Hugging Face token",
    "google_oauth_secret": "Hardcoded Google OAuth client secret",
    "supabase_token": "Hardcoded Supabase access token",
    "npm_token": "Hardcoded npm token",
    "jwt_token": "Hardcoded JWT",
    "hardcoded_credential": "Hardcoded credential",
}


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if any(fn.endswith(ext) for ext in SKIP_EXT):
                continue
            full = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield full


def scan_file(path, secrets_only=False):
    """1ファイルを走査し、(weight合計, ヒット一覧) を返す。"""
    hits = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except OSError:
        return 0, []

    seen = set()  # (line, category) で重複排除
    for i, line in enumerate(lines, 1):
        if len(line) > 600:  # 1行ミニファイ等はスキップ（誤検知の温床）
            continue

        # シークレット
        for rx, cat, cwe, w, needs_check in COMPILED_SECRET:
            m = rx.search(line)
            if not m:
                continue
            if needs_check:
                val = m.group(1) if m.groups() else ""
                if PLACEHOLDER.search(val):
                    continue  # プレースホルダ/環境変数参照は誤検知
                ent = shannon_entropy(val)
                if ent < 2.6 and len(val) < 12:
                    continue  # 低エントロピーかつ短い → ダミーの可能性が高い
            key = (i, cat)
            if key in seen:
                continue
            seen.add(key)
            hits.append({"line": i, "category": cat, "cwe": cwe, "weight": w,
                         "snippet": line.strip()[:160]})

        if secrets_only:
            continue

        # 一般カテゴリ
        for rx, cat, cwe, w in COMPILED:
            if rx.search(line):
                key = (i, cat)
                if key in seen:
                    continue
                seen.add(key)
                hits.append({"line": i, "category": cat, "cwe": cwe, "weight": w,
                             "snippet": line.strip()[:160]})

    total = sum(h["weight"] for h in hits)
    return total, hits


def bucket_score(total_weight, name_bonus):
    """重み合計 → 1〜5 のランクへ。Mythos の 1-5 優先度付けに対応。"""
    score = total_weight + name_bonus
    if score >= 12:
        return 5
    if score >= 7:
        return 4
    if score >= 4:
        return 3
    if score >= 2:
        return 2
    return 1


def level_for_weight(w):
    return "error" if w >= 4 else ("warning" if w >= 2 else "note")


def build_sarif(results):
    """SARIF 2.1.0 を生成。GitHub code scanning / CI に取り込める。"""
    rule_index = {}
    rules = []
    sarif_results = []
    for r in results:
        for h in r["hits"]:
            cat = h["category"]
            if cat not in rule_index:
                rule_index[cat] = len(rules)
                rules.append({
                    "id": cat,
                    "name": cat,
                    "shortDescription": {"text": CATEGORY_DESC.get(cat, cat)},
                    "defaultConfiguration": {"level": level_for_weight(h["weight"])},
                    "properties": {"tags": ["security", h["cwe"]], "cwe": h["cwe"]},
                })
            uri = r["path"].replace("\\", "/")
            sarif_results.append({
                "ruleId": cat,
                "ruleIndex": rule_index[cat],
                "level": level_for_weight(h["weight"]),
                "message": {"text": f"{CATEGORY_DESC.get(cat, cat)} ({h['cwe']}): {h['snippet']}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": h["line"]},
                    }
                }],
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME, "version": TOOL_VERSION, "informationUri": TOOL_URI,
                "rules": rules,
            }},
            "results": sarif_results,
        }],
    }


def collect(paths, secrets_only):
    results = []
    cat_counter = defaultdict(int)
    for path in paths:
        total, hits = scan_file(path, secrets_only=secrets_only)
        if not hits:
            continue
        name_bonus = 2 if SENSITIVE_NAME.search(os.path.basename(path)) else 0
        score = bucket_score(total, name_bonus)
        cats = sorted(set(h["category"] for h in hits))
        for c in cats:
            cat_counter[c] += 1
        results.append({"path": os.path.relpath(path), "score": score, "weight": total,
                        "categories": cats, "hits": hits})
    results.sort(key=lambda r: (-r["score"], -r["weight"], r["path"]))
    return results, cat_counter


def excluded(path, patterns):
    """--exclude の fnmatch パターンに一致するか（相対パス・ファイル名の双方で判定）。"""
    rel = os.path.relpath(path).replace(os.sep, "/")
    base = os.path.basename(path)
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(base, pat) for pat in patterns)


def main():
    ap = argparse.ArgumentParser(description="セキュリティ監査トリアージ（ファイル優先度付け）")
    ap.add_argument("target", nargs="?", help="走査対象ディレクトリ")
    ap.add_argument("--files", nargs="+", help="特定ファイルのみ走査（pre-commit 用）")
    ap.add_argument("--top", type=int, default=30, help="表示する上位ファイル数 (default: 30)")
    ap.add_argument("--min-score", type=int, default=2, help="この値以上のスコアのみ表示 (default: 2)")
    ap.add_argument("--secrets-only", action="store_true", help="シークレット検出のみ実行")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="除外するパス（fnmatch。例: '*/tests/*' '*fixtures*'。複数指定可）")
    ap.add_argument("--fail-on", type=int, help="この値以上のスコアがあれば終了コード1（CI/フック用）")
    ap.add_argument("--json", help="結果を JSON で書き出すパス")
    ap.add_argument("--sarif", help="結果を SARIF 2.1.0 で書き出すパス")
    ap.add_argument("--quiet", action="store_true", help="人間向け出力を抑制（CI 用）")
    args = ap.parse_args()

    if args.files:
        paths = [p for p in args.files if os.path.isfile(p)]
    elif args.target and os.path.isdir(args.target):
        paths = list(iter_files(args.target))
    else:
        print("エラー: 走査対象（ディレクトリ または --files）を指定してください。", file=sys.stderr)
        sys.exit(2)

    if args.exclude:
        paths = [p for p in paths if not excluded(p, args.exclude)]

    results, cat_counter = collect(paths, args.secrets_only)
    shown = [r for r in results if r["score"] >= args.min_score][: args.top]

    if not args.quiet:
        scope = f"{len(paths)} ファイル" if args.files else (args.target or ".")
        print(f"\n# セキュリティ監査トリアージ結果"
              f"{'（シークレットのみ）' if args.secrets_only else ''}")
        print(f"対象: {scope}")
        print(f"ヒットファイル数: {len(results)} / 表示: {len(shown)}\n")

        if cat_counter:
            print("## カテゴリ別ヒット件数（深掘りの当たりをつける用）")
            for cat, n in sorted(cat_counter.items(), key=lambda x: -x[1]):
                print(f"  - {cat}: {n} ファイル")
            print()

        print("## 優先度ランク（5=最優先 → 1）")
        print("| Rank | Score | ファイル | カテゴリ |")
        print("|---|---|---|---|")
        for r in shown:
            stars = "★" * r["score"] + "☆" * (5 - r["score"])
            print(f"| {stars} | {r['weight']} | {r['path']} | {', '.join(r['categories'])} |")

        print("\n## 該当箇所（上位ファイルの詳細）")
        for r in shown[:10]:
            print(f"\n### [{r['score']}] {r['path']}")
            for h in r["hits"][:12]:
                print(f"  L{h['line']} [{h['category']}/{h['cwe']}] {h['snippet']}")

        print(
            "\n---\n"
            "注意: これはパターン照合による当たり付け。誤検知あり・見落としあり。\n"
            "高ランクファイルから SKILL.md の Phase 2（深掘り）→ Phase 3（検証）へ進むこと。\n"
        )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"target": args.target or args.files, "category_counts": dict(cat_counter),
                       "files": results}, f, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"JSON を書き出しました: {args.json}")

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as f:
            json.dump(build_sarif(results), f, ensure_ascii=False, indent=2)
        if not args.quiet:
            print(f"SARIF を書き出しました: {args.sarif}")

    # CI / pre-commit 用の終了コード
    if args.fail_on is not None:
        if args.secrets_only:
            should_fail = len(results) > 0
        else:
            should_fail = any(r["score"] >= args.fail_on for r in results)
        if should_fail:
            print(f"\n[FAIL] しきい値（{'secret検出' if args.secrets_only else f'score>={args.fail_on}'}）"
                  f"に該当する検出があります。", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
