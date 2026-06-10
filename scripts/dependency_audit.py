#!/usr/bin/env python3
"""
dependency_audit.py — 依存ライブラリの既知脆弱性（CVE / GHSA）を検出する。

SKILL.md の Phase 1（トリアージ）で、自作コードの静的スキャンと並行して
「使っているライブラリに既知の脆弱性がないか」を確認するための補助ツール。
Project Glasswing が OSS の依存も含めて走査したのと同じ観点。

検出方法（自動で利用可能なものを選択）:
  1. osv-scanner CLI があれば最優先で使う（全エコシステム・ロックファイル対応の本命）
  2. なければ各マニフェスト/ロックファイルから固定バージョンを抽出し、
     OSV.dev API（https://api.osv.dev、認証不要）へ問い合わせる
  3. ネットワークも CLI も無ければ、検出した依存一覧だけ出して手動確認を促す

対応マニフェスト（API フォールバック時）:
  requirements.txt, poetry.lock, Pipfile.lock, package-lock.json, yarn.lock,
  go.mod/go.sum, Cargo.lock, Gemfile.lock, composer.lock

注意:
  - これは検出専用。結果は「既知脆弱性の可能性」。実際の影響は利用箇所に依存する。
  - package.json のような範囲指定（^1.2.3）はバージョンが確定しないため、
    ロックファイルがある場合はそちらを優先する。
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import urllib.error

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
TIMEOUT = 12


# ---------------------------------------------------------------------------
# マニフェスト解析（固定バージョンの (ecosystem, name, version) を返す）
# ---------------------------------------------------------------------------
def parse_requirements(text):
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([0-9][\w.\-]*)", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2)))
    return out


def parse_go_sum(text):
    out, seen = [], set()
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+v([0-9][\w.\-]*)(/go\.mod)?\s", line)
        if m:
            key = (m.group(1), m.group(2))
            if key not in seen:
                seen.add(key)
                out.append(("Go", m.group(1), m.group(2)))
    return out


def parse_cargo_lock(text):
    out, name = [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = ") and name:
            ver = line.split("=", 1)[1].strip().strip('"')
            out.append(("crates.io", name, ver))
            name = None
    return out


def parse_gemfile_lock(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s{4}([A-Za-z0-9_\-]+) \(([0-9][\w.\-]*)\)", line)
        if m:
            out.append(("RubyGems", m.group(1), m.group(2)))
    return out


def parse_package_lock(text):
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    # lockfile v2/v3: "packages": {"node_modules/foo": {"version": ...}}
    for path, info in (data.get("packages") or {}).items():
        if not path or not isinstance(info, dict):
            continue
        name = path.split("node_modules/")[-1]
        ver = info.get("version")
        if name and ver:
            out.append(("npm", name, ver))
    # lockfile v1: "dependencies": {"foo": {"version": ...}}
    if not out:
        def walk(deps):
            for name, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.append(("npm", name, info["version"]))
                    walk(info.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def parse_yarn_lock(text):
    """yarn v1（version "x"）/ berry（version: x）の両形式に対応。"""
    out, names = [], []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" ") and line.rstrip().endswith(":"):
            # ヘッダ行: "pkg@^1.0.0", "@scope/pkg@npm:~2.0":
            names = []
            for spec in line.rstrip(": \t").split(","):
                spec = spec.strip().strip('"').replace("@npm:", "@")
                idx = spec.rfind("@")
                if idx > 0:  # idx==0 はスコープの @ なので除外
                    names.append(spec[:idx])
        else:
            m = re.match(r'^\s+version:?\s+"?([0-9][\w.\-]*)"?', line)
            if m and names:
                for n in sorted(set(names)):
                    out.append(("npm", n, m.group(1)))
                names = []
    return out


def parse_composer_lock(text):
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section, []) or []:
            name, ver = pkg.get("name"), pkg.get("version")
            if name and ver:
                out.append(("Packagist", name, ver.lstrip("v")))
    return out


def parse_poetry_lock(text):
    out, name = [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = ") and name:
            out.append(("PyPI", name, line.split("=", 1)[1].strip().strip('"')))
            name = None
    return out


def parse_pipfile_lock(text):
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = (info or {}).get("version", "")
            m = re.search(r"([0-9][\w.\-]*)", ver)
            if m:
                out.append(("PyPI", name, m.group(1)))
    return out


PARSERS = {
    "requirements.txt": parse_requirements,
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "package-lock.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "go.sum": parse_go_sum,
    "Cargo.lock": parse_cargo_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.lock": parse_composer_lock,
}


def find_dependencies(root):
    """対象配下のマニフェストを解析し、(ecosystem, name, version) の集合を返す。"""
    deps, files_found = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv"}]
        for fn in filenames:
            if fn in PARSERS:
                full = os.path.join(dirpath, fn)
                files_found.append(os.path.relpath(full, root))
                try:
                    with open(full, "r", encoding="utf-8", errors="ignore") as f:
                        deps.extend(PARSERS[fn](f.read()))
                except OSError:
                    pass
    # 重複排除
    uniq = sorted(set(deps))
    return uniq, files_found


# ---------------------------------------------------------------------------
# 検出方法 1: osv-scanner CLI
# ---------------------------------------------------------------------------
def run_osv_scanner(root):
    try:
        proc = subprocess.run(
            ["osv-scanner", "--format", "json", "-r", root],
            capture_output=True, text=True, timeout=180,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if not proc.stdout:
        return []
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return []
    findings = []
    for res in data.get("results", []):
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                findings.append({
                    "ecosystem": p.get("ecosystem", ""),
                    "name": p.get("name", ""),
                    "version": p.get("version", ""),
                    "id": v.get("id", ""),
                    "summary": (v.get("summary") or "").strip(),
                    "fixed": _extract_fixed(v),
                })
    return findings


# ---------------------------------------------------------------------------
# 検出方法 2: OSV.dev API
# ---------------------------------------------------------------------------
def _post_json(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode())


def _get_json(url):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode())


def _extract_fixed(vuln):
    fixes = []
    for aff in vuln.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixes.append(ev["fixed"])
    return ", ".join(sorted(set(fixes)))


def query_osv_api(deps):
    """OSV querybatch で脆弱性のある依存を絞り、詳細を取得する。"""
    findings = []
    queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for eco, n, v in deps]
    if not queries:
        return findings
    # querybatch は最大数があるため分割
    for i in range(0, len(queries), 1000):
        batch = queries[i:i + 1000]
        resp = _post_json(OSV_BATCH_URL, {"queries": batch})
        for dep, result in zip(deps[i:i + 1000], resp.get("results", [])):
            for v in result.get("vulns", []) or []:
                vid = v.get("id")
                summary, fixed = "", ""
                try:
                    detail = _get_json(OSV_VULN_URL + vid)
                    summary = (detail.get("summary") or "").strip()
                    fixed = _extract_fixed(detail)
                except (urllib.error.URLError, ValueError, OSError):
                    pass
                eco, name, ver = dep
                findings.append({"ecosystem": eco, "name": name, "version": ver,
                                 "id": vid, "summary": summary, "fixed": fixed})
    return findings


# ---------------------------------------------------------------------------
def report(findings, deps, files_found, method, dep_error=None):
    print("\n# 依存ライブラリ 脆弱性監査")
    print(f"検出方法: {method}")
    print(f"検出したマニフェスト: {', '.join(files_found) if files_found else '(なし)'}")
    print(f"解析した依存（固定バージョン）: {len(deps)} 件\n")

    if dep_error:
        print(f"⚠️ {dep_error}\n")

    if not findings:
        print("既知脆弱性は検出されませんでした（または確認できませんでした）。")
        print("※「検出ゼロ＝安全」ではない。範囲指定のみの依存やロックファイル未生成の場合は")
        print("  `osv-scanner -r .` / `pip-audit` / `npm audit` 等での再確認を推奨。")
        return

    # 深刻そうな順（fixed があるもの＝対応可能を上に）にまとめる
    by_pkg = {}
    for f in findings:
        by_pkg.setdefault((f["ecosystem"], f["name"], f["version"]), []).append(f)

    print(f"## 検出: {len(findings)} 件の脆弱性 / {len(by_pkg)} パッケージ\n")
    print("| パッケージ | 現バージョン | 脆弱性ID | 修正バージョン | 概要 |")
    print("|---|---|---|---|---|")
    for (eco, name, ver), vulns in sorted(by_pkg.items()):
        for v in vulns:
            summary = (v["summary"] or "").replace("|", "/")[:80]
            print(f"| {name} ({eco}) | {ver} | {v['id']} | {v['fixed'] or '—'} | {summary} |")

    print("\n## 推奨アクション")
    print("- 修正バージョンがあるものは速やかにアップグレードする。")
    print("- 各 ID は https://osv.dev/vulnerability/<ID> で詳細を確認できる。")
    print("- アップグレード不可なら、該当機能の利用有無を確認し、緩和策・代替を検討する。")


def main():
    ap = argparse.ArgumentParser(description="依存ライブラリの既知脆弱性（CVE/GHSA）を検出")
    ap.add_argument("target", nargs="?", default=".", help="対象ディレクトリ (default: .)")
    ap.add_argument("--no-network", action="store_true", help="OSV API を使わない（CLI のみ）")
    ap.add_argument("--json", help="結果を JSON で書き出すパス")
    ap.add_argument("--fail-on-vuln", action="store_true", help="脆弱性が1件でもあれば終了コード1")
    args = ap.parse_args()

    if not os.path.isdir(args.target):
        print(f"エラー: ディレクトリが見つかりません: {args.target}", file=sys.stderr)
        sys.exit(2)

    deps, files_found = find_dependencies(args.target)
    findings, dep_error = [], None

    # 方法1: osv-scanner CLI
    if shutil.which("osv-scanner"):
        scanned = run_osv_scanner(args.target)
        if scanned is not None:
            findings = scanned
            method = "osv-scanner CLI"
        else:
            method = "osv-scanner CLI（実行失敗）"
    # 方法2: OSV API
    elif not args.no_network:
        try:
            findings = query_osv_api(deps)
            method = "OSV.dev API"
        except (urllib.error.URLError, OSError, ValueError) as e:
            method = "依存一覧のみ（API 利用不可）"
            dep_error = (f"OSV API へ接続できませんでした（{type(e).__name__}）。"
                         "オフライン環境では `osv-scanner` 等の導入を推奨。")
    else:
        method = "依存一覧のみ（--no-network 指定 & osv-scanner 未検出）"
        dep_error = "osv-scanner を導入するか、--no-network を外して再実行してください。"

    report(findings, deps, files_found, method, dep_error)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"method": method, "dependencies": deps, "findings": findings},
                      f, ensure_ascii=False, indent=2)
        print(f"\nJSON を書き出しました: {args.json}")

    if args.fail_on_vuln and findings:
        print(f"\n[FAIL] 既知脆弱性 {len(findings)} 件を検出しました。", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
