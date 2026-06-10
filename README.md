# security-audit

Claude Code 用の**防御的セキュリティ監査スキル**。Claude Mythos / Project Glasswing が示した「体系的な手順を踏めば汎用モデルでも脆弱性を高精度に発見できる」という知見を、**防御目的**で再現する。

雑な全文 grep は誤検知の山を生み、目視はロジック欠陥を見落とす。このスキルの価値は、単発の検索ではなく**規律ある多段プロセス**にある。

## ワークフロー（5フェーズ）

1. **スコープ・権限の確認** — 監査対象と範囲、所有/レビュー権限を確定。
2. **トリアージ** — `triage_scan.py` でファイルを脆弱性の存在しそうな度合いで 1〜5 にランク付け。
3. **深掘り分析** — 高ランクから仮説駆動でデータフロー（source → sink）を追う。
4. **検証** — 指摘を敵対的に疑い、誤検知を排除。確度の高いものだけ残す。
5. **レポート** — `file:line`・CWE・重大度・確信度・修正 diff 付きで報告。

## 特徴

- **規律ある多段プロセス**（トリアージ → 深掘り → 検証 → 修正付きレポート）
- **幅広い脆弱性カテゴリ** — インジェクション（SQL / コマンド / コード / NoSQL / LDAP）、XSS / SSTI、認証・認可、暗号・乱数、デシリアライズ、XXE、SSRF、パストラバーサル、秘密情報、Web 設定不備、依存 CVE、IaC など
- **AI / LLM アプリ対応** — プロンプトインジェクション、LLM 出力の危険シンク流入、モデルサプライチェーン（`trust_remote_code` / pickle 形式チェックポイント）、AI 系 API キー検出
- **検出専用スクリプト（依存なし）** — `triage_scan.py`（SARIF 2.1.0 出力対応）、`dependency_audit.py`（osv-scanner / OSV.dev API）
- **CI / pre-commit 連携** — 秘密情報の混入でコミットを止める pre-commit フック、PR ごとに走る GitHub Actions サンプル

## インストール

Claude Code のスキルとして配置する:

```bash
git clone https://github.com/Kai-85-git/security-audit.git
cd security-audit
bash scripts/install.sh --user      # 全プロジェクト共通（~/.claude/skills/）
# bash scripts/install.sh --project # このリポジトリのみ（.claude/skills/）
```

## 使い方

```
/security-audit [監査対象のパス。省略時はリポジトリ全体]
```

または「このコードのセキュリティをチェックして」「脆弱性診断して」「プロンプトインジェクション対策できてる?」などの依頼で自動起動する。

スクリプト単体でも使える:

```bash
python scripts/triage_scan.py <対象ディレクトリ> --top 30        # 静的トリアージ
python scripts/triage_scan.py <対象> --sarif out.sarif           # CI 連携用 SARIF
python scripts/dependency_audit.py <対象ディレクトリ>            # 依存 CVE 検出
```

## 構成

| ファイル | 役割 |
|---|---|
| `SKILL.md` | スキル本体（5フェーズの手順） |
| `scripts/triage_scan.py` | Phase 1: ファイル優先度付け（検出専用・SARIF 対応） |
| `scripts/dependency_audit.py` | Phase 1: 依存ライブラリの既知 CVE 検出 |
| `scripts/install.sh` | スキルを `.claude/skills/` へ配置 |
| `references/vulnerability-catalog.md` | Phase 2: 深掘りリファレンス（カテゴリ別・言語別早見） |
| `references/report-template.md` | Phase 4: レポート体裁・重大度基準 |
| `references/disclosure-policy.md` | 権限ゲート・責任ある開示・武器化しない原則 |
| `integrations/` | git `pre-commit` フックと GitHub Actions ワークフローのサンプル |

## 防御目的限定

このスキルは**自分が所有またはレビューを許可されたコードの安全性確認**にのみ使う。武器化されたエクスプロイトの量産、無許可の攻撃準備、検出回避・バックドア作成には使わない。詳細は [`references/disclosure-policy.md`](references/disclosure-policy.md) を参照。

スクリプトは**検出（detection）専用**で、エクスプロイトは一切生成しない。パターン照合のため誤検知を含み、「ヒットなし＝安全」でもない — トリアージで当たりを付け、深掘りと検証は人/AI が行う前提。
