<img src="assets/icon.svg" width="64" height="64" alt="">

# Verify

Discord サーバー向けの認証（Verification）Bot。Cloudflare Workers 上で動作し、Discord の HTTP Interactions と OAuth2 を使って、Web ブラウザ経由の本人確認・Alt（サブアカウント）検出・VPN/Proxy 検出を行います。

## 概要とアーキテクチャ

| レイヤー | 技術 | 役割 |
| --- | --- | --- |
| 実行環境 | Cloudflare Workers | エッジで HTTP リクエストを処理（Free Tier を強く意識した設計） |
| Web フレームワーク | Hono | ルーティング、Interactions / OAuth2 / 認証ページの提供 |
| データベース | Cloudflare D1 (SQLite) | ユーザー、Identity Cluster、デバイストークン、指紋、監査ログ |
| キャッシュ | Cloudflare KV | OAuth セッション、IP 評価結果（12 時間） |
| Bot 連携 | Discord HTTP Interactions | Gateway（常時接続）不要。署名検証のみで動作 |
| 本人確認 UI | Cloudflare Turnstile | ボット対策（`invisible` / `managed`） |
| 認証フロー | Discord OAuth2 | `identify email guilds connections` スコープ |

Gateway を持たないため、常駐プロセスや WebSocket 接続は不要です。Discord からの Interaction は `POST /interactions` に届き、`X-Signature-Ed25519` / `X-Signature-Timestamp` を `DISCORD_PUBLIC_KEY` で検証します。

### HTTP エンドポイント

| メソッド | パス | 用途 |
| --- | --- | --- |
| `GET` | `/` | 稼働確認用のテキスト |
| `GET` | `/health` | JSON ヘルスチェック |
| `POST` | `/interactions` | Discord Interactions（スラッシュコマンド・ボタン） |
| `GET` | `/auth/login?guild_id=...` | OAuth2 認可開始 |
| `GET` | `/auth/callback` | OAuth2 コールバック。セッションを KV に保存 |
| `GET` | `/verify` | 指紋収集ページ（Turnstile 埋め込み） |
| `POST` | `/api/verify/submit` | 指紋ペイロード送信 → パイプライン実行 |

セッション Cookie は `verify_session`（HttpOnly / 900 秒）、デバイストークン Cookie は `verify_device_token`（HttpOnly / 1 年）です。

### ソース構成

```
src/
  index.ts                     Worker エントリポイント（Hono アプリ）
  routes/
    auth.ts                    OAuth2 ログイン / コールバック
    verify.ts                  /verify ページと /api/verify/submit
  services/
    discord/
      interactions.ts          スラッシュコマンド・ボタン処理
      oauth.ts                 OAuth2 認可 URL / トークン交換 / セッション
      rest.ts                  Discord REST 呼び出し・コマンド定義
    verify/
      orchestrator.ts          4 フェーズの実行順と永続化
      phase1.ts                ハードゲート
      phase2.ts                決定論的 Alt 検出
      phase3.ts                VPN / Proxy / Tor 検出
      phase4.ts                リスクスコアリング
      cluster.ts               D1 上の Union-Find
  types/
    domain.ts                  ドメイン型
    env.ts                     Bindings / 環境変数
  ui/verifyPage.ts             指紋収集ページ（インライン JS）
  utils/
    crypto.ts                  HMAC・ハッシュ・メール正規化
    fetcher.ts                 fetch 差し替え（テスト用）
```

## 認証パイプライン（4 フェーズ）

`src/services/verify/orchestrator.ts` が唯一、フェーズ順・終了条件・永続化順を把握します。D1 の外部キー制約のため、書き込み順は必ず **identity_clusters → users → user_connections → device_tokens / fingerprint_records** です。

### Phase 1: ハードゲート

安価で交渉の余地がないチェック。1 つでも失敗すると即座に `blocked`（スコア 100）で終了します。

1. **Turnstile** — `https://challenges.cloudflare.com/turnstile/v0/siteverify` に `secret` / `response` / `remoteip` を POST。5 秒タイムアウト。空トークン・非 2xx・`success: false` は失敗。
2. **メール確認済み** — Discord アカウントの `email` が存在し `verified` であること。
3. **メールドメインのホワイトリスト** — `whitelisted_email_domains` に一致すること。初期マイグレーションで `gmail.com`、`googlemail.com`、`outlook.com`、`hotmail.com`、`live.com`、`icloud.com`、`me.com`、`yahoo.com`、`yahoo.co.jp`、`proton.me`、`protonmail.com` を投入済み。
4. **ブラックリスト guild** — ユーザーが所属するいずれかの guild が `blacklisted_guilds` に存在しないこと。
5. **Banned cluster** — ユーザーの `person_id` が属する Identity Cluster が `is_banned = 1` でないこと。

理由コード: `turnstile_failed` / `email_unverified` / `email_domain_not_whitelisted` / `blacklisted_guild` / `banned_cluster`。

### Phase 2: 決定論的 Alt 検出と D1 Union-Find

ストレージ消去やブラウザプロファイル変更で回避できない 4 種類の証明を照合します。**別の Discord アカウント**に一致した時点でハードリンク（恒久結合）とみなし、クラスタを Union して BAN、`blocked`（スコア 100）で終了します。

| 証明 | 内容 |
| --- | --- |
| `device_token` | HMAC 署名済みデバイストークン。HttpOnly Cookie / `localStorage` / IndexedDB / Cache API の 4 箇所から収集 |
| `normalized_email` | 正規化したメールアドレス（`users.normalized_email`） |
| `oauth_connection` | Discord OAuth2 の `connections`（`provider` + `connection_id`） |
| `ip_and_high_fp` | 完全一致 IP **かつ** canvas / audio / webgl の高精度ハッシュ一致 |

Identity Cluster は D1 上の Union-Find（`identity_clusters` テーブル）で管理します。`cluster.ts` の `findRoot` は最大 32 ホップで巡回を防ぎ、経路圧縮を行います。BAN 状態と理由はルートノードに保持されます。

### Phase 3: VPN / Proxy / Tor / Hosting 検出

3 つの独立ソースを並列実行します。Free Tier の 10ms CPU 制限に配慮し、外部 API の結果は KV に **12 時間（43,200 秒）** キャッシュします。デフォルトのタイムアウトは 2,500ms。

1. **ip-api.com**（`IPAPI_BASE_URL`、既定 `http://ip-api.com/json`）— `proxy` / `hosting` / `mobile` / `as` を評価。無料枠は HTTP のみ。
2. **ipinfo-unlimited**（`IPINFO_BASE_URL`、既定 `https://ipinfo-unlimited.5seg.workers.dev`）— `anonymous` / `privacy` / `carrier` を評価。
3. **vpngate.net**（`VPNGATE_CSV_URL`、既定 `https://www.vpngate.net/api/iphone/`）— 約 1.3MB の CSV を `ReadableStream` で読み、1 列目（IP）だけをバイト比較。一致した時点でストリームを中断。Base64 の OpenVPN 設定列は読み飛ばします。

VPN Gate チェックは **既定で無効**（`VPNGATE_ENABLED = "false"`）です。Free Tier の CPU 制限を避けるためで、有効化する場合は `wrangler.toml` の `[vars]` で `VPNGATE_ENABLED = "true"` を設定します。

いずれかのソースが VPN / Proxy / Tor / Hosting を検出すると `blocked`（スコア 100）で終了します。

### Phase 4: スコアベース Alt 検出と Anti-FP 動的重み付け

Phase 2 が決定論的 Alt を担当するのに対し、Phase 4 は段階的なリスクスコアを算出します。モバイル CGNAT で IP を共有するだけのユーザーを過度に罰しないよう、ネットワーク証拠は減衰させます。

**Anti-FP ブラウザ検出**（`detectAntiFpBrowser`）:

- `navigator.brave.isBrave()` → `brave_browser`
- canvas の二重レンダリング差分（farbling）→ `canvas_farbling`
- audio の二重レンダリング差分 → `audio_farbling`
- プロトタイプ改ざん → `prototype_tampered`
- 追加の改ざんシグナル → `tamper:*`
- ストレージ制限 → `storage_restricted`

Anti-FP 検出時は `anti_fp_base_risk` として **+20**。さらに canvas / audio は意図的にランダム化されるため、高精度指紋の一致は 1 件あたり **+5（上限 +10）** に減衰します（通常時は canvas +20 / audio +10 / webgl +10、上限 +35）。

**主なスコア要素:**

| シグナル | ポイント |
| --- | --- |
| `exact_ip_match` | デスクトップ 25 / 35（Anti-FP）、モバイル 8 / 12（Anti-FP） |
| `subnet_asn_match`（/24 + ASN） | デスクトップ 12 / 25、モバイル 5 / 8（Anti-FP） |
| `stable_hw_match`（完全一致） | 28 / 40（Anti-FP） |
| `stable_hw_match`（類似度 ≥ 0.85） | 20 / 30（Anti-FP） |
| `high_precision_fp_match` | 通常 最大 35 / Anti-FP 最大 10 |
| `account_age`（7 日未満） | 15 / 20（Anti-FP） |
| `account_age`（30 日以下） | 8 / 12（Anti-FP） |
| `default_avatar` | 5 / 8（Anti-FP） |
| `no_connections` | 5 / 7（Anti-FP） |

安定ハードウェアハッシュ（`stable_hw_hash`）は GPU vendor / renderer、WebGL 能力、画面、DPR、色深度、タイムゾーン、platform、フォントハッシュなどから SHA-256 を生成します（`languages`・`deviceMemory`・高精度ハッシュは除外）。類似度は GPU renderer 0.2、画面 0.1、タイムゾーン 0.1、フォント 0.1 などの重み付きで算出します。

**スコア帯域と判定:**

| スコア | 判定 | 動作 |
| --- | --- | --- |
| 0–39 | `approved` | 認証ロールを付与し `is_verified = 1` |
| 40–69 | `pending_review`（通常） / `retry_standard_browser`（Anti-FP） | 運営の承認待ち、または標準ブラウザでの再認証を促す |
| 70–99 | `blocked` | 認証を拒否 |
| 100+ | `blocked` | 恒久リンク（クラスタを Union）またはクラスタ BAN |

履歴照合は `fingerprint_records` の直近 50 件（`CANDIDATE_LIMIT`）を対象に、IP / /24+ASN / stable_hw_hash / canvas / audio / webgl で候補を絞り込みます。複数の履歴 Person がある場合は、合算ではなく**最も強い 1 クラスタ**のみを採用して二重計上を防ぎます。

## スラッシュコマンド

すべて管理者権限（`default_member_permissions: ADMINISTRATOR`）が必要です。

| コマンド | 説明 | オプション |
| --- | --- | --- |
| `/setup-verify` | 認証パネル・認証ロール・監査ログチャンネルを設定 | `channel`（必須）、`role`（必須）、`log_channel`（必須） |
| `/alt-check` | ユーザーとリンクされた Identity Cluster を調査 | `user`（必須） |
| `/blacklist-guild` | 認証を拒否する guild を管理 | `add`（`guild_id`, `reason`）/ `remove`（`guild_id`）/ `list` |
| `/whitelist-domain` | 認証で許可するメールドメインを管理 | `add`（`domain`）/ `remove`（`domain`）/ `list` |
| `/manual-approve` | ユーザーを手動承認し、必要ならクラスタ BAN を解除 | `user`（必須）、`unban`、`note` |

`/setup-verify` は認証パネルを指定チャンネルに投稿し、`guild_configs`（`guild_id`, `verified_role_id`, `log_channel_id`, `verify_channel_id`）を保存します。

## セットアップとデプロイ

### 1. 依存関係のインストール

```bash
npm install
```

### 2. Cloudflare リソースの作成

```bash
# D1 データベース
npx wrangler d1 create verify-db

# KV ネームスペース
npx wrangler kv namespace create CACHE
```

表示された `database_id` と KV の `id` を `wrangler.toml` に反映します。

```toml
[[d1_databases]]
binding = "DB"
database_name = "verify-db"
database_id = "<作成した database_id>"
migrations_dir = "migrations"

[[kv_namespaces]]
binding = "CACHE"
id = "<作成した KV id>"
```

### 3. `wrangler.toml` の変数

| 変数 | 既定値 | 説明 |
| --- | --- | --- |
| `APP_BASE_URL` | `https://verify.example.workers.dev` | 公開 URL。OAuth リダイレクトと Cookie の `Secure` 判定に使用 |
| `TURNSTILE_MODE` | `invisible` | Turnstile の表示モード（`invisible` / `managed`） |
| `VPNGATE_ENABLED` | `false` | VPN Gate ストリーミングチェックの有効化 |
| `VPNGATE_CSV_URL` | `https://www.vpngate.net/api/iphone/` | VPN Gate CSV の取得先 |
| `IPAPI_BASE_URL` | `http://ip-api.com/json` | ip-api.com のベース URL |
| `IPINFO_BASE_URL` | `https://ipinfo-unlimited.5seg.workers.dev` | ipinfo 互換 API のベース URL |

### 4. シークレットの設定

以下の 8 つを `wrangler secret put` で登録します。

```bash
npx wrangler secret put DISCORD_PUBLIC_KEY
npx wrangler secret put DISCORD_BOT_TOKEN
npx wrangler secret put DISCORD_APPLICATION_ID
npx wrangler secret put DISCORD_CLIENT_ID
npx wrangler secret put DISCORD_CLIENT_SECRET
npx wrangler secret put TURNSTILE_SITE_KEY
npx wrangler secret put TURNSTILE_SECRET_KEY
npx wrangler secret put HMAC_SECRET
```

- `DISCORD_PUBLIC_KEY` — Interactions の Ed25519 署名検証
- `DISCORD_BOT_TOKEN` — ロール付与・監査ログ投稿・コマンド登録
- `DISCORD_APPLICATION_ID` / `DISCORD_CLIENT_ID` / `DISCORD_CLIENT_SECRET` — OAuth2
- `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` — Turnstile
- `HMAC_SECRET` — デバイストークンの署名・検証

### 5. マイグレーション

```bash
# ローカル開発用
npm run db:migrate:local

# 本番 D1
npm run db:migrate:remote
```

`migrations/0001_init.sql` が以下のテーブルを作成します: `guild_configs`、`whitelisted_email_domains`、`blacklisted_guilds`、`identity_clusters`、`users`、`user_connections`、`device_tokens`、`fingerprint_records`、`verification_logs`。

### 6. スラッシュコマンドの登録

```bash
DISCORD_APPLICATION_ID=... DISCORD_BOT_TOKEN=... npm run register-commands
```

`DISCORD_GUILD_ID` を指定すると guild スコープ（即時反映）、省略するとグローバル（反映に最大 1 時間）で登録されます。

### 7. デプロイ

```bash
npm run deploy
```

### 8. Discord Developer Portal の設定

- **Interactions Endpoint URL**: `https://<your-domain>/interactions`
- **OAuth2 Redirect URI**: `https://<your-domain>/auth/callback`

`APP_BASE_URL` は実際の公開 URL と一致させてください（OAuth の `redirect_uri` と Cookie の `Secure` 属性に影響します）。

### ローカル開発

```bash
npm run dev
```

`wrangler dev` がローカルの D1 / KV をエミュレートします。OAuth のコールバックを試す場合は、Discord Developer Portal の Redirect URI にローカル URL も追加してください。

## テスト

```bash
npm run typecheck   # tsc --noEmit
npm test            # vitest run
```

テストは 4 ファイル・74 件です。

| ファイル | 件数 | 対象 |
| --- | --- | --- |
| `tests/interactions-and-e2e.test.ts` | 21 | Interactions、OAuth、エンドツーエンド |
| `tests/cluster-phases.test.ts` | 24 | Union-Find と Phase 1–3 |
| `tests/phase4.test.ts` | 9 | スコアリング |
| `tests/crypto.test.ts` | 20 | HMAC・ハッシュ・正規化 |

`src/index.ts` の `createApp(fetcher)` は fetch を注入できるため、ネットワークに触れずに HTTP 全体をテストできます。

## ライセンス

MIT
