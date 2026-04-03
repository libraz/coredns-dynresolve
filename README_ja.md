# coredns-dynresolve

[![CI](https://img.shields.io/github/actions/workflow/status/libraz/coredns-dynresolve/ci.yml?branch=main&label=CI)](https://github.com/libraz/coredns-dynresolve/actions)
[![Version](https://img.shields.io/github/v/release/libraz/coredns-dynresolve?label=version)](https://github.com/libraz/coredns-dynresolve/releases)
[![codecov](https://codecov.io/gh/libraz/coredns-dynresolve/branch/main/graph/badge.svg)](https://codecov.io/gh/libraz/coredns-dynresolve)
[![License](https://img.shields.io/github/license/libraz/coredns-dynresolve)](https://github.com/libraz/coredns-dynresolve/blob/main/LICENSE)
[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go)](https://go.dev/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)](https://github.com/libraz/coredns-dynresolve)

REST API 経由で動的DNS解決を行う [CoreDNS](https://coredns.io/) プラグイン。

Kubernetes未導入のオンプレミス環境において、etcd/Consulなしで DNSベースのサービスフェイルオーバーを実現する。外部コントローラが認証付きHTTPエンドポイントでサービス状態をプッシュし、プラグインがその状態に基づきDNSを返す。

## 背景

オンプレミス環境でサービスのフェイルオーバーが必要になったとき、一般的な選択肢は以下のとおり：

- Kubernetes DNS + Service
- CoreDNS + etcd プラグイン
- Consul カタログ

いずれも分散システムの導入が前提となる。Kubernetes未導入の過渡期、あるいは小〜中規模のオンプレ環境では、これらの運用コストが見合わないことがある。

本プラグインは、外部コントローラ（スクリプト、systemdタイマー、監視エージェント等）がREST API経由でサービス状態をプッシュする方式を取る。ヘルスチェック・フェイルオーバー判断は外部コントローラの責務。

設計上の制約：

- ServeDNS はインメモリ状態のみ参照（non-blocking）
- APIが到達不能でもDNSは応答を継続（fail-safe）
- プラグインのバグでCoreDNSをクラッシュさせない（panic-safe）
- Aレコード限定。他のクエリタイプはNextPluginに委譲

## アーキテクチャ

```mermaid
graph LR
    subgraph 外部
        C[外部コントローラ]
        C -->|HTTP PUT| API
    end

    subgraph "CoreDNS + dynresolve"
        API[APIServer<br>認証 + レートリミット + TLS] -->|書き込み| SS[(StateStore)]
        SS --> SD[ServeDNS]
        CA[(Cache)] <--> SD
        FB[Fallback IP] --> SD
        NP[Next Plugin] --> SD
    end

    CL[DNSクライアント] -->|クエリ| SD
    SD -->|応答| CL
```

StateStore は共有インメモリ状態。APIServer が書き込み、ServeDNS が Cache 経由で読み取る。

## フォールバックチェーン

クエリごとに以下の順序でレスポンスを決定する：

```mermaid
flowchart TD
    Q[DNSクエリ] --> CC{キャッシュ<br>fresh?}
    CC -->|Yes| R1[キャッシュから応答]
    CC -->|No| SL{StateStoreに<br>データあり?}
    SL -->|Yes| UC[キャッシュ更新] --> R2[ソースから応答]
    SL -->|No| SC{stale<br>キャッシュ?}
    SC -->|Yes| R3[staleデータで応答]
    SC -->|No| FI{Fallback IP<br>設定あり?}
    FI -->|Yes| R4[fallbackで応答]
    FI -->|No| NX[Next Plugin]

    style R1 fill:#2d6,stroke:#1a4,color:#fff
    style R2 fill:#2d6,stroke:#1a4,color:#fff
    style R3 fill:#da2,stroke:#a80,color:#fff
    style R4 fill:#da2,stroke:#a80,color:#fff
    style NX fill:#68f,stroke:#46c,color:#fff
```

## クイックスタート

### Corefile

```
service.local {
    dynresolve {
        api listen 127.0.0.1:8080
        api token <secret>
        api allow 127.0.0.0/8
        api rate-limit 10
        ttl 5
        cache 100ms
        fallback 10.0.0.1
    }
    errors
}
```

TLS有効化：

```
service.local {
    dynresolve {
        api listen 0.0.0.0:8443
        api token {env.DYNRESOLVE_TOKEN}
        api allow 10.0.0.0/8
        api rate-limit 10
        api tls /etc/coredns/tls/cert.pem /etc/coredns/tls/key.pem
        ttl 5
        cache 100ms
        fallback 10.0.0.1
    }
    errors
}
```

### ビルド

```bash
make build
```

### 動作確認

```bash
./coredns -conf Corefile

# API経由で状態プッシュ（短縮名 — ゾーンサフィックスは自動付加）
curl -X PUT -H "Authorization: Bearer <secret>" \
  -d '{"type":"A","records":["10.0.0.12"],"ttl":5}' \
  http://127.0.0.1:8080/v1/services/valkey

# DNS解決
dig @127.0.0.1 valkey.service.local A +short
# 10.0.0.12
```

## 設定リファレンス

### 基本設定

| ディレクティブ | デフォルト | 説明 |
|---|---|---|
| `ttl <seconds>` | `5` | DNS応答のデフォルトTTL |
| `cache <duration>` | `100ms` | インメモリキャッシュTTL（stale serving対応） |
| `fallback <ip>` | — | 全ソース失敗時に返すIPv4アドレス |

### REST API 設定（必須）

| ディレクティブ | デフォルト | 説明 |
|---|---|---|
| `api listen <addr>` | 必須 | リッスンアドレス（例: `127.0.0.1:8080`） |
| `api token <secret>` | 必須 | Bearerトークン。`$ENV_VAR` / `{env.VAR}` 構文対応 |
| `api allow <cidrs...>` | 全許可 | 許可クライアントCIDR（例: `127.0.0.0/8 10.0.0.0/8`） |
| `api rate-limit <n>` | `10` | 書き込みリクエスト/秒の上限 |
| `api tls <cert> <key>` | — | TLS証明書と鍵のパス。HTTPS有効化（TLS 1.2+） |
| `api persist <path>` | — | 状態永続化ファイルパス。書き込み操作ごとにディスクに保存（atomic write）。起動時にファイルが存在すれば復元する。デフォルト無効（インメモリのみ） |

### API エンドポイント

| Method | Path | 説明 |
|---|---|---|
| `GET` | `/v1/services` | 全サービス一覧 |
| `GET` | `/v1/services/{name}` | 単一サービス取得 |
| `PUT` | `/v1/services/{name}` | サービス追加/更新 |
| `DELETE` | `/v1/services/{name}` | サービス削除 |
| `POST` | `/v1/services/{name}/records` | レコード追加 |
| `DELETE` | `/v1/services/{name}/records` | レコード削除 |
| `PUT` | `/v1/state` | 全サービス一括置換 |

全エンドポイントに `Authorization: Bearer <token>` ヘッダーが必要。

書き込みエンドポイント（`PUT`, `POST`, `DELETE`）のみレートリミット対象。読み取り（`GET`）は制限なし。

サービス名は短縮名（例: `valkey`）またはフルネーム（例: `valkey.service.local`）で指定可能。CoreDNSのserver blockに基づきゾーンサフィックスが自動付加される。レスポンスには `name`（短縮名）と `fqdn`（完全修飾名）の両方を含む。

### 状態フォーマット

単一サービス：

```json
{"type": "A", "records": ["10.0.0.12"], "ttl": 5}
```

レスポンス：

```json
{"name": "valkey", "fqdn": "valkey.service.local", "type": "A", "records": ["10.0.0.12"], "ttl": 5}
```

一括更新リクエスト（短縮名）：

```json
{
  "services": {
    "valkey": {"type": "A", "records": ["10.0.0.12"], "ttl": 5},
    "web": {"type": "A", "records": ["10.0.0.20", "10.0.0.21"], "ttl": 10}
  }
}
```

一括更新レスポンス：

```json
{"zone": "service.local", "count": 2}
```

サービス一覧レスポンス（`GET /v1/services`）：

```json
{
  "zone": "service.local",
  "services": {
    "valkey": {"type": "A", "records": ["10.0.0.12"], "ttl": 5},
    "web": {"type": "A", "records": ["10.0.0.20", "10.0.0.21"], "ttl": 10}
  }
}
```

| フィールド | 仕様 |
|---|---|
| `type` | `"A"` のみ。他のタイプは 400 で拒否 |
| `records` | IPv4アドレス。不正エントリは 400 で拒否 |
| `ttl` | 秒単位。`0` の場合はプラグインのデフォルトTTLを使用 |
| 名前 | 短縮名またはFQDN（trailing dot なし）。ゾーンサフィックスは自動付加 |

### レコード単位操作

`POST /v1/services/{name}/records`（追加）および `DELETE /v1/services/{name}/records`（削除）で使用。

```json
{"records": ["10.0.0.13", "10.0.0.14"], "ttl": 5}
```

| フィールド | 仕様 |
|---|---|
| `records` | 追加/削除対象のIPv4アドレス |
| `ttl` | （追加のみ）省略可。非ゼロの場合TTLを更新 |

`POST` はサービスが存在しない場合は新規作成。重複レコードは無視される。

`DELETE` は指定レコードを削除。全レコードが削除された場合、サービス自体を削除（204を返却）。

## 設計原則

| 原則 | 内容 |
|---|---|
| Persist-safe | 永続化ファイルへの書き込み失敗はログ出力のみ。APIレスポンスに影響しない |
| Fail-safe | ソース障害時はstaleデータまたはfallback IPで応答継続。DNSは停止しない |
| Non-blocking | ServeDNS はインメモリ StateStore のみ参照。HTTP I/Oは別goroutineで実行 |
| Panic-safe | ServeDNS に `recover()` を含む。プラグインのバグでCoreDNSがクラッシュしない |
| Aレコード限定 | 他のクエリタイプはNextPluginに委譲 |
| 責務分離 | ヘルスチェック・フェイルオーバー判断は外部コントローラの責務 |

## セキュリティ

### DNS

CoreDNSのserver block毎に独立したプラグインインスタンス（StateStore）が生成される。ゾーン制限はDNSクエリとAPI書き込みの両方に適用される。

```
service.local {
    dynresolve { ... }  # インスタンスA — service.local 内の名前のみ
}

infra.local {
    dynresolve { ... }  # インスタンスB — infra.local 内の名前のみ
}
```

### REST API

| レイヤー | 機構 |
|---|---|
| トランスポート | `api tls` でHTTPS有効化（TLS 1.2+）。非ローカルアドレスでの運用時は必須 |
| ネットワーク | `api listen` で特定アドレスにバインド。`127.0.0.1` でローカル限定 |
| IP制限 | `api allow <cidrs...>` でソースIPを制限。許可外は 403 |
| 認証 | `api token` で `Authorization: Bearer <token>` ヘッダーを要求。定数時間比較。不正は 401 |
| レートリミット | `api rate-limit <n>` で書き込み操作を秒間N件に制限。超過は 429 |
| ゾーン制限 | サービス名はCoreDNSのserver blockゾーンに自動的にスコープされる。短縮名にゾーンサフィックスを自動付加 |
| 名前検証 | サービス名はDNSラベル規則に準拠（`[a-z0-9-]`、ラベル1-63文字、FQDN最大253文字） |
| レコード上限 | 1サービスあたり最大64件のAレコード。超過は 400 で拒否 |
| ボディサイズ | 単一サービス 1MB / 一括更新 10MB |
| 監査ログ | 全書き込み操作（PUT/POST/DELETE）をソースIP・サービス名・レコード値付きでログ出力 |

### トークン管理

トークンの指定方法：

- Corefile内に平文: `api token mysecret`
- 環境変数: `api token $DYNRESOLVE_TOKEN` または `api token {env.DYNRESOLVE_TOKEN}`

本番環境では環境変数形式を推奨（設定ファイルへのシークレット記載を回避）。

### 既知の制限事項

- **単一静的トークン。** ローテーションにはCorefile編集 + CoreDNS再起動が必要。クライアント別トークン未対応。複数クライアント制御にはリバースプロキシを使用。
- **リプレイ保護なし。** キャプチャされたリクエストは再送可能。TLSでネットワークレベルの傍受を軽減。より強い保証にはリバースプロキシ経由のmTLSを使用。
- **`PUT /v1/state` は全置換。** ゾーン内の全サービスを置換する。各エントリにゾーン検証を適用。個別変更には `PUT /v1/services/{name}`、`POST /v1/services/{name}/records`、`DELETE /v1/services/{name}/records` を使用。

## ビルド

デフォルトベース: **CoreDNS v1.12.1**。`make build COREDNS_VERSION=v1.x.x` で変更可能。

```bash
git clone https://github.com/libraz/coredns-dynresolve.git
cd coredns-dynresolve
make build
```

### Makefileターゲット

| ターゲット | 内容 |
|---|---|
| `make build` | dynresolve入りCoreDNSバイナリをビルド |
| `make test` | ユニットテスト（race detector付き） |
| `make lint` | golangci-lint |
| `make coverage` | カバレッジレポート付きテスト |
| `make integration-test` | 結合テスト（`make build` が前提） |
| `make clean` | ビルド成果物の削除 |

### RPM / DEB パッケージ

```bash
make pkg-rpm-el9      # AlmaLinux 9
make pkg-rpm-el10     # AlmaLinux 10
make pkg-deb-jammy    # Ubuntu 22.04
make pkg-deb-noble    # Ubuntu 24.04
make pkg-all          # すべて
```

## テスト

### ユニットテスト

```bash
make test
```

対象：設定パース、バリデーション、キャッシュ、フォールバックチェーン、パニック回復、APIハンドラー、ミドルウェア（認証/IP制限/レートリミット）、StateStore並行アクセス。

### 結合テスト

39テスト。実際のCoreDNSプロセスを起動し `dns.Exchange` + HTTP で検証する。

```bash
make build
make integration-test
```

| カテゴリ | 内容 |
|---|---|
| 基本動作 | PUT→解決、複数レコード、fallback、TCP、EDNS0、削除 |
| API機能 | GET/LIST/PUT/DELETE、一括置換、バリデーションエラー |
| 短縮名 | 短縮名でPUT/GET/DELETE、フルネーム互換、一括更新の短縮名、レスポンスのゾーン情報 |
| レコード単位 | レコード追加、新規サービスへの追加、重複排除、部分削除、全削除（サービス削除）、未存在、不正IP、空レコード |
| セキュリティ | 認証必須、不正トークン、不正IP、不正type |
| 並行性 | 並列クエリ、API書き込み+DNS読み取りの同時実行 |
| スケール | 1サービス50レコード、200サービス一括 |
| 永続化 | PUT時ファイル作成、再起動時復元、削除時ファイル更新 |
| エッジケース | 大文字小文字、非対応クエリタイプ、クロス汚染、デフォルトTTL |

`integration` ビルドタグで分離。CIでは除外、ローカル検証専用。

## ライセンス

[Apache License 2.0](LICENSE)
