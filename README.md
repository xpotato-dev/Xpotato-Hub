# Xpotato-Hub

![Xpotato Hub: タスクから実行、結果までの流れ](docs/hero.svg)

[![GitHub Actions: PR CI](https://github.com/xpotato-dev/Xpotato-Hub/actions/workflows/test.yml/badge.svg?event=pull_request)](https://github.com/xpotato-dev/Xpotato-Hub/actions/workflows/test.yml?query=event%3Apull_request) [![Demo: local](https://img.shields.io/badge/demo-local-0f766e)](#デモを起動する) [![Node.js: 24](https://img.shields.io/badge/Node.js-24-0369a1)](#デモを起動する) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-475569)](LICENSE)

[台帳と運用文書](#台帳と運用文書) · [デモの操作](project-overview/README.md) · [文書一覧](docs/README.md)

窓口の常駐 AI に伝えた仕事について、複数の端末での実行・進捗・成果物と、本人の判断が必要な項目を一か所で追うための Hub です。人が通常のタスク設定を手入力する設計ではありません。[運用フローと責務](docs/architecture/overview.md#通常の運用と責務)

初めて使う場合は、次のいずれかを選んでください。

- **架空データで試す**：下の [デモを起動する](#デモを起動する) から、個人データを使わずに概要・進捗・PR・CI と模擬レビューを確認できます。
- **Windows にインストールして閲覧する**：[セットアップ手順](scripts/distribution/windows/README.md#まず使う)に従います。初回は原本が存在しない場合に限りセットアップが空の台帳を初期化し、既存ファイルは保持します。通常画面で原本に登録済みのタスク ID・タイトル・所属プロジェクト・保存済みの業務状態を閲覧できます。新規の空台帳には表示するタスクはありません。

通常起動のローカル Hub は閲覧専用です。`/` は `/project/` へ移動し、タスク詳細と履歴も読めます。`/management` は localhost 限定です。設定済みの Tailscale IPv4 入口は GET・HEAD の閲覧専用で、`/api/tasks` と `/project/ui-source.json` は完全一致のパスだけを中継します。クエリ付きの詳細や管理画面は中継しません。[起動・停止と確認手順](docs/runbooks/local-operations.md)

認証付き hosted operator と署名済み Runner の経路は、権限を持つ所有者が別途選択・設定する場合のものです。通常の新規インストールに含まれる稼働中の接続ではありません。[運用フローと責務](docs/architecture/overview.md#通常の運用と責務)

- **GitHub App の読み取り専用検証**は任意の独立した経路です。[CLI](project-overview/github-canary.mjs) と[手順](project-overview/README-GitHub-canary.md)を参照してください。現在のセットアップには既定で組み込まれておらず、hosted の認可・同意は別途必要です。

[Cloudflare ステージングの構成テンプレートとローカル検証](infra/cloudflare/staging/README.md)

## 自分のPCで通常のHubを起動する

Node.js 24 を用意し、リポジトリのルートで次を実行します。新規利用では1行目が空の台帳を作ります。2回目からは2行目だけで起動できます。

```sh
node server.mjs --init
node server.mjs
```

[通常のHub](http://127.0.0.1:4317/project/) はこのPCでだけ開けます。管理者権限、追加パッケージ、Tailscale は不要です。既存の台帳は上書きしません。以前の台帳が見つからない場合は、新規作成せず元のファイルを確認してください。

## デモを起動する

Node.js 24 を使い、リポジトリのルートから実行します。個人原本や Tailscale の設定は不要です。

```sh
cd project-overview
node server.mjs
```

既定では [http://127.0.0.1:4173/](http://127.0.0.1:4173/) で開けます。終了は Ctrl+C です。ビルド済み CSS を同梱しているため、起動に `npm install` は不要です。CSS を再生成するときは、先に `npm ci` を実行します。[CSS の再生成と検証](project-overview/README.md#検証とスタイル)

## 台帳と運用文書

通常起動の画面や HTTP API から台帳は更新できません。ソース版の個人原本は Git 管理外の `runtime/data/tasks.json` です。バックアップの読み取り専用検証と従来の保守経路は [タスクの更新手順](docs/runbooks/task-updates.md) を参照してください。実行台帳の旧操作と現行経路の区別は [実行台帳の操作・回復](docs/runbooks/execution-ledger.md) にあります。

構成、設計判断、過去の検証記録は [文書一覧](docs/README.md) を参照してください。

## Windows にインストールする

Windows x64 では通常ユーザーとして GUI または PowerShell からインストールできます。セットアップを実行するたびに、利用者が Apache License 2.0 への同意を明示します。[Windows セットアップ手順](scripts/distribution/windows/README.md#まず使う)

## ライセンス

Hub 本体は [Apache License 2.0](LICENSE) で提供します。著作権表示と同梱コンポーネントのライセンスは、それぞれ [NOTICE](NOTICE) と [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照してください。
