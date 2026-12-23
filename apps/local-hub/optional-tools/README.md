# HubでpScope・nbeat・Wkeepの配置を確認する

Linuxで指定した2つのCLIをHubから起動し、読めた状態だけをJSONで返すローカル用の診断です。Hubの起動にはどちらも不要です。未設定の状態は、Hubリポジトリのルートから次のコマンドで確認できます。

```sh
node apps/local-hub/optional-tools/cli.mjs
```

Linuxの非管理者ユーザーで、同梱の `pins.json` と一致する配布候補の実行ファイルを、自分だけが更新するローカルの専用ディレクトリ、または管理部門が用意した固定配置に展開します。診断中には更新しないでください。次の3変数にはそれぞれpScopeの展開先、nbeatの展開先、空き容量を調べたいローカルフォルダの**絶対パス**を指定してください。

```sh
node apps/local-hub/optional-tools/cli.mjs --pscope-dir "$pscope" --nbeat-dir "$nbeat" --capacity-dir "$capacity"
```

- pScope：正常時は `state: observed`、`gate: not-configured`。チェックできるのはCLIの状態です。許可の照合・発行・行使はしません。
- nbeat：Linuxで対象の容量を読め、観測・参照・期限のすべてが一致した場合だけ `capacityState: fresh` です。それ以外は `state: unknown`。容量（バイト数）やパスは出力しません。
- 両製品に `--version` はありません。LinuxではOS・CPUごとのSHA-256で実体を識別し、照合した元のファイルを起動します。未設定は `not-configured`、信頼できる配置にファイルがなければ `not-found`、別の版は `unrecognized-binary` です。終了コード0は診断が終わったという意味で、権限や容量の証明ではありません。異常終了は1、引数エラーは2です。
- 配置はルートから実行ファイルまで、所有者が本人またはrootで、グループ・他人が書き込めず、symlinkなしのLinuxローカル領域に限ります。共有一時ディレクトリ・信頼境界を確認できないマウントは対象外です。現在の対応はext系・XFS・Btrfs・tmpfs・overlayfsです。対象フォルダは存在するローカルの絶対パスで指定してください。ネットワークドライブは対象外です。
- OSが許可した元ファイル以外からは起動しません。コピーや権限の書き換え、PATH探索、インストール、代替起動は行いません。実行属性やOSポリシーが拒否すれば `unknown` のままです。本人や管理者が診断中に配置を差し替える環境は信頼対象外です。配置の改変検出は同じ本人権限の悪意あるコードに対する防御ではありません。
- Windows/macOSでは親ディレクトリの置換権限や実行制限をこの入口だけでは確認できないため、設定されても起動しません（`execution-policy-unverified`）。制限を解除する必要はありません。製品CLI単体の対応状況とは別です。
- ローカルで明示的に呼ぶ診断に限ります。HTTP・共有画面・スケジューラや実行予約につなげず、保護された容量キャッシュにも登録しません。

## 検証

`node --test apps/local-hub/optional-tools/probe.test.mjs` で未設定・不一致時の扱いを確認できます。実配布物も含める場合は、`HUB_TEST_PINNED_CLI_DIR` をテスト用ディレクトリの絶対パスに指定し、その中の `pscope/` と `nbeat/` に対応する配布候補を展開してください。この環境変数はテスト専用で、製品の診断コマンドからは参照しません。

## 3製品をまとめて確認する

`node apps/local-hub/optional-tools/cli.mjs --all-tools` は、未設定の製品も含めた3件の状態を `hub.optional-tools.local.v2` で返します。次は、3製品を明示した例です。従来の2製品の呼び方とv1の出力形式は変わりません。

```sh
node apps/local-hub/optional-tools/cli.mjs --pscope-dir "$pscope" --nbeat-dir "$nbeat" --capacity-dir "$capacity" --wkeep-dir "$wkeep"
```

Wkeepは、固定Go配布候補の本体を上と同じ方式で照合し、非管理者のLinux環境で `wkeep status --json` だけを実行します。既知の正常応答は「このCLIで読み取り検査を利用できる」という意味です。作業IDを指定した登録確認はこの版のCLIにはありません。作業領域が存在する・空いている・実行中であるとは表示しません。構成、Git作業ツリー、台帳は指定せず、作成・削除・実行許可・リモート公開は行いません。Windows/macOSのこのWkeep診断は未対応です。

Windows x64 では、3製品の読み取り診断を明示的に選ぶ候補もあります。使い方と既定の違いは [Windowsの読み取り診断](windows-read.md) を参照してください。
