# 同一Hubの閲覧用：Windowsの直接TLSとTailscale接続元の照合（既定無効）

この部品は閲覧者の身元や権限を発行しない。管理者専用の入口を作るものでもない。**対象端末からの直接TLS → 既存の本人パスキー → 既存Viewerに委任された行だけ**、の順に三つの条件を満たす場合だけ、既存の閲覧機能に渡す。OSSの通常導入には必須でない。

## 正規の照合経路

- 独立した配置管理元から、固定したHub/インストール、起動済みの専用HTTPSサーバー、旧origin、正規証明書のSHA-256指紋、tailnetの不変ID、サーバーと本人端末の不変ID、許可する数値UserID、有効期限・失効信号を受け取る。クライアントヘッダー、メールアドレス、MagicDNS名だけを許可根拠にしない。配置・ネットワーク経路の真正性はこの部品で作れない。真正な独立供給元なしなら取り付け不可。
- Windowsの正規LocalAPIだけを使う小さな読取専用実行体がある。HTTP先・pipe名・プロトコルは利用者指定にしない。公式v1.104.5の [Windowsパイプ](https://github.com/tailscale/tailscale/blob/v1.104.5/paths/paths.go) と [Identificationレベル](https://github.com/tailscale/tailscale/blob/v1.104.5/safesocket/pipe_windows.go) を使い、現在の呼出ユーザーをdaemonが確認する。別人として実行したり権限を上げたりはしない。開けない、401/403、タイムアウト、応答過大、JSON不正なら拒否し、別のソケットやHTTPへ逃げない。証明書、キー、Cookie、一時認証トークンを要求・取得しない。
- 配置が管理する**本物の専用HTTPSサーバーのTLSソケット**から送信元IPと送信元ポートを取り、[StatusWithoutPeers / WhoIsProto](https://github.com/tailscale/tailscale/blob/v1.104.5/client/local/local.go) の正規HTTP契約で照合する。peer一覧を要求しない。前後のstatusで同じtailnet・自己node ID・host・tailnetアドレス・Online/Runningを要求。WhoIsではtcpと正確な送信元ポートを渡し、本人IDと端末IDの双方、端末自身の/32か/128のアドレス、MachineAuthorized、有効期限等を確認する。タグ付き、別ユーザー、共有、期限切れ、判定不能なものを許さない。64ビットの数値IDは浮動小数に丸めず比較する。参照：[Statusの型](https://github.com/tailscale/tailscale/blob/v1.104.5/ipn/ipnstate/ipnstate.go)、[WhoIsの型](https://github.com/tailscale/tailscale/blob/v1.104.5/client/tailscale/apitype/apitype.go)。
- サーバーの専用ローカルアドレス/ポート、実TLS・SNI、証明書の有効期間・配置pinを確認。workerが送るforwarded/identityヘッダーを採用しない。毎リクエストの照合に成功してから既存の閲覧ハンドラーへ、その同じrequest/responseを渡す。TLSやWhoIsだけで本人ログインや閲覧権限は得られない。失効信号なら進行中のレスポンスも破棄する。TCPのWhoIsはdaemonの現在のlocal netmapに基づく時点照合であって、接続の個別署名、グローバルな原子照合、制御面の即時失効保証ではない。

## 配布上の境界

windows-host.mjs は stock launcher から未参照。起動、port bind、DNS、Serve、証明書発行、機能選択や既存DBの変更は一切しない。候補を将来組み込む場合、既存の mountDirectTls で実TLSサーバーを排他的に保護・供給したうえ、mountWindowsTailnetReadHost の正常終了と解除関数を必須とする。接続元を含む許可判断、本人パスキー等のログは保存しない。

- 責任主体は対象サーバー、経路・NIC/OS境界の独占、実配布物・祖先ディレクトリ・最小環境・有効な現物の真正性、証明書供給を独立に保証する。アドレスのbindや現在のファイルhashだけでは代替不可。特に同一の作業ユーザーがバイナリ/親/証明書/許可値を差し替えられる配置を許可しない。
- windows-helper は.NET 8のWindows向けソース。保守者は公式SDKでNative AOTの自己完結EXEとしてビルド・検証し、通常ユーザーへSDKや管理権限を要求しない。ビルド・署名・受領・格納・将来の証明書再発行と新しいpinの承認は別手続き。指定されるexeは固定basenameで、配置管理元が独立に所有・保持する絶対パスとSHA-256だけ。開発者作業用の実行体、dotnet PATH、任意のexe、シェルの使用は不可。

```text
dotnet publish windows-helper/HubTailnetReadLocalApi.csproj -c Release -r win-x64
node --test apps/local-hub/owner-tailnet-peer/peer.test.mjs
dotnet run --project qa/PathContract.csproj
```

## どこまで確認したか

- 隔離Windowsで、実TCP/証明書検証ありのTLS接続に対して、ソケットから取った送信元ポートがクライアント実測値と一致した。合成LocalAPI応答・試験用認証器に限り、同じHubの既存Viewerの許可表題のみ読め、WhoIs単独では非開示、後でWhoIsが不明になると既存本人セッションも次の読取を拒否する。テストのloopbackは試験側のtrustのみ。本番はtailnetアドレス限定。正常・不一致・権限失効・照合不能を確認。
- Windowsにあるコンパイラと.NET 8ランタイムで、上記C#ソースの通常の**非AOT** QAビルドを行った。実機で正規サービスpipeのstatusを1回この試験ビルドから読み、Running/TUN/自己nodeオンライン/現在tailnetと自己nodeの不変ID項目ありを真偽のみ確認。実ユーザーのWhoIs、資格の取得、既存設定変更はしていない。既定Node pipe接続（資格なし）で401だったものが、公式方式のWindows Identificationを使うと同じ標準ユーザーで200になることも確認。出力はpeerリストや連絡先、鍵を含まない。
- **まだ実証していないこと**：正式配布のNative AOT EXEと署名・独立保護、実接続時のWhoIs本人照合、対象端末でMachineAuthorizedなど必要フィールドが揃うこと、証明書更新を含む正規配置の有効性、同一originの実iPhone受入。これらが済むまで切替しない。元の[切替・切戻し設計](../owner-read-only/TAILDIRECT.ja.md)を参照。

## 閲覧と端末ごとの疎通同意を同じタブで行う場合

閲覧の入口をもう一つ立てる必要はない。独立に管理された既存のHTTPSサーバー・正本のインストール・realm・寿命を指定し、`bindSelectedWindowsTailnetIngress` の戻り値を既存の選択済み閲覧配置の `mountDirectTls` に渡す。既定のViewerはこの部品を使わない。供給元がない場合や別の配置・realmの場合は、この保護入口を開かない。旧Serveの平文転送先には接続しない。

疎通同意を使うには、これとは別に同じHubの台帳に結び付いた端末別の許可が必要。接続元の照合や閲覧ログインを済ませても、その許可に代えることはできない。閲覧のタブで対象名と指紋を見て一台ずつパスキーで同意する。受領が記録されても端末はpendingのままで、作業実行・Git操作は許可されない。ログイン直後だけでなく、タイトルを読むとき、署名を送るとき、受領を照会するときにも接続元を調べ直す。

試験は `node --test apps/local-hub/owner-tailnet-peer/connection-tab.test.mjs`。任意の実WebKit試験は `node apps/local-hub/owner-read-only/qa/tab-scope.mjs --tcp-peer`。後者はブラウザから試験用中継を通し、ローカルの実TCP/TLS接続でソケットの送信元ポートまで照合する。LocalAPI応答はfixtureであり、実iPhoneや実tailnetの確認ではない。私的配布候補には任意のJS入口を挙げたが、正式なNative AOTの読取実行体・保護された配置・証明書を作ったことにはならない。
