# Existing-Hub owner read startup (embedding candidate; default off)

This private composition is for **one** normally started local Hub and its original Viewer and task ledger. It is not an independent dashboard, a way to renew a proof, or a replacement for installation authorization. Do not install it over a live Hub. No stock CLI/environment switch, initialization, grant issuer, schema creation or endpoint registration is supplied.

## What can be read

- An existing passkey, at the same WebAuthn issuer/RP ID/origin and passkey version, signs in at the protected /owner/console URL. The owner store is the already-held native database handle. Successful authentication updates only the existing authenticator counter; the protected session is transient. It does **not** enroll anyone.
- Signing in yields only owner.self.read. An explicit task-titles grant must name the recipient and exact project/task pairs. The same running Viewer's existing visibility predicate runs on its own canonical ledger read; only the intersection is projected. A scoped Viewer seeing A/B and an owner with A/C produces title A. A stock all-visible desktop Viewer is **not** an owner disclosure policy. No history, attachments, people, actions, or hidden rows are serialized. An HTML request receives escaped titles; API clients receive only identifiers and title.
- No independent viewer authorization means no task list. This is not a restoration of the full dashboard. The default reader has no registration, Runner, scheduler, intake, result submission, Git or approval API. The separate optional composition below adds connectivity consent only.

## Private host contract

1. An independently authorized installation custodian supplies a live, exclusive read-only startup hold, tied to the actual release, original installation/root incarnation, canonical data path, existing locked owner DB, pin, RP and origin, existing Viewer policy, bounded owner grant, expiry and revocation. It must really verify the installed release and the current backing stores and exclusively hold them across startup. Object freezing and in-process identity checks are **not** signature or provenance verification.
2. startSelectedOwnerReader calls the ordinary startLocalHubRuntime once, without any controller or Runner. Only visibleProjectIds and visibleTaskIds are passed in; the ordinary listener binds loopback. It does not discover a DB, infer a missing grant, start a second production process, or add a protected role to the normal launcher. The supervisor must prevent parallel application incarnations, including across processes.
3. The custodian independently binds that **exact same** read-only grant and the returned actual Viewer to the previously held selection. Current installation authority, ongoing pin/version, grant and reader identity are rechecked. Wrong installation or stale authority refuses; loss of authority yields no further read. Closed/reopened installations need fresh checks. The installation selection must supply a revocation signal; pending output revalidates after the ledger read.
4. mountDirectTls is a protected, host-owned ingress; traffic must reach the exact original HTTPS host and port with direct TLS/SNI verification. There is no trust in client forwarded headers, no new public listener/clock exception and no reuse of a different service's cookies. An existing TLS-terminating proxy that forwards plaintext is **not** implemented by this adapter; its independently validated peer/session binding requires a separate adapter. No host registration or production certificate is created here.

## Acceptance and limits

The Windows isolated test opens a real ordinary loopback Viewer on an ephemeral port and a newly constructed test task file, seeds a temporary SQLite owner store, verifies a real signature from a **synthetic** authenticator through TLS, and checks explicit scope intersection, revocation, retained store and Viewer identity, logout and unchanged task bytes. A second, opt-in WebKit test opens this specific reader page, signs in with a software authenticator, reads one authorized title, opens a different port on the same synthetic host and reloads. The reader issues no session cookie: an explicit, short-lived proof stays in the tab only and a page reload needs a new sign-in. Legacy cookie-mode login/approval surfaces are unchanged and are not safe to deploy on a shared hostname merely because this reader is. The protected TLS leg uses an in-memory transport with CA verification. No existing user credential, real authority, installed executable, or network configuration is used.

    node --test apps/local-hub/owner-read-only/mount.test.mjs

    node apps/local-hub/owner-read-only/qa/tab-scope.mjs

The optional browser test needs an installed Playwright WebKit browser (QA_PLAYWRIGHT may specify the Playwright package) and uses an isolated temporary context. No dependency or browser is installed by this script. For host-specific cutover, renewal, authorization, and rollback gates see [the deployment design](TAILDIRECT.ja.md).

Requires the repository's installed dependencies and OpenSSL on the QA PATH. No special OS identity or administrator permissions are used. Not built into the current deployed executable. Actual deployment still needs authorized release/installation evidence, a legitimate issuer for the bounded read selection, protected ingress continuity on the actual origin, and a separate user-approved rollout and iPhone acceptance. The expiry of a previously issued deployment or work permission is not overridden.

## 同じ起動・ログインで、必要な端末一台だけ疎通に同意する（未配布）

通常の閲覧には端末の委任もRunnerも不要です。正規の閲覧配置と既存の本人パスキーがあれば、同じViewerで許された課題名を読めます。確認窓が失効しても、閲覧の配置が有効なら、画面を開き直したりログインし直したりする必要はありません。

- 保護された配置を管理する側だけが、`startSelectedOwnerReader(authority,{allowConnectivity:true})`で起動できます。この指定だけでは疎通同意画面も権限も生じません。サーバー側の戻り値だけが`attachConnectivity(custodian)`を持ちます。ブラウザーからは呼べません。管理者権限のOSサービスや新規アカウントは不要です。
- 閲覧側の正規の起動選択には `installationId`、`restoreEpoch`、`isSelectedConnectivityQueue(queue,lease)` が必要です。これは既存の正本queueとそのリースの**実体**を独立に確認するための関数で、同じDBパス/文字列の比較では代用できません。設定されていなくても閲覧は可能ですが、疎通側の取り付けは拒否します。
- 独立した管理主体の `holdExistingConnectivityMount()` は、同じインストール、root、realm、pinに束縛された期限・取消可能な保持と、既存のqueue/疎通専用リースを供給します。選択や本人情報はブラウザーから受け取りません。実装側は、同じ閲覧セッションの認証器とカウンタを使用します。正規の対象別役割がない場合は、端末名・指紋を提示せず、パスキーも要求しません。
- 一台を明示してパスキーで確認すると、その一台の疎通への同意だけを正本queueに記録します。**接続できたことは意味しません。** 既存の端末状態は `pending` のままです。送受信の成否は正規の相互TLSで別に確認します。Gitやジョブの権限は付けず、そのための表やRunnerの起動も追加しません。
- 閲覧側の配置またはピンを失うと、本人の旧セッションも操作も拒否します。疎通側だけの失効・取消・queue世代不一致は、同意のみを止めます。取得した保持の終了・受領行の書込み直後もCOMMITまで独立に守る必要があります。対象確認に成功した後に中止した場合、受領は0件でも認証器のカウンタが進むことがあります。

**配布前に必要なもの：** ソース上の任意SEA資産一覧に `owner-read-only/{cold-start,mount,connectivity-mount}.mjs` と `owner-login-port/reader-ui.mjs` を追加しました。標準版はその一覧を選びません。最終統合後の実物で通常起動・任意版の明示起動・未許可時の拒否を確認するまでは配布済みとはしません。さらに既存の閲覧配置の選択・同じqueueを保護できる主体、一回限りの独立した対象別委任、同一originの保護された通信経路が必要です。この差分はそのいずれも発行・設定しません。直接TLS/SNIの試験で、従来のServe終端後のHTTPや実機iPhoneが使えることを確認したわけではありません。信頼できる送信元/接続先を確認できない場合は有効化しません。

## タブ内の操作と実機確認の範囲

この画面では、閲覧にログインしただけで疎通同意が記録されることはありません。「対象の端末を確認」で一台の名前、証明書の指紋、配布物のSHA-256と期限を確認し、「表示中の一台にパスキーで同意する」を押してください。端末が変われば署名をもう一度求めます。管理側で取り付けや選択が変わった場合は「利用できる操作を更新」「対象の端末を確認」で読み直せます。送信結果が不明なときは再送せず、同じタブで受領を照会してください。タブを閉じると照会番号も消えます。

資格はタブのJavaScriptメモリだけに置き、決められた同一オリジンのAPIで明示的に渡します。Cookie・URL・ブラウザーストレージには残しません。再読み込み・新規タブでは再ログインします。別ポートを開いたときに自動送信しない設計であり、既に漏れたBearer資格が再利用不能だという保証ではありません。別ポートの既存Cookie・ストレージを消す機能もありません。他の配布モードのCookieベースの承認ページはこのタブに持ち込まず、個別の対象を選んで署名・照会する専用UIのみを使います。

既存のWebKitを使う隔離試験：

    node apps/local-hub/owner-read-only/qa/tab-scope.mjs --connectivity

ソフトウェア認証器を使い、1ログインと2台それぞれへの署名、応答を失った場合の受領照会、別ポートへのHub資格送信なし、再読み込みによる資格消失を確認します。試験用の独立役割とTLSブリッジを使ったもので、実iPhone・実Tailnet端末や現行サービスの復旧試験ではありません。
