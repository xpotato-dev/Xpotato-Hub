# Protected owner sign-in and one-runner approval

This optional handler joins the pinned-owner passkey service to the existing one-runner pilot approval page. It does not listen, enroll a credential, create an invitation, change the normal Viewer, or issue permission. A user who signs in can see the selected Runner but cannot activate it on the strength of that sign-in alone.

## What the host must supply

An independent supervisor owns the exclusive TLS origin, current pin, protected credential/counter store, selected installation and database incarnation, and the lifetimes of these capabilities. It must also supply the existing independently authenticated inventory, a synchronous authority lease scoped to the exact offer, and the rollback/revocation fence held through commit. A package digest labels an inventory entry; it does not attest the executable on the remote device. Do not supply a pre-approved Boolean, grant every signed-in owner a lease, use forwarded identity headers, or replace the ordinary Viewer. Only a caller explicitly creating this composition exposes its narrow handler. Missing constructor dependencies fail; an unselected device, lost authorization or lost pin is refused.

On the dedicated host, open **/owner/login**, verify the existing passkey, then open **/owner/runner-approval** to inspect the named device, fingerprint, distribution, scope, purpose and expiry before confirming. Page views never activate a device. After an unclear response check the receipt instead of repeating confirmation. No tasks or additional Runner roles are granted. This still uses the single-purpose pilot profile, not general Runner access.

The server resolves each request against the live browser context, the verified WebAuthn session and the current independently pinned credential/version. The approval issuer is the canonical Hub owner realm. Its principal identifier is a domain-separated digest of issuer, origin, RP, credential ID and pin version; rotation deliberately creates a new identity for receipt matching, not a way to take over old receipts. The random per-session generation is not the cookie or session bearer and is not sufficient for authentication. A change of browser session invalidates an outstanding offer. Neither value is advertised by the HTTP handler.

Tests use the real product verifier and SQLite registration/approval path with isolated synthetic, exact-scope grants, temporary credentials and an in-memory TLS connection. They do **not** provision production identity, prove the phone can reach the server or validate a real iPhone/Safari credential. Formal distribution, protected OS-level storage, real identity provider selection, physical device proof, deployment and browser testing remain separate.

## 配布物と起動の境界（非公開評価）

標準のWindowsビルド・セットアップには、この任意画面は含まれません。
ビルド担当者が別の空の出力先を用意し、`node scripts/distribution/build.mjs <絶対出力先> --with-owner-ingress-assets` を明示したときだけ、同じHub実行ファイルに6つの追加モジュールを収録します。テスト、疑似認証器、同意情報、秘密鍵は追加しません。この指定はビルド時だけのもので、製品の起動引数ではありません。

この形式も通常通り起動すればViewerだけです。収録は、ログインの許可、端末の有効化、現在のHubへの配置を意味しません。配布物を複製して2台目のHubや別台帳を立てる方式でもありません。実運用で利用するには、同一Hubの既存の監督ホストが、同じ稼働世代・台帳・本人セッションを保持したまま、専用TLS経路に限定した画面を取り付ける必要があります。別の本人サービスを起動したり一時展開先を監視して取り付けたりしないでください。この配布形式は、その本番用取り付け口をまだ提供しません。

### 一つのHubに接続する埋め込み口（隔離pilotのみ）

独立した管理ホストが既存のRunnerキューを現在の復元世代と用途に限定して保持した場合だけ、その同じキューを `prepareSingleHubPilotIngress` と `composePilotOwnerDeployment` に渡せます。既存のWebAuthnセッションを使い、通常の本人画面と端末承認画面で一度のログインを共有します。本人画面の応答を権限証票として使いません。ログアウト、資格情報の版変更、キューの選択解除、ホスト停止の後は以前のセッションを使えません。

通常起動では何も追加しません。公開HTTP、起動引数、環境変数で有効化する方法はありません。明示装着には、元のowner origin・RP・issuer、準備済みの同じRunner DB、そのキューと世代を保持する独立した監督機構、端末を特定する一覧と対象限定の同意が必要です。同じパスを開き直した別接続は代用しません。機能自身はスキーマを作成せず、同意を発行せず、仕事を投入しません。対象は既存の合成pilot用途だけです。実環境への接続や本番Runnerの登録を保証しません。

### 正規の供給元に必要な条件（本番未接続）

この製品コードはキューのリースに時計や自動更新タイマーを持ちません。期限到達・取り消し・復元は、独立した監督ホストが signal を中止するか、isHeld を同期的に false にする必要があります。対象端末や個別同意には別の有効期限があります。これらが実装されていても、ホストリースの期限は自動では確定しません。

1. **正本を選ぶ。** 通常のHubを起動する監督ホストが、そのインストールでRunner通信に使うキューの実体とDB世代を一度だけ保持します。パス名、複製、同じパスを再オープンした接続では代用しません。承認用スキーマがない場合は開始せず、通常起動で自動移行しません。
2. **復元・停止時に切る。** インストールと復元世代を本人のorigin・RP・issuerと一緒に束縛します。バックアップ復元・DB入替え・権限失効・期限到達では新しい要求を止め、古いsignalとリースを失効させてから現在の正本を選び直します。前世代のセッション・offer・保留中の同意を引き継ぎません。
3. **一台分の同意を別に確認する。** 独立した供給元が、対象、端末指紋、パッケージハッシュ、用途、本人セッション、世代、有効期限がすべて一致した、使い切りの同意だけを渡します。ログインや画面の確認操作だけでは付与しません。隔離試験の同意発行器・データ・鍵は供給元ではありません。
4. **確定まで保持する。** 独立した権限の失効・DB復元を、receiptと端末状態を同時に確定するCOMMITと直列化します。確認直前に一度trueを返すだけでは足りません。拒否時は更新しません。結果が届かなければ再承認せずreceiptを照会します。

この条件を満たす供給元はまだ実運用に接続していません。既存pilot以外の新しい本番用途・権限・期限やDB移行は別途決めてください。
