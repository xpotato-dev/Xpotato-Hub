# Windows x64：3製品の読み取り診断

通常のHubにこの機能の導入は不要です。この非公開候補では、管理者ではないユーザーが明示した場合に限り、元のGoバイナリをローカルで起動できます。従来の nbeat (a1606859) はWindowsの容量観測に未対応なので、nbeatの正常応答を受けても容量は `unknown / capacity-unavailable` のままです。

1. レビュー済みの診断一式を、自分だけが書き込めるローカルNTFS上のユーザープロファイル配下へ配置します。発行された診断一式の `windows-x64` には、一致する `HubOptionalRead.exe` 1ファイルだけを置きます。共有Temp・共有作業フォルダー・ネットワークドライブは使えません。台帳・Tailscale・サービス・管理者権限・新しいアカウントは不要です。
2. 3製品の対象Windows x64パッケージを、それぞれ別の専用フォルダーに通常の手順で展開します。管理者に昇格したり、Zone.Identifier・署名チェック・PowerShellの実行制限を解除して動かすものではありません。OSや組織が拒否する配布物はこの経路で実行しません。
3. 次のように元バイナリと調査対象を明示してください。すべて、上記と同じ本人のNTFS領域内の絶対パスです。

```powershell
node .\cli.mjs --all-tools --windows-native --pscope-dir "$HOME\my-tools\pscope" --nbeat-dir "$HOME\my-tools\nbeat" --capacity-dir "$HOME\my-tools\capacity" --wkeep-dir "$HOME\my-tools\wkeep"
```

pScopeは発行も照合もしない `status`、Wkeepは変更・登録・workspaceの指定を伴わない `status --json` のみです。nbeatにはランダムな診断単位の参照と30秒の窓を与えます。パスや容量値は最終JSONに出しません。従来の `v1` と `--windows-native` なしの結果は変わりません。Windows ARM64、macOSはこの入口の実証対象に含みません。

### 配布と信頼の範囲

診断起動コード自体は、通常のHubと同じく信頼して導入したものを使います。固定のWindows PowerShell（`C:\Windows`）をプロファイルなしで起動し、追加の実行権限や実行ポリシー変更は渡しません。配置確認はOSの通常権限で行います。現在のハッシュと異なる補助プログラム、複数の副ファイル、不明なストリーム、署名・実行制限による失敗、ジャンクションや書換可能な配置を検出すれば状態はunknownです。診断からファイルをコピーしたり、許可を起票することはありません。悪意のある同じWindows利用者・管理者、すでに改変されたHub、OS自体の改ざんへの防壁ではありません。

配布担当者は同梱C#ソースをWindows x64 / .NET Framework 4.x向けにビルドします。今回のプライベート候補はRoslynの `csc.exe /nologo /deterministic+ /platform:x64 /debug- /optimize+ /target:exe /out:HubOptionalRead.exe HubOptionalRead.cs`。ビルド環境が異なるだけでも指紋が変わり得ます。利用者の環境でコンパイル/信頼登録する仕組みではありません。配布担当が最終バイトと起動コードの固定値を照合し、一緒に提出します。標準Setupへの同梱、署名・公開、Windows ARM64/macOSでの実動作はこの候補では行っていません。

## 選択したフォルダーの容量を観測する試用版（Windows x64限定）

公開ソース a1606859 に対応する従来のパッケージと、試用版 a48bd30 は別物です。従来の組み合わせはそのまま使えます。追加で試す場合だけ、上記の例に `--nbeat-capacity-preview` を追加し、`--nbeat-dir` に試用版専用のフォルダーを渡します。このオプションは `--all-tools --windows-native` と、容量を調べるフォルダーの明示が必要です。従来版と試用版の実行ファイルは相互に受け入れず、失敗時も自動で切り替えません。

nbeat は選んだローカルフォルダーについて、現在のユーザーに利用可能なバイト数を読み取ります。Hub に渡す最終結果は有効期限内なら `fresh` で、数値やパス自体は表示しません。容量の予約、書き込み権限、自動起動や登録を意味しません。Windows ARM64・macOS はこの試用の対象外です。

配布担当者は試用版専用の補助プログラムを同じコンパイル手順に `/define:PRIVATE_NBEAT_CAPACITY` を加えて作り、`windows-capacity-x64/HubOptionalRead.exe` に置きます。この補助プログラムは指定した試用版 nbeat のみを起動できます。

従来の補助プログラムは c971970 のソースから作成済みの固定品を使います。試用版用に今回のソースからコンパイルした実行ファイルで従来の補助プログラムを置き換えることはできません。
