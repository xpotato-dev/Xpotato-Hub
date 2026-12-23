# 保存済みの診断記録を開く

pScopeまたはnbeatが出力したJSONを調べる、開発者向けの読み取り専用コマンドです。Hubは外部ツールを探さず、起動もしません。通常利用にはこの手順や常駐サービス、管理者権限は不要です。

自分が指定したローカルフォルダにあるUTF-8の `pscope.json` または `nbeat.json` を開きます。他人が更新中の共有フォルダやクラウド上の代理ファイルは使わないでください。

```sh
node apps/local-hub/optional-tool-records/cli.mjs pscope "/absolute/path/pscope.json"
```

Windows PowerShellでは、例えば `node apps/local-hub/optional-tool-records/cli.mjs nbeat "C:\work\reports\nbeat.json"` とします。システムに変更を加える必要はありません。

- `file: recognized` は形式を読めたという意味です。CLIが実行された証明でも、そのPCの容量や権限の証明でもありません。`state: unknown`、`source: unverified` はどの記録でも変わりません。容量値、パス、参照、発行・行使可否を転送しません。
- `recognized-no-value` は、nbeat形式の記録で値なしと記されていた場合です。`not-current` はファイル更新から5分以上経った場合・将来時刻の場合、またはnbeatの時刻範囲外です。更新時刻は発行時刻の証拠ではありません。pScopeの形式には時刻そのものがありません。
- UTF-8（BOM可）、8 KiB以下のローカル通常ファイルを対象とします。リンク・別名や、読み取り中に検出した置き換え、重複キー、余計な項目、矛盾した状態は受け付けません。悪意をもつ同一ユーザーの改変や任意のWindows再解析ポイントまで検出できるという保証ではありません。親ディレクトリの書込権限やファイルシステムの種類も判定しません。入力ファイルを変更することはありません。
- 親ディレクトリの検査は32階層までです。読み取りが3秒を超えたら形式判定を打ち切って `time-limit` とし、それ以降の読み取りは開始しません。これはソフト期限です。既にOSに渡したI/Oの終了やプロセスの終了時刻は保証できません。
- リクエスト受付、保護された容量表示、認証、権限付与、予約、自動起動の代替には使いません。Linuxで固定CLIの原本を起動して調べる [別の診断](../optional-tools/README.md) とは独立しています。macOS実機は未検証です。

確認：`node --test apps/local-hub/optional-tool-records/record.test.mjs`。テストは専用の一時ディレクトリに架空の記録を作り、終了時に削除します。
