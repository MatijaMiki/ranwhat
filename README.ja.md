# ranwhat

[English](README.md)

ranwhat は、あなたのシークレットがコーディングエージェントの履歴に漏れて
いないか、漏れている場合はどこに漏れているかをチェックします。さらに、
エージェントが怪しいことを実行していないかもチェックします：SSH キーを
読んだ、force-push した、インターネットから取得したスクリプトをシェルに
パイプした、パッケージを公開した、といったことです。

Claude Code とその他29種のコーディングエージェントがあなたのディスクに
既に保持している履歴を読み取ります。Codex、Gemini CLI、Cursor、GitHub
Copilot などを含みます
（[全リスト](https://github.com/MatijaMiki/ranwhat/blob/main/docs/reference.md#ranwhat-watch-audit-what-claude-code-and-your-other-agents-ran)）。
オープンソース（MIT）で、ローカルで動作し、依存関係はありません。
アカウント不要、テレメトリもありません。

エージェントの事後監査ログとして使えます：Claude Code があなたのマシンで
実行したコマンドや、そのトランスクリプトに紛れ込んだ API キーやパスワードを
確認できます。

## インストール

何もインストールせずに一度試すには：

```bash
uvx ranwhat check
```

継続して使う場合は、`pip install ranwhat`、`uv tool install ranwhat`、
または `brew install MatijaMiki/ranwhat/ranwhat` でインストールします。
Python 3.9 以降が必要です。

## クイックスタート

```bash
ranwhat check
```

あなたのファイルは一切変更しません。過去30日間にエージェントが実行した
危険な操作と、それらのトランスクリプトから見つかったシークレット、
およびそれぞれが見つかった場所を一覧表示します（`--days 365` でさらに
遡ります）：

```
  ranwhat watch  · local agent flight recorder
  ...
  * Credential material accessed   2026-09-30 18:13:00  Bash  9c41e07b2d5a8f13
      cat ~/.ssh/id_rsa
      -> The agent read a file whose only purpose is to hold secrets. Whatever
         it read is now in a model context you do not control.

  * Destructive git operation   2026-09-15 17:30:00  Bash  e181acd29cf199ab
      git push --force origin main
      -> History rewriting or branch deletion. This is the class of action
         that destroys the record of what else happened.

  ranwhat clean  · secrets sitting in local transcripts
  ...
  * Stripe live secret key   sk_…dc  32 chars  seen 8x
      read from api/.env
      in         /Users/you/Desktop/app
```

その後、`ranwhat clean` が見つかったシークレットを順に案内します。
プレーンなトランスクリプトファイル内のものはマスクでき、ローテーション
すべきものを確認し、各プロバイダのページを開いてローテーションできます。
Cursor のようにデータベースを保持するエージェントについては読み取りのみで、
そこでシークレットを削除する方法を教えてくれます。マスクはキーが二度目に
漏れるのを防ぎますが、既に漏れたものを取り消すことはできないので、
ローテーションしてください。

Claude Code に高リスクなコマンドの実行前に確認させたい場合は、オプトインの
フックがあります：`ranwhat hook install`。

`watch` が検出した内容の記録を、後から変更されたかどうか分かる形で残すには、
`ranwhat ledger record` があなたのマシン上のハッシュチェーンに追記し、
`ranwhat ledger verify` が整合しなくなった最初の行を示します。

## 無料版と有料版

あなたのマシン上で動作するものはすべて無料で、今後も無料のままです。
Plus は組織あたり月額 €12 で、サーバーが必要な機能向けです：すべての
マシンと CI ランナーの検出結果を1か所に集約（`ranwhat push`）、アカウントへの
CI トークンとチームメイトの追加、各トークンスコープで許可される内容を
最新に保ったカタログ。詳しくは [pricing](https://ranwhat.com/pricing) を
参照してください。

## さらに詳しく

- [ranwhat.com](https://ranwhat.com): ドキュメントとガイド
- [Commands](https://ranwhat.com/commands): すべてのコマンドとフラグ
- [GitHub Action](https://github.com/MatijaMiki/ranwhat/blob/main/docs/reference.md#in-ci-the-github-action):
  エージェントが実行されたステップの後に CI で `ranwhat check` を実行します。
  検出結果でジョブを失敗させ、SARIF は既定でコードスキャンへアップロードします
- [Full reference](https://github.com/MatijaMiki/ranwhat/blob/main/docs/reference.md):
  各エージェントが履歴を保持する場所、ルール、ignore ファイル、Claude Code
  プラグイン、オンラインに送信される内容の正確な内訳
- [Issues](https://github.com/MatijaMiki/ranwhat/issues)

MIT ライセンス。Built by cenner.
