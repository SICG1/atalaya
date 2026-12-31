# Atalaya

[English](README.md) | [Español](README.es.md) | [Português](README.pt.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Italiano](README.it.md) | [Русский](README.ru.md) | [中文](README.zh.md) | **日本語** | [한국어](README.ko.md)

Atalaya は Web サーバーのログを読み、ARTEX、HexStrike、sqlmap、Nuclei などの攻撃ツールを見分け、nftables で遮断できます。依存関係のない小さな Python プログラムです。すべての判定に理由が示されます。

## 手元のログで試す

Python 3.11 以降が必要です。このコマンドは読み取るだけです。nginx と Apache の標準である *combined* 形式に対応し、`.gz` ファイルも読めます。

```bash
git clone https://github.com/SICG1/atalaya
cd atalaya
python3 -m atalaya scan /var/log/nginx/access.log
```

## 言語を選ぶ

Atalaya はシステムの言語を使います。別の言語にするには、`es` を希望のコードに置き換えてください：`de`、`en`、`es`、`fr`、`it`、`ja`、`ko`、`pt`、`ru`、`zh`。

```bash
python3 -m atalaya --lang es scan /var/log/nginx/access.log
export ATALAYA_LANG=es
```

## ログをリアルタイムで監視する

観察するだけです。数日間このまま動かし、何が遮断対象になったかを確認してください。

```bash
python3 -m atalaya watch /var/log/nginx/access.log
```

## パネルを開く

最初のコマンドは、アクセスキー付きのアドレスを表示します。ブラウザーで開いてください。2 番目のコマンドを使うと、サーバーのパネルを自分のコンピューターから開けます。分析担当、調査担当、責任者、管理者それぞれの画面があります。

```bash
python3 -m atalaya panel /var/log/nginx/access.log
ssh -L 8460:127.0.0.1:8460 you@your-server
```

## 遮断する

自分のアドレスを `allow.txt` に 1 行ずつ書きます（オフィス、監視システム、許可された診断担当者）。その後、Linux で root として実行します：

```bash
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block
python3 -m atalaya blocked
python3 -m atalaya unblock 203.0.113.9
python3 -m atalaya unblock --all
```

## レポート、通知、nginx での遮断

`--html` はブラウザー用のレポートを作成します。`--known` は攻撃者のリスト（1 行に 1 アドレス）を読み込みます。`--notify` は遮断ごとにチャットへ通知します。`--nginx` は nginx の中で遮断し、nginx が実際のアドレスを知っていればプロキシの背後でも機能します。

```bash
python3 -m atalaya scan /var/log/nginx/access.log --html report.html
python3 -m atalaya watch /var/log/nginx/access.log --known attackers.txt --notify https://chat.example.org/hook
python3 -m atalaya watch /var/log/nginx/access.log --allow allow.txt --block --nginx /etc/nginx/conf.d/atalaya.conf
```

## サーバーも見張る

```bash
python3 -m atalaya panel /var/log/nginx/access.log /var/log/auth.log --files /etc --files /var/www --programs
python3 -m atalaya panel journal: ssh://web1/var/log/nginx/access.log ssh://web2/journal:
python3 -m atalaya programs
```

- **ログイン。** `/var/log/auth.log` を指定します。そのファイルがなければ `journal:` を使います。10 分間に 8 回、または 1 日に 20 回パスワードを間違えると、22 番ポートも含めて遮断します。何度も失敗した後に誰かが入った場合は必ず知らせます。先に自分のアドレスを許可ファイルに書いてください。
- **アカウントとファイル。** 新しいアカウントと管理者を知らせます。`--files` はフォルダーを毎分確認します。
- **プログラム。** `--programs` は既知の欠陥を 1 日 1 回調べます。Debian と Ubuntu で動作し、プログラム名とバージョンを osv.dev に送ります。
- **ほかのサーバー。** `ssh://サーバー/パス` は SSH でログを読みます。相手側には何もインストールしません。見張るだけで、遮断はしません。

## 遮断する条件

1. ツールが名乗るか、名前の中に攻撃を隠している。
2. 10 分以内に、別々のリクエストで 2 種類の異なる兆候が現れ、その 1 つが攻撃である。
3. 秘密情報、複数製品の管理画面、存在しない多数のページを探している。
4. ブラウザーではないツールが、1 分間に、存在しない異なるページを 20 件、リンクを経由せずに要求する。
5. ブラウザーではないツールが、ログインページで 1 分間に 30 回失敗する。

## 比較

| | 遮断した攻撃ツール | 遮断した ARTEX のセッション | 通常の通信で遮断したアドレス |
|---|---|---|---|
| **Atalaya** | **8 / 8** | **16 / 19** | **0** |
| CrowdSec 1.8.3 | 7 / 8 | 16 / 19 | 5 |
| nginx Ultimate Bad Bot Blocker | 3 / 8 | 11 / 19 | 66 |
| Fail2ban 1.1.1 | 2 / 8 | 4 / 19 | 2 |

同じログと、各プログラムに付属するルールで 2026 年 12 月 31 日に測定しました。ほかの 12 プロジェクトとの比較表は[英語版ガイド](README.md#how-it-compares)にあります。

## 限界

遮断は 1 時間続き、繰り返すたびに最長 1 日まで延びます。上限は 1 時間に 20 件です。プロキシや CDN の背後では `--nginx` で遮断してください。Atalaya はリクエストの中身を見られず、忍耐強い攻撃者は通り抜ける可能性があります。これは追加の防御層であり、更新の代わりにはなりません。詳しくは[英語版ガイド](README.md)をご覧ください。

自分のサーバー、または保護を許可されたサーバーで使ってください。[MIT ライセンス](LICENSE)。翻訳の修正を歓迎します：[CONTRIBUTING.md](CONTRIBUTING.md)。
