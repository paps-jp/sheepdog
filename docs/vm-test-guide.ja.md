# 仮想マシンでの確認の手引き

リリースの前に、仮想マシン (VM) の中で 3 つのことを確かめる。順番はこのとおり。

1. **エージェントの切り離し** ([scripts/vm-isolate-test.ps1](../scripts/vm-isolate-test.ps1)) — 本物の Windows の通信フィルタで、切り離しと解除が設計どおりに動くか
2. **ドライバ 1.1.0.0** ([driver/vm-isolation-test.ps1](../driver/vm-isolation-test.ps1)) — 見張りと強制終了だけにした版が、読み込めて、決めたとおりに答えるか
3. **エージェントとドライバ 1.1.0.0 を一緒に** ([scripts/vm-together.ps1](../scripts/vm-together.ps1)) — 利用団体の PC と同じ道で入れて、見守り・検知・強制終了が組み合わせで動くか

1 回目のエージェントは配布物のドライバと動き、2 回目はドライバだけを確かめる。新しいドライバとエージェントを
組にして動かすのは 3 回目だけなので、ドライバを Microsoft へ出す前に 3 回目まで済ませる。

どれも、開発に使っている PC では実行しない (スクリプトも、仮想マシンでない PC では実行を断る)。

## 1. 用意

### 仮想マシン

- Windows 11 (x64)。Proxmox (QEMU/KVM) でも Hyper-V でもよい
- 仮想マシンには **コンソールの画面** (Proxmox のコンソール、Hyper-V の接続) から入る。リモートデスクトップで入ると、切り離した瞬間に切れる
- インターネットに出られること (「切り離し中は届かない相手」が `www.microsoft.com:443` のため)
- 管理サーバ (下の開発サーバ) に届くこと。**管理サーバは仮想マシンの外に置く** (中に置くと、ループバックで届いてしまい確認にならない)
- sheepdog を入れる前の状態で、チェックポイント (スナップショット) を 1 つ作る。名前は「clean」としておく
- 2 回目と 3 回目 (新しいドライバ) だけ: **セキュア ブートを切る**。未署名のドライバを読み込むための `bcdedit /set testsigning on` は、セキュア ブートが有効だと通らない

### 持ち込む一式

開発用の PC で作る (PC の設定は変えない。ドライバは読み込まない)。3 回目の分のドライバには、その場で作った
使い捨ての証明書でテスト用の署名を付ける。証明書は鍵ごとすぐ消し、開発用の PC の信頼の設定には入れない。

```powershell
.\scripts\make-vm-kit.ps1
```

`dist\vm-kit\` と `dist\vm-kit.zip` ができる。zip を仮想マシンへ運び、`C:\vm-kit` に展開する。

| 場所 | 中身 |
|---|---|
| `1-agent\` | 確認用の配布物 (署名なし、サーバのアドレスなし)、`setup-vm.cmd`、`vm-isolate-test.ps1`、`vm-isolate-ipv6-test.ps1` |
| `2-driver\` | `sheepdog-sensor.sys` (1.1.0.0、x64、署名なし)、`vm-isolation-test.ps1` |
| `3-together\` | ドライバを 1.1.0.0 (テスト用の署名) に差し替えた配布物、その証明書 `sheepdog-vm-test.cer`、`setup-vm.cmd`、`vm-together.ps1`、`verify-install.ps1` |
| `手順.txt` | この文書 |

### 管理サーバ (開発サーバ) を、仮想マシンから届くようにする

開発サーバは、既定ではその PC の中からしか届かない。仮想マシンから届くようにして起動する (開発用の PC で)。

```powershell
$env:SHEEPDOG_DEV_HOST = '0.0.0.0'; python .\server\dev_server.py
```

Windows のファイアウォールが 8099 番を通すように、**管理者の PowerShell で** 規則を 1 つ足す。`<仮想マシンのアドレス>` は、
仮想マシンの中の `ipconfig` に出る IPv4 アドレス。確認が終わったら消す。

```powershell
New-NetFirewallRule -DisplayName 'sheepdog dev server (VM test)' -Direction Inbound -Protocol TCP -LocalPort 8099 -Action Allow -RemoteAddress <仮想マシンのアドレス>
```

```powershell
Remove-NetFirewallRule -DisplayName 'sheepdog dev server (VM test)'
```

仮想マシンから見た管理サーバのアドレス (`<サーバ>`) は、置き場所で変わる。

- **同じ PC の Hyper-V (Default Switch)**: 仮想マシンの中の `ipconfig` に出る「デフォルト ゲートウェイ」が、その PC。
  この番号は PC を再起動すると変わるので、1 回目が終わるまで PC を再起動しない (仮想マシンの再起動はかまわない)
- **Proxmox など別のホスト**: 開発用の PC の LAN のアドレス。仮想マシンのネットワークから届くことが前提

仮想マシンの中で、届くことを先に確かめる。`TcpTestSucceeded : True` なら届いている。

```powershell
Test-NetConnection <サーバ> -Port 8099
```

開発サーバは暗号化なし (http) で、同じネットワークの誰からでも管理画面に届く。確認が終わったら止め、規則も消す。

## 2. 1 回目: エージェントの切り離し

1. 開発用の PC のブラウザで `http://127.0.0.1:8099` を開き、**パソコン** のページで登録コードを発行する
2. 仮想マシンで、導入する。「変更を加えることを許可しますか?」の発行元は「不明」と出る (署名なしの確認用のため)

   ```powershell
   C:\vm-kit\1-agent\setup-vm.cmd http://<サーバ>:8099
   ```

3. 登録コードを入れて、最後まで進める。管理画面の **パソコン** に、仮想マシンが出ることを確かめる
4. **管理者の PowerShell** を開き、1 行ずつ流す。各行の `[OK]` / `[NG]` を見てから次へ進む

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; cd C:\vm-kit\1-agent
   ```

| 順 | 実行するもの | 確かめること |
|---|---|---|
| 1 | `.\vm-isolate-test.ps1 -Phase Check` | 前提、記録のキーの権限 |
| 2 | `.\vm-isolate-test.ps1 -Phase Isolate` | 切り離せる。管理サーバには届き、外には届かない |
| 3 | `.\vm-isolate-test.ps1 -Phase Dhcp` | 切り離し中もアドレスを取り直せる (IPv6 の行は目で見る) |
| 4 | `.\vm-isolate-test.ps1 -Phase ServiceRestart` | サービスを止めると開き、起こすと閉じる |
| 5 | `.\vm-isolate-test.ps1 -Phase Crash` | サービスが落ちると開き、自動で起き直ると閉じる (約 1 分待つ) |
| 6 | `Restart-Computer` | 再起動のあと、4 の 1 行 (`Set-ExecutionPolicy …; cd …`) をもう一度 |
| 7 | `.\vm-isolate-test.ps1 -Phase AfterReboot` | 再起動しても切り離されている |
| 8 | `.\vm-isolate-test.ps1 -Phase Release` | 解除できる |
| 9 | (手作業、下) | 管理画面から切り離し、管理画面から解除できる |
| 10 | `.\vm-isolate-test.ps1 -Phase OnWithoutService` | サービスが止まっているときの `isolate on` は断る |
| 11 | `.\vm-isolate-test.ps1 -Phase OffWithoutService` | サービスが止まっているときの `isolate off` は記録を消す |
| 12 | `.\vm-isolate-test.ps1 -Phase UninstallIsolated` | 切り離したまま取り外すと通信が戻る (sheepdog が消える) |

**9 の手作業** (スクリプトには無い。管理画面の案内が実際に成り立つかを見る):

1. 管理画面の **パソコン** から仮想マシンのページを開き、「ネットワークから切り離す」を押して進める
2. 1〜2 分のうちに、仮想マシンの画面に「ネットワークから切り離しました」と出て、管理画面のそのページが「切り離し中です」になる
3. 仮想マシンのブラウザで外のページが開けないこと、管理画面のページは「切り離し中」のまま数分たっても変わらないことを見る
4. 管理画面で「切り離しを解除する」を押す。1〜2 分のうちに、仮想マシンから外のページが開け、管理画面の表示が元に戻る

見たとおりを、時刻と一緒に書き留める (何分かかったか、表示が違っていた所)。

### IPv6 での切り離し (Hyper-V のホストの上に、内輪の IPv6 のネットワークを作って)

1 回目の 12 行は IPv4 が中心で、IPv6 の行は「目で見る」だった。IPv6 が来ていない場所でも確かめられるように、
ホストと仮想マシンの間だけの IPv6 のネットワークを作る ([scripts/vm-ipv6-host.ps1](../scripts/vm-ipv6-host.ps1))。

1. **ホスト (開発用の PC) で、管理者の PowerShell から、人が実行する** (ホストのネットワークとファイアウォールの設定を変える。
   触るのは Hyper-V の仮想スイッチのアダプタだけ):
   `.\scripts\vm-ipv6-host.ps1 -Phase Up`。最後の 3 行が `[OK]` なら用意ができている。
   仮想スイッチのアダプタに `fd5d:5d5d:0:1::1` (管理サーバとして使う) と `::9` (届かないべき相手として使う) を付け、
   ルータ広告を出し、2 つのアドレスの 8099 番を開発サーバ (127.0.0.1:8099) へ渡す
2. 仮想マシンで、管理サーバを IPv6 のアドレスで登録する:
   `sheepdog.exe setup --quiet --allow-http --server http://[fd5d:5d5d:0:1::1]:8099 --token <登録コード>`
3. 仮想マシンの管理者の PowerShell で (`1-agent\` で):
   `.\vm-isolate-ipv6-test.ps1 -Server6 '[fd5d:5d5d:0:1::1]:8099' -Control6 '[fd5d:5d5d:0:1::9]:8099'`
4. 終わったら、ホストで `.\scripts\vm-ipv6-host.ps1 -Phase Down` (portproxy とファイアウォールの規則は、PC を再起動しても残る)

確かめること: 切り離す前は両方に IPv6 で届く。切り離すと、ほかの相手には届かず (前からの接続も止まる)、管理サーバには届き、
エージェントの連絡も続く。近隣の覚えを消しても届く (近隣探索が通る)。アダプタを入れ直してもルータ広告でアドレスを
取り直せて、切り離しは保たれる。解くと元に戻り、フィルタが残らない。

## 3. 2 回目: ドライバ 1.1.0.0

1. チェックポイント「clean」に戻す (sheepdog とドライバが無い状態にする)
2. 仮想マシンのセキュア ブートを切る。管理者の PowerShell で次を実行し、再起動する

   ```powershell
   bcdedit /set testsigning on
   ```

3. 管理者の PowerShell で、1 行ずつ流す。署名は、スクリプトがテスト用の証明書を作って付ける

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; cd C:\vm-kit\2-driver
   ```

| 順 | 実行するもの | 確かめること |
|---|---|---|
| 1 | `.\vm-isolation-test.ps1 -Phase Install` | 読み込める (青い画面にならない)。版 1.1.0.0 / ABI 3 と答える |
| 2 | `.\vm-isolation-test.ps1 -Phase Info` | 版、メモリ整合性の状態 |
| 3 | `.\vm-isolation-test.ps1 -Phase Acl` | 管理者でないプロセスはデバイスを開けない |
| 4 | `.\vm-isolation-test.ps1 -Phase Events` | 7 種類のイベントが届く。親を偽った起動でも、実際に起こした側が分かる |
| 5 | `.\vm-isolation-test.ps1 -Phase Config` | 設定の命令 |
| 5b | `.\vm-isolation-test.ps1 -Phase Image` | モジュール (DLL、ドライバ) の読み込み。頼むまで届かない。頼むと届く。ドライバだけに絞れる |
| 6 | `.\vm-isolation-test.ps1 -Phase Kill` | 強制終了と、断るべき相手 |
| 7 | `.\vm-isolation-test.ps1 -Phase Kill -TryCritical` | csrss を断る。**断れなければ青い画面になるので、直前にチェックポイントを作る** |
| 8 | `.\vm-isolation-test.ps1 -Phase Legacy` | 古い切り離しの命令を断り、外に届くまま |
| 9 | `.\vm-isolation-test.ps1 -Phase StaleRecord` | 前の版の記録が残っていても切り離さない |
| 10 | `.\vm-isolation-test.ps1 -Phase Unload` | 止めて、もう一度起動できる |
| 11 | `.\vm-isolation-test.ps1 -Phase Config` | 起こし直すと、設定が既定に戻っている |
| 12 | `.\vm-isolation-test.ps1 -Phase Uninstall` | 何も残さず取り外せる |

提出の前に、同じ行 (`Image` を入れて 13 行) をもう 2 周する:
メモリ整合性 (HVCI) を有効にして 1 周、Driver Verifier を有効にして 1 周。ARM64 は、ARM64 の Windows が要る。

## 4. 3 回目: エージェントとドライバ 1.1.0.0 を一緒に

利用団体の PC では、setup が Windows の道具 (pnputil) でドライバを入れ、エージェントのサービスがドライバから
イベントを受け取る。3 回目は、その道を新しいドライバで通す。配布物のドライバはテスト用の署名なので、
テスト署名モードの仮想マシンでだけ入る。

1. 2 回目の 12 (`-Phase Uninstall`) まで済ませて **再起動** する (または、チェックポイント「clean」に戻し、
   セキュア ブートを切って `bcdedit /set testsigning on` のあと再起動する)
2. 開発用の PC の管理画面で、登録コードを 1 つ発行する (通し検証と、そのあとの入れ直しの両方に使える)
3. 管理者の PowerShell で、1 行ずつ流す

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; cd C:\vm-kit\3-together
   ```

| 順 | 実行するもの | 確かめること |
|---|---|---|
| 1 | `.\vm-together.ps1 -Phase Trust` | テスト用の証明書を、この仮想マシンに信頼させる。配布物のドライバの署名が有効になる |
| 2 | `.\vm-together.ps1 -Phase Verify -Server http://<サーバ>:8099 -Token <登録コード>` | 通し検証 (導入 → 確認 → 入れ直し → 取り外し)。まとめに「通し検証は通りました。」と出る |
| 3 | `Restart-Computer` | 再起動のあと、3 の 1 行 (`Set-ExecutionPolicy …; cd …`) をもう一度 |
| 4 | `.\setup-vm.cmd http://<サーバ>:8099` | 窓から入れて、同じ登録コードで登録する。時計の横に盾が出る |
| 5 | `.\vm-together.ps1 -Phase Check` | 見守りの方式が kernel、ドライバの版、検知が 1 つ起きる、`sheepdog.exe kill` での強制終了、保護されたプロセスを断る |
| 6 | (手作業、下) | 管理画面に検知が届く。管理画面から、プログラムを止められる・断られる |

2 の通し検証は、ドライバがテスト用の署名であることを WARN に出す (それは正しい)。NG が出たら、
`3-together\verify-install-<日時>.log` を読む。「pnputil」の行が失敗なら、カタログの作りかテスト用の証明書が
Windows に受け取られていない (この組み合わせは、仮想マシンで流すまで確かめられていない)。その行ごと記録に残す。
取り外しのあとに「再起動で消える」の WARN が出たら、それも書き留める (1.1.0.0 は、再起動なしで外れる作りのため)。

**6 の手作業**:

1. 管理画面の **お知らせ** に、5 で起こした検知 (「中身を隠した命令が、見えない窓で実行されました」) が届いている
2. 管理画面の **パソコン** の一覧で、仮想マシンの「見守りの方式」が「標準」になっている
   (登録のたびに一覧の行が増える。いちばん新しい行で見る)
3. 仮想マシンで `Start-Process ping -ArgumentList '-n 300 127.0.0.1' -PassThru` を実行し、出た `Id` の数字を、
   管理画面の仮想マシンのページの「プログラムを止める」に入れる。1〜2 分のうちに ping が終わり、
   「この画面から出した指示」の結果が「実行しました」になる (5 の強制終了はドライバを直接呼ぶ道で、
   サービスを通る道を通すのは、この手作業だけ)
4. 5 の記録に出た保護されたプロセスの番号 (Microsoft Defender のサービスなど) を、同じ欄に入れる。
   結果が「できませんでした (Windows が守っているプログラムか、Windows に欠かせないプログラムなので、止められません)」
   になり、そのプロセスは動いたままである

見たとおりを、時刻と一緒に書き留める。

## 5. 終わったら

- スクリプトと同じフォルダに記録ができる: `1-agent\vm-isolate-test.log`、`2-driver\vm-isolation-test.log`、
  `3-together\vm-together.log`、`3-together\verify-install-<日時>.log`。
  これらと、手作業の書き留めを、開発用の PC に戻す
- 開発サーバを止め、ファイアウォールの規則を消す

## 6. 困ったとき

| 起きたこと | すること |
|---|---|
| 切り離したまま、スクリプトが途中で止まった | 管理者の PowerShell で `& 'C:\Program Files\sheepdog\sheepdog.exe' isolate off` |
| それでも通信が戻らない | `sc.exe stop sheepdog` (サービスが止まれば、フィルタは Windows が外す)。そのうえで、止まった行と画面の文を記録に残す |
| 青い画面になった、起動しなくなった | チェックポイントに戻す。どの行で起きたかと、青い画面の停止コードを書き留める |
| `このシステムではスクリプトの実行が無効` | その窓で `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` をもう一度 |
| setup が「サーバのアドレスが安全な形ではありません」 | `setup.cmd` ではなく `setup-vm.cmd http://<サーバ>:8099` で起こす |
| 3 回目の `-Phase Trust` で「署名が、この証明書で有効」が NG | 仮想マシンの時計が合っているか (古いチェックポイントに戻した直後は遅れていることがある。証明書は作った時刻から有効)。一式を作ってから 60 日たっていたら、開発用の PC で作り直す |
| 3 回目の通し検証が、A 段の「この PC に前の sheepdog が残っていない」で止まる | 2 回目のドライバが残っている。`2-driver` で `-Phase Uninstall` → 再起動してから、やり直す |
| setup が登録で止まる | 仮想マシンから `Test-NetConnection <サーバ> -Port 8099`。届かなければ、開発サーバの起動のしかたとファイアウォールの規則を見直す |

## 7. 次に流す人のための覚え書き

**仮想マシンを再起動するときの注意**: ホストの `Restart-VM` は、電源を切って入れ直す強制リセット。直前に仮想マシンの中で
変えた設定 (Driver Verifier の設定など) が、ディスクに書かれる前に消えることがある。
`Stop-VM -Name <名前> -Force` (正規の手順での終了) → `Start-VM` を使う。

- Hyper-V なら、PowerShell Direct (`New-PSSession -VMName <名前> -Credential …`) で、ホストから仮想マシンの中のスクリプトを流せる。
  ネットワークを使わないので、切り離している間も切れない。ファイルは `Copy-Item -ToSession / -FromSession` で行き来できる
- PowerShell Direct の窓にはデスクトップが無いので、通し検証のトレイとローカル画面の項目だけは NG になる。
  そこも見るには、仮想マシンにログインしたまま、その利用者の画面で動く 1 回きりのタスクにする
  (`schtasks /create /tn <名前> /tr <cmd> /sc once /st 23:59 /ru <利用者> /it /rl highest`、`schtasks /run`、終わったら `/delete`)
- チェックポイントに戻さなくても、各回の最後の取り外しのあとに「何も残っていない」ことを確かめれば、続けて次の回へ進める
- 2 回目の `Install` が `Import-Certificate … TrustedPublisher` の Access is denied で止まることがある
  (その仮想マシンに置き場のキーが無かった)。もう一度流すと先へ進む
- `setup --quiet` を http の開発サーバへ向けるときは `--allow-http` が要る (無いと終了コード 14)
- メモリ整合性は、Hyper-V の第 2 世代の仮想マシンなら、セキュア ブートなし・テスト署名モードのままでも動く。
  `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard` の `EnableVirtualizationBasedSecurity` = 1 と、
  その下の `Scenarios\HypervisorEnforcedCodeIntegrity` の `Enabled` = 1 を書いて再起動する。動いているかは
  `Win32_DeviceGuard` の `SecurityServicesRunning` に 2 があるかで見る (2 回目の `-Phase Info` にも出る)
- Driver Verifier は `verifier /flags 0x020209BB /driver sheepdog-sensor.sys` のあと再起動。外すのは `verifier /reset` のあと再起動。
  先にチェックポイントを作る (見つかると青い画面になるので)。終わったら `verifier /query` で読み込みと取り外しの回数を見る

## 8. ARM64 の Windows で確かめる (Azure の ARM64 の仮想マシン)

x64 の PC の Hyper-V では ARM64 の Windows は動かない。ARM64 の CPU の上で動く仮想マシン (Azure の Dps 系) を数時間借りて確かめる。
持ち込むのは [scripts/make-arm64-kit.ps1](../scripts/make-arm64-kit.ps1) が作る `dist\arm64-kit.zip`、中で流すのは
[scripts/arm64-check.ps1](../scripts/arm64-check.ps1) (一式の `1-prepare.cmd` と `2-run.cmd` が呼ぶ)。

### 仮想マシンを作る (Azure のポータル)

| 項目 | 選ぶもの |
|---|---|
| リソース グループ | 新しく作る (例: `sheepdog-arm64-test`)。終わったら、これごと消す |
| セキュリティの種類 | **Standard** (「トラステッド起動」にすると、セキュア ブートのためにテスト署名モードにできない) |
| イメージ | 「すべてのイメージを表示」→ Windows で検索 → イメージの種類を **Arm64** に絞る → Windows 11 の Arm64 のもの |
| サイズ | Dps 系 (例: D4ps_v5 / D4ps_v6 = 4 vCPU・16 GB。D2ps でも動く) |
| 受信ポート | RDP (3389)。作ったあと、ネットワークの設定で、接続元を自分の IP アドレスだけにする |
| ライセンス | Windows 11 を Azure で使える契約があることの確認のチェック (内容を読んで、当てはまるかを自分で確かめる) |

**ライセンスの条件**: Windows 11 を Azure の仮想マシンで動かすには、Windows Enterprise E3/E5 などのユーザー単位のライセンスか、
Visual Studio サブスクリプションの開発・テスト用の権利が要る。作る前に、Microsoft の最新の条件を確かめる。
コマンドで作るなら、トラステッド起動のままセキュア ブートだけ外す (`--enable-secure-boot false`) こともできる。

新しい契約では Dps 系の割り当てが 0 で作れないことがある (別のリージョンにするか、割り当てを申請する)。

### 流す

1. リモート デスクトップで入り、`dist\arm64-kit.zip` を写して `C:\arm64-kit` に展開する
2. `1-prepare.cmd` を右クリック →「管理者として実行」(テスト署名モードにする) → 再起動
3. `2-run.cmd` を「管理者として実行」(10 分ほど)。確かめるのは: ドライバだけの 12 行と止める・起こすのくり返し 10 回、
   pnputil と INF でドライバを入れて x64 のエージェント (エミュレーションで動く) と一緒に動かしたときの検知・強制終了・保護されたプロセスを断ること、片付け
4. `arm64-result.txt` と `arm64-logs.zip` を開発用の PC に持ち帰る
5. (任意) `3-verifier-on.cmd` → 再起動 → `2-run.cmd` → `4-verifier-off.cmd`
6. Azure のポータルで、リソース グループごと消す (消すまで料金がかかる)

確かめられないもの: 管理サーバへの登録を含む導入 (setup) の通し。この仮想マシンから届く管理サーバが無いため。

同じ形の x64 用の一式 (`make-arm64-kit.ps1 -Arch amd64`) で、スクリプト自体の予行ができる。
