# veil-blackhole

## The Silent Observer — Pure-Rust macOS `/dev/bpf*` Read-Only DNS Observer & Anomaly Detector

本リポジトリは、macOSのカーネルインターフェース（`/dev/bpf*`）を直接開き、自身の平文DNSトラフィックを観測・異常検知する「Pure Rust 読み取り専用の生BPFスニッファ」です。`libpcap` に依存せず読み取り専用の FD を開き、必要な初期化を終えたら特権を降格します。

Veil 多層防御スタックの **L2（データリンク／ローカル DNS 観測層）** としてアーカイブから復帰し、以下の Pure Rust 異常検知機能（ゼロ Python）を備えます。

- `--detect-anomalies`: `replay` / `capture` 双方で、高エントロピラベル／長ラベル（ハイフン分割回避対策含む）・長 FQDN・多ラベル（正規 IPv4/IPv6 PTR のみ除外）・16 進/Base32/8 進疑いによる DNS トンネリング兆候および既定の DoH/DoT バイパス（ポート 853/443・既知リゾルバ IP/ドメイン・TLS ClientHello SNI）を読み取り専用で検知
- `--allowed-resolver <IP>` / `--allowed-doh-domain <DOMAIN>` / `--no-doh-dot`: 許可リゾルバ以外の未許可 DNS 宛先を検知（IPv4-mapped IPv6 正規化対応、`--format dns` では Fail-Closed 拒否）。`--allowed-doh-domain` で許可する DoH/DoT ドメインを個別除外でき、`--no-doh-dot` で DoH/DoT 検知を無効化可能
- `--stateful`（`--window-secs <SECS>`, `--max-domains <N>`, `--max-sources <N>`, `--max-response-bytes <BYTES>`, `--nxdomain-threshold <COUNT>`）: 有界メモリ O(1) LRU スライディング時間窓により、低アルファベット・短ラベル分割トンネルや超低速周期ビーコンに加え、クライアント IP 単位（`--max-sources` 上限）の NXDOMAIN ストーム（`--nxdomain-threshold`）および過大 DNS 応答（`--max-response-bytes`）を検知
- `--format feed`: `replay` で UTF-8 構造化観測フィード（`query` / `flow` / `response` イベント）を再生し、DoH/DoT フローや DNS 応答異常をオフライン評価
- `--alert-format text|ndjson` / `--alert-uds <SOCKET_PATH>`: 既定でドメイン/IP を秘匿（ハッシュ化）した構造化 NDJSON アラート出力と、所有者検証済みローカル Unix Domain Socket（`veil-proxy --l2-alert-uds` 等）への非ブロッキング転送
- `--version` / `-V`: バージョンと Git コミット SHA の表示

**設計上の境界：** 観測対象は対応範囲内の平文 DNS です。暗号化通信の復号、全通信の完全捕捉、パケット送信・遮断は行いません。macOS の BPF と Linux の eBPF は別の仕組みです。

## 保管する実装

macOSで自身の平文DNS問い合わせを観測するための、Phase 1の研究実装です。人工パケットの再生CLIと、読み取り専用のLiveバックエンドを提供します。

[Phase 1の設計書](docs/PHASE1_DESIGN.md)では、BPFの読み取り専用open、取得対象、デコードの境界、権限、停止、表示とプライバシーを定義しています。送信・応答合成・遮断機能は実装対象に含めません。

Liveバックエンドは実装済みです。IPv4版では利用者の実機出力で初期化・権限確認の通過、時間満了、Ctrl-C停止を確認しました。IPv6追加とBPF header修正後の版でも、利用者の実機出力で実DNSのread・デコードと時間満了を確認しました。確認範囲と残る制約は検証記録を参照してください。送信、OSのDNS・経路変更、常駐、TUIは実装していません。rootでLiveを起動した場合は、初期化後に検証した非rootユーザーへ権限を降格します。

読み取り専用であることは無故障の保証ではありません。取得できないDNS経路、OSやドライバーの不具合、資源消費、表示される通信情報の扱いを設計・検証に含めます。

[DNSフィルタリング方式の比較案](docs/DESIGN.md)は、将来別途判断する参考資料です。Phase 1の実装指示や、Network Extensionへの移行承認として扱いません。

## ビルドとオフライン再生

miseからRustの固定版と開発コマンドを利用できます。`rust-toolchain.toml`を設定元とし、mise側に版を重複定義しません。

```sh
mise trust
mise install
mise run check
mise run learn:ipv4
```

`mise tasks`でコマンド一覧を表示します。[コマンドで遊ぶ学習ガイド](docs/LEARNING.md)には、IPv4/IPv6の比較、異常入力、人工パケットの変更、短時間の実機観察をまとめています。make、macOS SDK/C compilerはホスト環境を使います。`sudo mise`や`sudo cargo`は使わず、Live取得に必要な権限だけを完成済みバイナリに渡します。

検証した環境はApple silicon、macOS 27.0.1、Rust 1.98.1です。Rustの数値versionを`rust-toolchain.toml`、依存を`Cargo.lock`で固定しています。一般ユーザーで実行してください。

```sh
cargo build --locked
cargo run --locked -- replay --fixture tests/fixtures/query-a.hex
```

既定では名前とIPを表示せず、解析件数だけを表示します。人工fixtureの詳細を見る場合は、次のオプションを指定します。

```sh
cargo run --locked -- replay --fixture tests/fixtures/query-a.hex --show-names --show-endpoints
cargo run --locked -- replay --fixture tests/fixtures/dns-query-a.hex --format dns --show-names
cargo run --locked -- replay --fixture tests/fixtures/bpf-two-records.hex --format bpf-darwin
```

入力は最大1 MiBのASCII hexの通常ファイルです。pcap/pcapngの直接読み込みは提供しません。Ethernetと人工BPF形式はDLT_EN10MB、タグなしIPv4/IPv6（オフラインではpadding-onlyのHop-by-Hop／Destination Optionsに対応）、非断片化UDP、宛先53番のqueryだけが対象です。DNSだけの形式ではL2/L3/L4の条件を検証しません。

macOS／Linuxではopen時に最終パス要素のsymlinkを拒否し、通常ファイルの事前確認後にFIFOへ差し替えられてもwriter待ちを避け、開いたFDの種類を再確認します。親ディレクトリのsymlink、通常ファイル同士の差し替え・内容変更、deviceへの差し替えによるopen自体の副作用まで防ぐsandboxではありません。

出力の`checksum=unverified direction=unverified`は、checksum、送信方向、自端末由来をこの再生で確認していないことを表します。ファイルの内容が実通信を観測した証拠になるわけではありません。明示表示した名前やIPは標準出力に出るため、リダイレクト先やterminal記録にも残り得ます。

再生の終了コードは、0=完了（対象外packetを含む）、2=引数・読込み・解析不正または切詰めrecordです。`unsupported`、`malformed`、`truncated`を個別に集計します。

## オフラインのチェックサム検証

```sh
mise run learn:checksum
cargo run --locked -- replay --fixture tests/fixtures/query-a.hex --verify-checksums
```

`--verify-checksums`はEthernetとbpf-darwinの再生だけで使用できます。IPv4 header（optionsを含む）とUDPの疑似header・payloadを検証し、不正ならmalformedとして終了コード2を返します。IPv4のUDP値0は`udp=omitted`、IPv6のUDP値0は不正です。IPv6にはIP header checksumがなく`ipv4_header=not-applicable`と表示します。成功した各queryに検証結果を表示しますが、送信方向・出所・内容の真正性は証明しません。

IPv4のLSRR／SSRR（ソースルート）optionは、UDP疑似headerの最終宛先を扱わないため、検証時にunsupportedとして拒否します。通常のoptionはEOL・NOP・TLV長の境界を確認します。

DNS単体では必要なIP/UDP headerがないため、このオプションを拒否します。既定の再生とLiveは引き続きchecksum未検証です。取得時点で送信オフロードによりchecksumが未完成の場合があるので、実通信由来のファイルの検証失敗を、そのまま回線上の不正と判断しません。

根拠は[UDPの定義](https://www.rfc-editor.org/rfc/rfc768.html)、[IPv6の疑似headerとUDP checksum](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)です。対応外のトンネル等の例外は実装対象に含めません。

[オフラインIPv6拡張ヘッダーの範囲と検証](docs/IPV6_EXTENSIONS.md)を参照。`mise run learn:ipv6-options`で人工入力を再生できます。Liveの取得範囲は直接UDPのままです。

## Liveバックエンドの現在地

`capture --interface NAME --duration SECONDS`を実装しました。interfaceは必須、時間は1〜3600秒です。既定は件数のみで、名前・IPは`--show-names`と`--show-endpoints`で明示表示します。取得対象は、指定interfaceの自端末IPv4/IPv6送信元、タグなしEthernet、非断片化UDP、宛先53番のDNS queryです。IPv6拡張ヘッダー・断片化・jumbogram、TCP、VPN、DoH/DoT、mDNS、キャッシュ済みの名前解決は対象外です。

実通信を取得するため、オフラインの`replay`とは実行範囲が異なります。Liveの実機結果は利用者提供の出力に基づき、検証記録に条件と限界を記載しています。実機試験を行う場合は、対象interface、時間、表示・保存の扱いを先に決めてください。ビルドとテストは一般ユーザーで行い、管理者権限が必要な場合も完成済みバイナリだけを起動する手順です。`sudo cargo run`は使用しません。

実装上の境界は次のとおりです。

- BPFは`O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW`で開き、access modeを照合します。O_RDWRへのfallbackとプロミスキャス要求はありません。
- 最初に全拒否filterを設け、送信方向とDLTを確認してから、自端末IPv4/IPv6・UDP宛先53番の限定filterを設定します。
- rootの降格先はkernel audit sessionの非root UIDとaccount情報で確認します。環境変数だけで決めません。`initgroups → setgid → setuid → UID/GID確認`の失敗時は、parserとworkerを開始しません。
- stdio以外の継承FD、既にthreadを開始したprocess、無効なaccount、非対応interface/方向設定は拒否します。一般的な組込みlibraryとしての利用を意図していません。
- read bufferは最大1 MiB、表示queueは16件、poll待機は最大100 msです。kernelと表示queueの欠落を別々に集計します。
- interfaceのindex・IP・flagsを約500 msごとに再確認し、変化したら停止します。変化の瞬間を漏れなく検知する保証ではありません。
- Ctrl-C/SIGTERMで停止を要求し、workerをjoinしてFDを解放します。標準出力やOSサービスが止まって終了しない場合、2回目の停止signalはprocessを即時終了します。この経路では集計・Rust cleanupを保証しません。

Liveの終了コードは0=時間満了、3=初期化・取得・出力エラー、130=停止signalによる終了です。2回目のsignalによる強制終了は128+signal番号です。Live中の個別packetの解析不正・切詰めは集計して処理を継続し、BPFレコード構造不正は停止します。`kernel_received`はBPFの統計値で、DNS query件数とは一致しません。

送信方向のioctlは公開SDKにないApple XNUのprivate定義に依存します。設定・読み戻しの失敗時は停止し、取得範囲を広げません。実機ABI・権限・停止の検証範囲は[Live検証記録](docs/LIVE_VALIDATION.md)を参照してください。

## 検証

```sh
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked --bin check-native-filter
```

- 形式検証・境界テスト（Lv 61）: `src/kani_proofs.rs` の IPv6 拡張ヘッダー／DNS・BPF デコード向け Kani 証明および `tests/lv61_decode_property_fuzz.rs` で境界安全性とゼロパニックを検証しています。
- 家庭・開発環境 FP=0 校正（Lv 64）: `tests/lv64_home_dev_workload_fp_zero.rs` で GitHub / Cargo / npm / Docker / Kubernetes / Apple・mDNS / スリープ復帰バーストに対する誤検知ゼロと、DNS・mDNS・DoH/DoT トンネリングおよびハイフン分割回避の検知を回帰検証しています。

[fixtureの出所と期待値](tests/fixtures/README.md)、[オフライン検証記録](docs/VALIDATION.md)、[Live実装の検証記録](docs/LIVE_VALIDATION.md)を参照してください。macOSのビルドにはXcode Command Line Tools等のSDK/C compilerが必要です。独立filter試験はmacOS付属libpcapのオフライン評価器を使い、アプリ自体はlibpcapへリンクしません。オフライン試験の成功は、BPF・権限降格・実通信の動作確認とは別です。

## CIと最終確認

```sh
mise run check-ci
```

macOSで回帰試験・整形・Clippy・releaseビルド・オフライン学習コマンド・人工filter検証を実行します。Live取得、resolver経路確認、DNS送信、sudoは含みません。GitHub Actionsも同じタスクをmacos-15で実行する定義です。Rustはrust-toolchain.toml、miseは検証済み2026.1.4、Actionsはcommit SHAで固定しています。SDKはrunner付属で、手元のOSとの同一性は保証しません。追加したworkflowのGitHub上での成功はpush後に別途確認が必要です。

## IPv6対応後の実機試験

既存resolverのIPv6経路に合わせて、IPv6基本header直後のUDP DNSに対応した。[IPv6検証記録](docs/IPV6_VALIDATION.md)に自動試験と未検証事項を記載する。

認証済みの同じターミナルで次を実行すると、取得開始→既存IPv6 resolverへのテストquery 1回→10秒の終了待ちをまとめて行う。script自体にはsudoを付けない。名前・IP・生packetの保存は行わない。

```sh
cargo run --locked --bin live-smoke
```

認証が切れている場合は、先に同じターミナルで`sudo -v`を実行する。`cargo run --locked --bin live-smoke -- --check`は経路確認だけで、取得とquery送信を行わない。resolver設定の変更や公開DNS serverへの切替は行わない。

起動行は改行までを期限付きで読み、起動確認後に同時に届いた集計も保持する。未確認・EOF・起動出力上限超過では問い合わせを送らない。[部分出力と起動期限の検証](docs/LIVE_STARTUP_VALIDATION.md)は、sudo・BPF・ネットワークを使わないダミー子プロセスでの回帰確認である。
