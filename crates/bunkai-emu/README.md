# bunkai-emu

プログラムをサンドボックスの中で 1 命令ずつ実行する、小さなエミュレータです。レジスタとメモリを見ながら、ステップ実行・ブレークポイント・ウォッチポイントでデバッグできます。依存クレートはなく、ファイルやネットワークには触れません。プログラムが触れるのは、渡されたメモリだけです。

GUI では WebAssembly にビルドして使います。Rust からは通常のライブラリとして使えます。

[全体の処理フロー](../../docs/architecture.md)

## 実装をたどる

1. [memory.rs](src/memory.rs) が 4 KiB 単位のメモリです。割り当てた範囲だけを読み書きでき、外は `Fault` になります。総量に上限（256 MiB）があります。ウォッチポイントはここで、プログラムのアクセスだけを検出します。
2. [cpu.rs](src/cpu.rs) の `Cpu` トレイトが、命令セットが実装するものです。レジスタ、1 命令の実行（`step`）、システムコール（`syscall`）です。`create` が名前から作ります。
3. [riscv.rs](src/riscv.rs) と [rv64.rs](src/riscv/rv64.rs) が RV32IMAC / RV64IMAC（整数・乗除算・アトミック命令・16 ビットの圧縮命令）です。圧縮命令は、同じ動作をする 32 ビットの命令に展開してから実行します。
4. [machine.rs](src/machine.rs) が `Cpu` とメモリをまとめ、`run(最大命令数)` でブレークポイント・ウォッチポイント・終了・例外のどれかまで進めます。`set_goal` で、ステップオーバー（呼び出しは戻るまで）・ステップアウト（いまの関数から戻るまで）・指定アドレスまで、という目標を足せます。呼び出しと戻りの判定は `Cpu::flow` が答えます。`set_history(上限)` を有効にすると、実行した命令ごとに変わったレジスタと上書きされたメモリの元の値を覚え、`back(最大命令数)` で戻れます（実行は 2 倍ほど遅くなります）。外から値を書き換える（レジスタ・メモリ・pc）と履歴は捨てます。
   関数を 1 つだけ呼ぶときは [call.rs](src/call.rs) の `Machine::call` を使います。呼び出し規約（System V / Microsoft x64、AAPCS64、RISC-V）に沿って整数・ポインタの引数を置き、どこにもない戻り番地へ戻るまで実行して、戻り値・止まった理由・実行した命令・間接ジャンプと間接呼び出しの行き先を返します（[ADR-0052](../../docs/adr/0052-explore-hybrid-static-and-dynamic-analysis-of-functions.md)）。行き先は、その入力で観測したものだけです。
   ライブラリ関数の呼び出しは [host.rs](src/host.rs) です。`bind_import` が import のスロットにどこにもないアドレスを書き、そこに来たら関数名のモデル（`strlen`・`memcpy`・`malloc`・`printf` など）を実行して呼び出し元に戻ります。モデルのない関数と、プログラムの誤り（二重の `free`・`abort`・`__stack_chk_fail`）は `Stop::Import` で止まります（[ADR-0057](../../docs/adr/0057-run-models-of-library-functions-at-the-import-slots.md)）。
5. [ffi.rs](src/ffi.rs) が WebAssembly の C インターフェースです。機械はハンドル（数）で、数に収まらないデータは 1 つのスクラッチバッファを通します。`wasm-bindgen` は使いません。
6. MCP のエミュレータのツール（`emu_*`）は [bunkai-mcp](../bunkai-mcp/README.md) の `emu.rs` です。エージェントは `--allow-hw` なしで使えます（[ADR-0025](../../docs/adr/0025-emulator-tools-for-agents-and-a-deny-policy.md)）。
7. GUI 側は [app/src/emu/](../../app/src/emu/) です。`worker.ts` が Web Worker の中で WebAssembly を動かし、20 万命令ずつ実行の合間にメッセージ（一時停止・ブレークポイントの変更）を受け付けます。ページ側は `remote.ts` の非同期な窓口を通して使うので、長く動くプログラムでも画面は固まりません。

## 設計上の要点

- **命令セットを増やすには**、`Cpu` を実装して `create` と `ARCHS` に足します。`Machine` と GUI は変わりません。レジスタの数と名前は `Cpu` が答えるので、GUI の表示も自動で合います。
- **止まる理由**は `Stop` です（命令数の上限、ブレークポイント、ウォッチポイント、終了、メモリ違反、未対応の命令、ブレーク命令、整列していないジャンプ）。暴走するプログラムは、命令数の上限で必ず戻ります。
- **システムコール**は Linux の番号で、`exit`（93）、標準出力・標準エラーへの `write`（64）、`read`（63、常に終端）です。RV64 と ARM64 は exit_group（94）も扱います。x86-64 は read（0）、write（1）、exit（60）、exit_group（231）です。それ以外は `-ENOSYS` を返します。出力は 1 MiB までです。
- **ブレークポイント**は、最初の 1 命令では無視します。ブレークポイントで止まった後に実行すると、先へ進みます。
- 解析側の `bunkai-core` には依存しません（テストでだけ、実ファイルの読み込みに使います）。メモリの内容は呼び出し側が渡します。GUI は `GET /api/image` の応答（セクションの位置とバイト列）を使います。

RV64 では hello_rv64.elf の fib のように外部シンボルに依存しない関数を実行できます。main からの外部呼び出しは未解決です。

単一ハートで実行し、LR の予約は重なる書き込みや SC で解除し、逆実行で復元します。未整列のアトミックアクセスは Misaligned で止まります。

[arm64.rs](src/arm64.rs) は ARM64 の整数命令の一部（シフト付き加減算・論理演算（即値を含む）・条件選択・条件付き比較（CCMP・CCMN）・ビットフィールド・乗加算・分岐・ロードとストア・ペアの退避と復元）と Linux の SVC に対応します。hello_arm64.elf の fib を実行できます。条件フラグは nzcv として表示します。

[x64.rs](src/x64.rs) は x86-64 の整数命令の一部（8・16・32・64 ビットの転送と符号・ゼロ拡張と加減算（ADC・SBB を含む）・論理演算・比較、シフト・二重シフト・回転、BT・BTS・BTR・BTC、CMOVcc・SETcc、乗除算、TEST・NOT・NEG・INC・DEC、MOVSXD、XCHG・CMPXCHG・XADD・BSWAP、BSF・BSR・TZCNT・LZCNT・POPCNT、文字列命令と REP、分岐、スタック操作、SYSCALL）を実行します。文字列命令の REP は、1 回の実行で 1 要素を処理して同じ命令にとどまります（命令数の上限が効きます）。`fs:` / `gs:` のアクセスは、レジスタ fs_base / gs_base（または `arch_prctl`）の値を基準にします。hello_x64.elf の fib のように、関数から実行するときはスタックに戻り先を置きます。ゼロ除算や商のオーバーフローは Divide で命令の直前に停止します。未対応の命令は Illegal で止まります。

ARM64 は単精度・倍精度の四則演算（スカラーと NEON）、ベクトル整数の加減算・論理演算、ZIP・UZP・TRN・EXT、TBL・TBX、単精度・倍精度のベクトル比較（FCMEQ・FCMGE・FCMGT・FACGE・FACGT とゼロ比較）、スカラーの FCMP・FCMPE・FCVT・SCVTF・UCVTF・FCVTZS・FCVTZU、汎用レジスタとの FMOV、即値オフセットのロードとストアを扱います。128 ビットのレジスタは v0_lo と v0_hi のように下位・上位の順に表示します。逆実行で両方を復元します。

x86-64 は SSE / SSE2 の単精度・倍精度の四則演算（スカラーとパック形式）、MOVSS / MOVSD / MOVUPS / MOVUPD / MOVAPS / MOVAPD、浮動小数点のビット論理演算に対応します。整数の SIMD（移動、加減算・乗算・比較・最小最大・シフト・論理演算）、シャッフル・UNPCK・PACK、パック形式・スカラーの整数変換と単精度・倍精度間の変換、CMPPS・CMPPD・CMPSS・CMPSD、COMIS・UCOMIS と LDMXCSR・STMXCSR も扱います。MXCSR の丸め指定は CVTSS2SI・CVTSD2SI・CVTPS2DQ・CVTPD2DQ に適用し、比較・整数変換で一部の例外フラグを更新します。XMM は xmm0_lo と xmm0_hi のように表示します。

AVX は VEX 形式の単精度・倍精度の四則演算、転送、ビット論理演算、パック形式の整数・精度変換、VSHUFPS・VSHUFPD、VZEROUPPER と VZEROALL に対応します。AVX2 の整数加減算・下位積・論理演算・等値比較・符号付き大小比較、VPSHUFD・VPSHUFB も扱います。YMM の下位 128 ビットは XMM と共有し、上位 128 ビットは ymm0_upper_lo と ymm0_upper_hi のように表示します。

x87 は FLD・FST・FSTP（32/64 ビット実数）、FLD1・FLDZ、FXCH、四則演算、FCHS・FABS・FSQRT、FSIN・FCOS・FSINCOS、FNINIT・FNCLEX、FLDCW・FNSTCW・FNSTSW、FILD・FIST・FISTP・FISTTP・FRNDINT に対応します。st0〜st7 と x87_depth を表示し、逆実行で復元します。x87_control の丸め指定は FRNDINT・FIST・FISTP で使います。x87_status は TOP と一部の例外・範囲フラグを扱います（[ADR-0056](../../docs/adr/0056-track-x87-control-and-status-in-the-register-journal.md)）。内部計算は倍精度で近似するため、実機の 80 ビット精度や指数範囲を必要とする計算では結果が異なります。空スタックや満杯への追加は Illegal で止まります（[ADR-0055](../../docs/adr/0055-represent-the-basic-x87-stack-with-binary64.md)）。

命令ごとの対応状況は [命令セット対応表](../../docs/emulator-instructions.md) にまとめています。

## まだできないこと

- FPCR は丸め指定の読み書きのみ、FPSR は読み書きと比較・整数変換の一部の例外フラグに対応します。算術の丸めモード変更、全例外フラグ、NaN のペイロードの厳密な再現（[ADR-0054](../../docs/adr/0054-expose-vector-registers-as-pairs-of-words.md)）。

- RISC-V の CSR、浮動小数点（圧縮形の浮動小数点ロード・ストアを含む）。出会うと `Illegal` で止まります。
- ライブラリそのものの読み込み（呼び出しはモデルで置き換える。浮動小数点を使うモデルはない）、OS の初期状態（`argv`、スタックの auxv）。今は、OS なしで始まるプログラム（`_start` から、スタックポインタだけが設定済み）を想定しています。
- 逆方向の実行で、プログラムが出力した文字は取り消せません（レジスタとメモリは戻ります）。

## 作り方

```sh
task emu:coverage -- <binary>...   # バイナリの命令と関数のうち、実行できる割合を調べる
task emu:wasm   # app/src/emu/bunkai_emu.wasm を作る（wasm32-unknown-unknown が必要）
cargo test -p bunkai-emu
```
