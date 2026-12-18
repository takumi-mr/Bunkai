# エミュレータの命令セット対応表

[bunkai-emu](../crates/bunkai-emu/README.md) が実行できる命令を、CPU アーキテクチャごとにまとめます。実装（`crates/bunkai-emu/src/`）のデコード部を読んで作った一覧です。実バイナリでの実測は `task emu:coverage -- <binary>...` で調べられます。

| 記号 | 意味 |
| --- | --- |
| ✅ | 実行できる |
| △ | 一部の形式・オペランドだけ実行できる（備考を参照） |
| ❌ | 実行できない。`Stop::Illegal`（`Trap::Illegal`）で止まる |

対応するアーキテクチャは次の 4 つです（`ARCHS`）。

| 名前 | ビット幅 | 実装 | レジスタ |
| --- | --- | --- | --- |
| RV32 | 32 | [riscv.rs](../crates/bunkai-emu/src/riscv.rs) | x0〜x31、pc |
| RV64 | 64 | [riscv/rv64.rs](../crates/bunkai-emu/src/riscv/rv64.rs) | x0〜x31、pc |
| ARM64 | 64 | [arm64.rs](../crates/bunkai-emu/src/arm64.rs) | x0〜x30、sp、nzcv、v0〜v31（`_lo` / `_hi`）、fpcr、fpsr |
| x86-64 | 64 | [x64.rs](../crates/bunkai-emu/src/x64.rs) と `x64/` | 汎用 16 本、rflags、xmm / ymm、st0〜st7、mxcsr、x87_*、fs_base / gs_base |

共通の制約：

- 単一ハートで、特権命令・割り込み・MMU は扱いません。
- システムコールは Linux の番号で、`exit` / `exit_group` / `write`（標準出力・標準エラー）/ `read`（常に終端）だけです。他は `-ENOSYS` を返します。
- ブレーク命令（`ebreak` / `brk` / `int3`）は `Stop` で止まります。

## RISC-V（RV32IMAC / RV64IMAC）

| 拡張・グループ | 命令 | RV32 | RV64 | 備考 |
| --- | --- | :-: | :-: | --- |
| I：上位即値・PC 相対 | LUI、AUIPC | ✅ | ✅ | |
| I：ジャンプ・分岐 | JAL、JALR、BEQ、BNE、BLT、BGE、BLTU、BGEU | ✅ | ✅ | 奇数アドレスへのジャンプは `Misaligned` |
| I：ロード | LB、LH、LW、LBU、LHU | ✅ | ✅ | |
| I：ロード（64 ビット） | LWU、LD | — | ✅ | |
| I：ストア | SB、SH、SW | ✅ | ✅ | |
| I：ストア（64 ビット） | SD | — | ✅ | |
| I：演算 | ADDI、SLTI、SLTIU、XORI、ORI、ANDI、SLLI、SRLI、SRAI、ADD、SUB、SLL、SLT、SLTU、XOR、SRL、SRA、OR、AND | ✅ | ✅ | |
| I：32 ビット演算 | ADDIW、SLLIW、SRLIW、SRAIW、ADDW、SUBW、SLLW、SRLW、SRAW | — | ✅ | |
| I：システム | ECALL、EBREAK | ✅ | ✅ | |
| I：フェンス | FENCE、FENCE.I | ✅ | ✅ | 何もしない（単一ハート） |
| M：乗算 | MUL、MULH、MULHSU、MULHU | ✅ | ✅ | |
| M：除算 | DIV、DIVU、REM、REMU | ✅ | ✅ | ゼロ除算とオーバーフローは仕様どおりの値を返し、トラップしない |
| M：32 ビット | MULW、DIVW、DIVUW、REMW、REMUW | — | ✅ | |
| A：LR / SC | LR.W、SC.W | ✅ | ✅ | 予約は重なる書き込みや SC で解除。未整列は `Misaligned` |
| A：LR / SC（64 ビット） | LR.D、SC.D | — | ✅ | |
| A：AMO | AMOSWAP、AMOADD、AMOXOR、AMOAND、AMOOR、AMOMIN、AMOMAX、AMOMINU、AMOMAXU（`.W`） | ✅ | ✅ | aq / rl は無視 |
| A：AMO（64 ビット） | 同上（`.D`） | — | ✅ | |
| C：整数 | C.ADDI4SPN、C.LW、C.SW、C.NOP / C.ADDI、C.LI、C.ADDI16SP、C.LUI、C.SRLI、C.SRAI、C.ANDI、C.SUB、C.XOR、C.OR、C.AND、C.J、C.BEQZ、C.BNEZ、C.SLLI、C.LWSP、C.JR、C.MV、C.EBREAK、C.JALR、C.ADD、C.SWSP | ✅ | ✅ | 32 ビット命令に展開して実行する。RV32 ではシフト量 32 以上は予約 |
| C：JAL | C.JAL | ✅ | — | RV64 では C.ADDIW に置き換わる |
| C：RV64 | C.LD、C.SD、C.ADDIW、C.SUBW、C.ADDW、C.LDSP、C.SDSP | — | ✅ | |
| C：浮動小数点 | C.FLD、C.FSD、C.FLW、C.FSW、C.FLDSP、C.FSDSP ほか | ❌ | ❌ | |
| F / D：浮動小数点 | FLW、FLD、FADD.S ほか全て | ❌ | ❌ | |
| Zicsr | CSRRW、CSRRS、CSRRC ほか | ❌ | ❌ | |
| Zba / Zbb / Zbs ほか | ビット操作拡張 | ❌ | ❌ | |
| V：ベクトル | | ❌ | ❌ | |
| 特権 | MRET、SRET、WFI、SFENCE.VMA | ❌ | ❌ | |

## ARM64（A64）

| グループ | 命令 | 対応 | 備考 |
| --- | --- | :-: | --- |
| 分岐 | B、BL、BR、BLR、RET | ✅ | |
| 条件分岐 | B.cond、CBZ、CBNZ | ✅ | |
| ビットテスト分岐 | TBZ、TBNZ | ✅ | |
| PC 相対 | ADR、ADRP | ✅ | |
| 即値の移動 | MOVZ、MOVN、MOVK（MOV の別名を含む） | ✅ | |
| 加減算 | ADD、ADDS、SUB、SUBS（即値・シフト付きレジスタ・拡張レジスタ。CMP、CMN、NEG を含む） | ✅ | |
| キャリー付き加減算 | ADC、ADCS、SBC、SBCS | ✅ | NGC、NGCS を含む |
| 論理演算 | AND、ORR、EOR、ANDS（即値・シフト付きレジスタ）、BIC、ORN、EON、BICS（TST、MOV、MVN を含む） | ✅ | |
| シフト（レジスタ） | LSLV、LSRV、ASRV、RORV | ✅ | |
| ビットフィールド | SBFM、UBFM、BFM（LSL / LSR / ASR / UBFX / SBFX / SXT / UXT / BFI などの別名を含む） | ✅ | |
| 乗算 | MADD（MUL の別名を含む） | ✅ | |
| 乗算（その他） | MSUB、SMADDL、SMSUBL、UMADDL、UMSUBL、SMULH、UMULH | ✅ | |
| 除算 | UDIV、SDIV | ✅ | ゼロ除算では 0、符号付きの最小値を −1 で割ると最小値を返す |
| ビット操作 | CLZ、CLS、RBIT、REV、REV16、REV32 | ✅ | |
| 条件選択 | CSEL、CSINC、CSINV、CSNEG（CSET、CINC などを含む） | ✅ | |
| 条件付き比較 | CCMP、CCMN（レジスタ・即値） | ✅ | |
| ロード・ストア（符号なしオフセット） | LDR、STR、LDRB、STRB、LDRH、STRH | ✅ | 即値オフセット（スケール付き）とレジスタオフセット（拡張・シフト付き） |
| ロード・ストア（その他の形式） | プリ / ポストインデックス、LDUR / STUR（スケールなしオフセット） | ✅ | |
| リテラル | LDR、LDRSW | ✅ | PC 相対。LDR は W / X と S / D / Q に対応 |
| 符号拡張ロード | LDRSB、LDRSH、LDRSW | ✅ | LDURSB、LDURSH、LDURSW を含む |
| ペア | LDP、STP、LDPSW、LDNP、STNP | ✅ | W / X、S / D / Q。LDPSW は 32 ビット値を X に符号拡張する。非一時的アクセスのキャッシュへの影響は再現しない |
| 排他・アトミック | LDXR、STXR、LDAXR、STLXR、LDADD、CAS、SWP ほか | ❌ | |
| システム | SVC | ✅ | Linux のシステムコール |
| システム | BRK | ✅ | |
| システム | NOP | ✅ | |
| システム | MRS / MSR（FPCR、FPSR） | △ | 他のシステムレジスタは ❌ |
| システム | DMB、DSB、ISB、YIELD ほか | ❌ | |
| FP スカラー：四則演算 | FADD、FSUB、FMUL、FDIV（半精度・単精度・倍精度） | ✅ | |
| FP スカラー：比較 | FCMP、FCMPE、FCCMP、FCCMPE | ✅ | |
| FP スカラー：変換 | FCVT（半精度 ↔ 単精度 ↔ 倍精度）、SCVTF、UCVTF、FCVTZS、FCVTZU（固定小数点を含む） | △ | 半精度では FCVTAS / FCVTMS / FCVTNS / FCVTPS 系の丸め指定も実行する。それ以外の丸めモードは ❌ |
| FP スカラー：転送 | FMOV（汎用レジスタ ↔ FP レジスタ） | ✅ | |
| FP スカラー：その他 | FMOV（レジスタ間・即値）、FABS、FNEG、FSQRT、FRINTN/P/M/Z/A/X/I | △ | FRINTX/I は FPCR を参照。単精度・倍精度の平方根は最近接丸めのみ |
| FP スカラー：積和・選択 | FMADD / FMSUB / FNMADD / FNMSUB、FMAX(NM)、FMIN(NM)、FCSEL | △ | 単精度・倍精度の積和は最近接丸めのみ。FPSR の例外は一部のみ |
| FP / SIMD ロード・ストア | LDR / STR、LDUR / STUR（B、H、S、D、Q レジスタ。レジスタオフセットとプリ / ポストインデックスを含む） | ✅ | ペアとリテラルは上表を参照。LD1 / ST1 ほかは ❌ |
| NEON：FP 演算 | FADD、FSUB、FMUL、FDIV（ベクトル、単精度・倍精度・半精度） | ✅ | |
| NEON：FP 比較 | FCMEQ、FCMGE、FCMGT、FACGE、FACGT、ゼロとの比較 | ✅ | |
| NEON：整数 | ADD、SUB（ベクトル） | ✅ | |
| NEON：論理 | AND、ORR、EOR | ✅ | BIC、ORN、BSL、BIT、BIF、NOT は ❌ |
| NEON：並べ替え | ZIP1 / ZIP2、UZP1 / UZP2、TRN1 / TRN2、EXT、TBL、TBX | ✅ | |
| NEON：その他 | DUP、INS、UMOV、MOVI、MUL（整数）、ベクトルシフト、整数比較、加算の縮約、LD1 / ST1 ほか | ❌ | |
| 半精度（FP16） | FMLA / FMLS、FMULX、FSQRT、FRSQRTE などの一部、FCVTN / FCVTL、半精度 ↔ 整数 | △ | 上の行に含まれないものは ❌ |
| SVE / SVE2 / SME | | ❌ | |
| 暗号拡張・CRC | AES、SHA、PMULL、CRC32 | ❌ | |

## x86-64

プレフィックス（`66`、`F2`、`F3`、`REX`、`fs:` / `gs:`）とアドレッシング（RIP 相対・SIB を含む）に対応します。

### 整数・制御

| グループ | 命令 | 対応 | 備考 |
| --- | --- | :-: | --- |
| データ転送 | MOV（8・16・32・64 ビット、即値を含む）、MOVZX、MOVSX、MOVSXD、LEA、XCHG | ✅ | |
| 加減算・論理・比較 | ADD、ADC、SUB、SBB、AND、OR、XOR、CMP、TEST | ✅ | |
| 単項 | NOT、NEG、INC、DEC | ✅ | |
| 乗除算 | MUL、IMUL（1・2・3 オペランド）、DIV、IDIV | ✅ | ゼロ除算と商のオーバーフローは `Divide` で命令の直前に停止 |
| 符号拡張 | CBW / CWDE / CDQE、CWD / CDQ / CQO | ✅ | |
| シフト・回転 | SHL、SHR、SAR、SAL、ROL、ROR、RCL、RCR（1・即値・CL） | ✅ | |
| 二重シフト | SHLD、SHRD | ✅ | |
| ビット操作 | BT、BTS、BTR、BTC、BSF、BSR、TZCNT、LZCNT、POPCNT、BSWAP | ✅ | |
| 条件付き | Jcc（短形式・長形式）、CMOVcc、SETcc | ✅ | |
| 分岐・呼び出し | JMP（相対・間接）、CALL（相対・間接）、RET、RET imm16 | ✅ | `REP RET` と `BND` 付きの分岐も実行する |
| カウンタ分岐 | LOOP、LOOPE、LOOPNE、JRCXZ、JECXZ | ✅ | アドレスサイズで RCX / ECX を選ぶ |
| テーブル参照 | XLAT | ✅ | RBX / EBX と AL を使い、FS / GS のベースも反映する |
| スタック | PUSH、POP、PUSH imm、PUSHFQ、POPFQ、LEAVE | ✅ | 16 ビット幅のスタック操作は ❌ |
| フラグ操作 | CLC、STC、CMC、CLD、STD、LAHF、SAHF | ✅ | |
| 文字列 | MOVS、CMPS、STOS、LODS、SCAS（`REP` / `REPE` / `REPNE`） | ✅ | REP は 1 回の実行で 1 要素を処理する |
| アトミック | XCHG、CMPXCHG、XADD（`LOCK` 付きを含む） | ✅ | |
| システム | SYSCALL、INT3 | ✅ | |
| ヒント・フェンス | NOP、多バイト NOP、PREFETCH*、LFENCE、MFENCE、SFENCE | ✅ | 何もしない |
| BMI1 | ANDN、BEXTR、BLSI、BLSMSK、BLSR、TZCNT | ✅ | 32 / 64 ビット |
| BMI2 | BZHI、MULX、PDEP、PEXT、RORX、SARX、SHLX、SHRX | ✅ | 32 / 64 ビット |
| ADX | ADCX、ADOX | ✅ | CF と OF を独立したキャリーとして扱う |
| チェックサム | CRC32 | ✅ | CRC32C。入力は 8・16・32・64 ビット |
| 未対応の整数命令 | CPUID、RDTSC、XGETBV、UD2、HLT、INT n、ENTER、CMPXCHG8B / 16B、PUSHA 系 | ❌ | |

### SSE / SSE2

| グループ | 命令 | 対応 | 備考 |
| --- | --- | :-: | --- |
| 転送 | MOVSS、MOVSD、MOVUPS、MOVUPD、MOVAPS、MOVAPD、MOVD、MOVQ、MOVDQA、MOVDQU、MOVLPS / MOVHPS ほか | ✅ | MOVAPS / MOVAPD の未整列アクセスは `Misaligned` |
| 浮動小数点：四則演算 | ADD、SUB、MUL、DIV（PS / PD / SS / SD） | ✅ | |
| 浮動小数点：その他 | SQRT、MIN、MAX、RCP、RSQRT | ❌ | |
| 浮動小数点：論理 | ANDPS / ANDPD、ANDNPS / ANDNPD、ORPS / ORPD、XORPS / XORPD | ✅ | |
| 浮動小数点：比較 | CMPPS、CMPPD、CMPSS、CMPSD、COMISS、COMISD、UCOMISS、UCOMISD | ✅ | 一部の例外フラグを MXCSR に反映する |
| 変換 | CVTSI2SS / SD、CVTSS2SI / SD2SI、CVTTSS2SI / TSD2SI、CVTSS2SD、CVTSD2SS、CVTDQ2PS / PD、CVTPS2DQ、CVTPD2DQ、CVTPS2PD、CVTPD2PS、CVTTPS2DQ、CVTTPD2DQ | ✅ | MXCSR の丸め指定を使う |
| 整数 SIMD：算術 | PADD、PSUB、PMULLW、PMULUDQ ほか、PMIN / PMAX | ✅ | |
| 整数 SIMD：比較・論理 | PCMPEQ、PCMPGT、PAND、PANDN、POR、PXOR | ✅ | |
| 整数 SIMD：シフト | PSLL、PSRL、PSRA（即値・レジスタ）、PSLLDQ、PSRLDQ | ✅ | |
| 整数 SIMD：並べ替え | PSHUFD、PSHUFLW、PSHUFHW、SHUFPS、SHUFPD、UNPCK、PUNPCK、PACK、PSHUFB（SSSE3）、PEXTR / PINSR | ✅ | |
| 整数 SIMD：マスク取得 | PMOVMSKB、MOVMSKPS、MOVMSKPD | ✅ | |
| 整数 SIMD：テスト | PTEST、VPTEST、VTESTPS、VTESTPD | ✅ | ZF と CF だけを設定する |
| 整数 SIMD：その他 | PALIGNR、PCMPESTR / PCMPISTR | ❌ | |
| 制御 | LDMXCSR、STMXCSR | ✅ | |
| SSE4.1 丸め | ROUNDPS、ROUNDPD、ROUNDSS、ROUNDSD | △ | 即値・MXCSR の丸め、DAZ、無効演算・精度フラグに対応。例外トラップは ❌ |
| SSE4.1 ブレンド | BLENDPS、BLENDPD、PBLENDW、BLENDVPS、BLENDVPD、PBLENDVB | ✅ | 即値または XMM0 の各要素の符号ビットで選択 |
| SSE3 以降のその他 | HADDPS、ADDSUBPS、MOVDDUP ほか | △ | `0F 38` の PSHUFB、PCMPEQQ、PCMPGTQ、PMULLD、PTEST などに対応 |

### AVX / AVX2

| グループ | 命令 | 対応 | 備考 |
| --- | --- | :-: | --- |
| VEX 形式の浮動小数点 | VADD、VSUB、VMUL、VDIV、VMOV*、VAND / VOR / VXOR 系（PS / PD / SS / SD、128・256 ビット） | ✅ | |
| 変換 | パック形式の整数変換・精度変換 | ✅ | |
| 並べ替え | VSHUFPS、VSHUFPD、VPSHUFD、VPSHUFB | ✅ | |
| AVX2 整数 | VPADD、VPSUB、VPMULL、VPAND / VPOR / VPXOR、VPCMPEQ、VPCMPGT | ✅ | |
| 状態 | VZEROUPPER、VZEROALL | ✅ | |
| FMA、VPERM*、VGATHER*、VBROADCAST ほか | | ❌ | |
| AVX-512（EVEX） | | ❌ | |

### x87

| 命令 | 対応 | 備考 |
| --- | :-: | --- |
| FLD、FST、FSTP（32 / 64 ビット実数）、FLD1、FLDZ、FXCH | ✅ | 80 ビット実数（`m80`）は ❌ |
| FADD、FSUB、FMUL、FDIV（逆向き・ポップ形式を含む）、FCHS、FABS、FSQRT | ✅ | |
| FSIN、FCOS、FSINCOS | ✅ | |
| FILD、FIST、FISTP、FISTTP、FRNDINT | ✅ | 丸めは `x87_control` に従う |
| FNINIT、FNCLEX、FLDCW、FNSTCW、FNSTSW | ✅ | |
| FCOM、FCOMP、FCOMPP、FUCOM、FUCOMP、FUCOMPP、FCOMI、FCOMIP、FUCOMI、FUCOMIP、FTST、FICOM、FICOMP | ✅ | 比較結果は `x87_status`（C0・C2・C3）または rflags に入る |
| FCMOVcc（FCMOVB、FCMOVE、FCMOVBE、FCMOVU とその否定） | ✅ | |
| FPTAN、FPATAN、F2XM1、FYL2X、FPREM、FSCALE、FXAM | ❌ | |

内部計算は倍精度で近似するため、実機の 80 ビット精度や指数範囲が必要な計算では結果が異なります（[ADR-0055](adr/0055-represent-the-basic-x87-stack-with-binary64.md)）。

## 備考

- 表の ❌ のうち「実装が見当たらないもの」は、デコード部を読んで判断しています。新しい命令を足したときは、この表と [bunkai-emu の README](../crates/bunkai-emu/README.md) を一緒に直してください。
- 各命令の動作の正しさ（結果の一致）は、この表では保証しません。`cargo test -p bunkai-emu` のテストが確認する範囲です。
- 「実行できる」割合は、実バイナリに対して `task emu:coverage -- <binary>...` で測れます。
