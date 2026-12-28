# Architecture Decision Records（ADR）

設計上の決定と、その理由・退けた案を記録します。運用のルールは [ADR-0001](0001-record-architecture-decisions.md) と [ADR-0031](0031-merge-proposed-adrs-and-accept-them-with-the-implementation.md) にあります。

## 書き方

1. [template.md](template.md) をコピーし、`NNNN-kebab-case-title.md`（4 桁ゼロ埋めの連番）として作る。1 行目は `# ADR-NNNN: <タイトル>`。
2. 英語で、Status / Context / Decision（退けた主な案とその理由を含む）/ Consequences を簡潔に書く。
3. 下の一覧に行を追加する。Status は ADR の `- Status:` 行と同じにする。
4. 決定を実装する PR に含める。決定だけを先に合意するときは、`docs/` ブランチで Proposed として出す。
   - 合意できたら、Proposed のまま `main` にマージしてよい。Proposed の間は本文を直してよい。
   - 決定を最初にコードへ入れる PR で、ADR と一覧の Status を Accepted にする。設計書（README・`docs/`・各クレートの README）もその PR で直す。実装が複数の PR にわたるときは、残りを TODO.md に書く。
   - 実装しないことになった Proposed の ADR は、削除せず Deprecated にする。

Accepted の ADR は編集・削除・リネームしない。決定を変えるときは新しい ADR を作り、古い ADR は Status 行だけを `Superseded by ADR-NNNN` か `Deprecated` にして、一覧の Status も同じ PR で直す。誤字・リンク切れの修正だけは、PR に `adr-amend` ラベルを付ければ本文を直せる（警告として記録される）。

`task adr-check` で、CI の ADR Guard / ADR Immutability と同じ検証を実行できる。

## 一覧

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions, and keep TODO.md to the work left | Accepted |
| [0002](0002-rust-engine-with-one-react-ui-for-desktop-and-browser.md) | A Rust engine, and one React UI for the desktop app and the browser | Accepted |
| [0003](0003-one-http-api-described-by-openapi.md) | One HTTP API, described by OpenAPI, for both hosts of the UI | Accepted |
| [0004](0004-built-in-plugin-traits-and-a-pass-pipeline.md) | Built-in plugin traits and a pipeline of passes, shaped for WebAssembly plugins later | Accepted |
| [0005](0005-decompile-native-code-through-llvm-ir.md) | Decompile native code by lifting it to LLVM IR text and optimizing with LLVM 18 | Accepted |
| [0006](0006-carry-machine-addresses-and-variables-as-llvm-debug-info.md) | Carry machine addresses and stack variables through LLVM as debug info | Accepted |
| [0007](0007-structure-code-without-llvm-and-share-it-with-java.md) | Structure the code in a crate without LLVM, shared by the native and the Java decompilers | Accepted |
| [0008](0008-language-profiles.md) | Language profiles for language-specific recovery | Accepted |
| [0009](0009-data-model-for-c-integer-types.md) | A data model for the widths and signedness of C types | Accepted |
| [0010](0010-annotations-in-a-sidecar-file-and-projects-as-directories.md) | Keep annotations in a sidecar JSON file, and projects as directories | Accepted |
| [0011](0011-mcp-server-for-agents-with-hardware-tools-opt-in.md) | An MCP server for agents, with the hardware tools opt-in | Accepted |
| [0012](0012-ai-names-as-provisional-labels.md) | AI-suggested names are provisional labels, and LLM claims are verified | Accepted |
| [0013](0013-emulator-in-webassembly-inside-the-ui.md) | Run the emulator as WebAssembly inside the UI | Accepted |
| [0014](0014-detect-vulnerabilities-on-lifted-ir.md) | Detect vulnerabilities on the lifted LLVM IR, with evidence and confidence | Accepted |
| [0015](0015-identify-library-code-by-masked-hashes-and-a-text-catalog.md) | Identify library code by masked code hashes, and keep library knowledge in a text catalog | Accepted |
| [0016](0016-task-as-the-command-entry-and-docker-for-llvm.md) | Task as the single entry for commands, and a Docker image for LLVM-dependent checks | Accepted |
| [0017](0017-release-with-release-please-and-conventional-commits.md) | Release with release-please and Conventional Commits | Accepted |
| [0018](0018-localization-only-in-the-frontend.md) | Localize only in the frontend, and keep the API, CLI and MCP in English | Accepted |
| [0019](0019-validate-webassembly-modules-with-wasmparser.md) | Validate WebAssembly modules with wasmparser | Accepted |
| [0020](0020-use-the-swift-backend-of-demangler.md) | Use the Swift backend of demangler | Accepted |
| [0021](0021-format-the-frontend-with-oxfmt.md) | Format the frontend with oxfmt | Accepted |
| [0022](0022-deny-unsafe-code-in-the-workspace.md) | Deny unsafe code in the workspace | Accepted |
| [0023](0023-cache-project-analysis-snapshots.md) | Cache project analysis snapshots | Accepted |
| [0024](0024-keep-user-declared-fields-in-structure-annotations.md) | Keep user-declared fields in structure annotations | Accepted |
| [0025](0025-emulator-tools-for-agents-and-a-deny-policy.md) | Emulator tools for agents without --allow-hw, and a deny policy for operations | Accepted |
| [0026](0026-run-cross-architecture-decompiler-equivalence-in-ci.md) | Run cross-architecture decompiler equivalence in CI | Accepted |
| [0027](0027-rewrite-decompiled-ast-for-display.md) | Rewrite the decompiled AST for display | Accepted |
| [0028](0028-analyze-vulnerabilities-on-a-shared-analysis-ir.md) | Analyze vulnerabilities on a shared analysis IR, with control flow, calls and scopes | Accepted |
| [0029](0029-scan-script-sources-for-vulnerabilities.md) | Scan script sources and their dependency manifests for vulnerabilities, starting with Python | Accepted |
| [0030](0030-parse-script-sources-with-tree-sitter.md) | Parse script sources with tree-sitter | Accepted |
| [0031](0031-merge-proposed-adrs-and-accept-them-with-the-implementation.md) | Merge Proposed ADRs, and accept them in the PR that implements them | Accepted |
| [0032](0032-use-binary-evidence-for-native-language-recovery.md) | Use binary evidence for native language recovery | Accepted |
| [0033](0033-load-native-debug-companions.md) | Match native debug companions before binary analysis | Accepted |
| [0034](0034-use-namespaced-identifiers-for-plugin-architectures.md) | Use namespaced identifiers for plugin architectures | Accepted |
| [0035](0035-run-architecture-plugins-as-wasm-components.md) | Run architecture plugins as WebAssembly components | Accepted |
| [0036](0036-preserve-java-method-declarations-across-archive-boundaries.md) | Preserve Java method declarations across archive boundaries | Accepted |
| [0037](0037-compose-analysis-as-typed-stages-chosen-by-language.md) | Compose analysis as typed stages, with the route chosen by the language | Accepted |
| [0038](0038-show-the-analysis-as-a-pipeline-with-progress-and-cancel.md) | Show the analysis as a pipeline, with progress and cancel | Accepted |
| [0039](0039-prepare-the-decompiler-in-the-background.md) | Prepare the decompiler for the whole program in the background | Accepted |
| [0040](0040-edit-functions-and-run-only-the-passes-that-depend-on-them.md) | Edit functions, and run only the passes that depend on them | Accepted |
| [0041](0041-stop-a-long-scan-and-keep-what-it-found.md) | Stop a long scan, and keep what it found | Accepted |
| [0042](0042-choose-the-pipeline-in-bunkai-toml.md) | Choose the pipeline in bunkai.toml | Accepted |
| [0043](0043-keep-app-settings-in-a-user-config-file.md) | Keep the app's settings in a file in the user's configuration directory | Accepted |
| [0044](0044-run-bare-metal-debug-targets-in-docker.md) | Run optional bare-metal debug targets in Docker Compose | Accepted |
| [0045](0045-build-openocd-with-spike-trigger-support.md) | Build OpenOCD with Spike trigger support for debug tests | Accepted |
| [0046](0046-link-llvm-statically-into-the-release-binaries.md) | Link LLVM 18 statically into the release binaries and the installers | Accepted |
| [0047](0047-ship-third-party-licenses-with-the-binaries.md) | Ship the licenses of the dependencies with the binaries, generated by cargo-about | Accepted |
| [0048](0048-keep-apk-native-libraries-as-project-files.md) | Keep the native libraries of an APK as files of a project | Accepted |
| [0049](0049-give-x86-64-functions-floating-point-parameters-and-results.md) | Give x86-64 System V functions floating-point parameters and results from register use | Accepted |
| [0050](0050-give-aarch64-and-riscv-functions-floating-point-parameters-and-results.md) | Give AArch64 and RISC-V functions floating-point parameters and results | Accepted |
| [0051](0051-keep-microsoft-x64-floating-point-arguments-in-their-positions.md) | Keep Microsoft x64 floating-point arguments in their positions | Accepted |
| [0052](0052-explore-hybrid-static-and-dynamic-analysis-of-functions.md) | Explore hybrid static and dynamic analysis of functions | Accepted |
| [0053](0053-report-emulator-divide-errors.md) | Report divide errors as a distinct emulator stop | Accepted |
| [0054](0054-expose-vector-registers-as-pairs-of-words.md) | Expose vector registers as pairs of 64-bit words | Accepted |
| [0055](0055-represent-the-basic-x87-stack-with-binary64.md) | Represent the basic x87 stack with binary64 | Accepted |
| [0056](0056-track-x87-control-and-status-in-the-register-journal.md) | Track x87 control and status in the register journal | Accepted |
| [0057](0057-run-models-of-library-functions-at-the-import-slots.md) | Run models of library functions at the import slots | Accepted |
| [0058](0058-keep-observed-jump-targets-as-hints-in-the-project.md) | Keep observed jump targets as hints in the project | Accepted |
| [0059](0059-run-ci-on-the-crates-a-change-can-affect.md) | Run CI on the crates a change can affect | Accepted |
| [0060](0060-unpack-packed-binaries-before-analysis.md) | Unpack packed binaries before analysis | Proposed |
| [0061](0061-deobfuscate-script-sources-before-analysis.md) | Deobfuscate script sources before analysis | Proposed |
| [0062](0062-decompile-unresolved-indirect-jumps-with-their-observed-targets.md) | Decompile unresolved indirect jumps with their observed targets, keeping the unknown case | Accepted |
| [0063](0063-python-scripting.md) | Expose analysis through PyO3 and run GUI Python in a worker | Accepted |
| [0064](0064-dual-license-under-mit-or-apache-2.md) | Dual-license the project under MIT OR Apache-2.0 | Accepted |
| [0065](0065-lift-system-calls-by-the-convention-of-the-os.md) | Lift system calls by the convention of the OS the binary is for | Accepted |
| [0066](0066-lift-bsd-and-darwin-system-calls-from-one-linux-shaped-call.md) | Lift BSD and Darwin system calls from one Linux-shaped call | Accepted |
| [0067](0067-share-local-control-flow-rewrites-with-jvm-and-wasm.md) | Share local control-flow rewrites with JVM and Wasm | Accepted |
| [0068](0068-open-source-trees-as-a-second-kind-of-target.md) | Open source trees as a second kind of target | Accepted |
| [0069](0069-follow-native-values-through-memory-objects.md) | Follow native values through memory objects in the analysis IR | Accepted |
| [0070](0070-keep-the-contents-of-native-memory-by-byte-offset.md) | Keep the contents of native memory by byte offset, and share the global data | Accepted |
| [0071](0071-lift-packed-x86-operations-to-pure-calls.md) | Lift packed x86 operations to pure calls named after the intrinsics | Accepted |
| [0072](0072-accept-both-forms-of-webassembly-exception-handling.md) | Accept both forms of WebAssembly exception handling | Accepted |
| [0073](0073-choose-pointer-types-by-the-casts-they-leave.md) | Choose the pointer types of variables by the casts they leave | Accepted |
| [0074](0074-recover-the-wasm-shadow-stack-as-one-frame.md) | Recover the WebAssembly shadow stack as one frame object | Accepted |
| [0075](0075-show-cpp-names-in-webassembly-with-a-cpp-profile.md) | Show C++ names in WebAssembly with a C++ profile | Accepted |
| [0076](0076-lift-256-bit-avx-as-two-halves.md) | Lift 256-bit AVX operations as two 128-bit halves | Accepted |
| [0077](0077-accept-webassembly-simd-and-tail-calls.md) | Accept WebAssembly SIMD and tail calls | Accepted |
| [0078](0078-reuse-bytecode-blocks-before-structuring.md) | Reuse bytecode blocks before structuring | Accepted |
| [0079](0079-share-llvm-ir-before-optimization.md) | Share LLVM IR before optimization | Accepted |
| [0081](0081-run-equivalence-checks-on-harness-changes.md) | Run equivalence checks on changes to the test harness | Accepted |
