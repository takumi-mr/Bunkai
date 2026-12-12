# Changelog

## [0.2.0](https://github.com/takumi-mr/Bunkai/compare/v0.1.0...v0.2.0) (2026-12-12)


### Features

* **app:** add i18n with Japanese and English UI ([#17](https://github.com/takumi-mr/Bunkai/issues/17)) ([1d95811](https://github.com/takumi-mr/Bunkai/commit/1d958118dde23e0bf58f2ef3b99b7bdf7b94c7a6))
* **app:** list the files of a workspace and switch between them ([#50](https://github.com/takumi-mr/Bunkai/issues/50)) ([7d202ac](https://github.com/takumi-mr/Bunkai/commit/7d202acd05cd4d8c7106d7f0d8d709e1cb4409ed))
* **app:** list the vulnerability findings, with their evidence and path, in the UI ([#72](https://github.com/takumi-mr/Bunkai/issues/72)) ([e4053eb](https://github.com/takumi-mr/Bunkai/commit/e4053ebdc189f0fc686d44770257b84adfca5102))
* **app:** replace the default icons with the Bunkai icon ([#41](https://github.com/takumi-mr/Bunkai/issues/41)) ([59eb642](https://github.com/takumi-mr/Bunkai/commit/59eb6429c407b39a9b178ee4a20aafe5576067d7))
* **app:** show the compiler and the decompiler ABI in the inspector ([#39](https://github.com/takumi-mr/Bunkai/issues/39)) ([23d9f09](https://github.com/takumi-mr/Bunkai/commit/23d9f09b3723da04e9881f24142163d9ddb4e924))
* **app:** start from a workspace and copy analysed files into it ([#49](https://github.com/takumi-mr/Bunkai/issues/49)) ([d38e175](https://github.com/takumi-mr/Bunkai/commit/d38e17531c7fcfda045892085f06cba6aa88e0d0))
* **bunkai-api:** connect the UI to the backend through an OpenAPI-described API ([#16](https://github.com/takumi-mr/Bunkai/issues/16)) ([75900db](https://github.com/takumi-mr/Bunkai/commit/75900dbc6a76422d3e714c9a23ddab8c4ee3327e))
* **bunkai-core:** analyze and decompile WebAssembly modules ([#75](https://github.com/takumi-mr/Bunkai/issues/75)) ([c091c51](https://github.com/takumi-mr/Bunkai/commit/c091c51cfe929f39dc5379a5b88ad02a55f73257))
* **bunkai-core:** inspect APKs, decode the manifest, and analyze their native libraries ([#85](https://github.com/takumi-mr/Bunkai/issues/85)) ([611b70a](https://github.com/takumi-mr/Bunkai/commit/611b70a0b340a75262e9937945e5611ef049c268))
* **bunkai-core:** load and disassemble Java class and JAR files ([#20](https://github.com/takumi-mr/Bunkai/issues/20)) ([f3cef0b](https://github.com/takumi-mr/Bunkai/commit/f3cef0bc41ad9b0ae1f7f4d9be8b9c240e918477))
* **bunkai-core:** load DEX and APK files as programs (functions, CFG, try/catch edges, xrefs) ([#87](https://github.com/takumi-mr/Bunkai/issues/87)) ([430ee55](https://github.com/takumi-mr/Bunkai/commit/430ee55495dc22620e98791b54d528e1c47fb65d))
* **bunkai-core:** make the body of a JVM lambda a reference of its invokedynamic ([#55](https://github.com/takumi-mr/Bunkai/issues/55)) ([aae634c](https://github.com/takumi-mr/Bunkai/commit/aae634caeb3018c58c88dd2895673793a998d801))
* **bunkai-core:** read DEX files and disassemble Dalvik bytecode (bunkai dex) ([#86](https://github.com/takumi-mr/Bunkai/issues/86)) ([67211cb](https://github.com/takumi-mr/Bunkai/commit/67211cb727f8c9cde77cdcc7b8c7ccf528921ca8))
* **bunkai-core:** read function and data symbols from PE COFF symbol tables ([#44](https://github.com/takumi-mr/Bunkai/issues/44)) ([efc1ff7](https://github.com/takumi-mr/Bunkai/commit/efc1ff74973453e32f49e2fa2f60ef6232d4f30d))
* **bunkai-core:** read function and parameter names from DWARF and show them in the decompiled code ([#56](https://github.com/takumi-mr/Bunkai/issues/56)) ([2aac3e2](https://github.com/takumi-mr/Bunkai/commit/2aac3e2c120e20e774faa472f0e175423f2d09dd))
* **bunkai-core:** resolve AArch64 and RISC-V jump tables and decompile them as a switch ([#60](https://github.com/takumi-mr/Bunkai/issues/60)) ([2371321](https://github.com/takumi-mr/Bunkai/commit/237132136ee2f99b5965dc78a59f5e8f4ef47477))
* **bunkai-core:** resolve x86 jump tables into CFG edges, and treat notrack jmp as a jump ([#58](https://github.com/takumi-mr/Bunkai/issues/58)) ([bc362ae](https://github.com/takumi-mr/Bunkai/commit/bc362ae76ffc0646cfc33e6818fa2a677181ea70))
* **bunkai-decomp:** 32 ビットの値を 64 ビットの変数に入れるときのキャストを減らす ([#64](https://github.com/takumi-mr/Bunkai/issues/64)) ([e2f27cd](https://github.com/takumi-mr/Bunkai/commit/e2f27cda4f5abf24e00531ca4208f1b2f47dd3e5))
* **bunkai-decomp:** a catalog of library files, with function signatures ([#47](https://github.com/takumi-mr/Bunkai/issues/47)) ([beb0fec](https://github.com/takumi-mr/Bunkai/commit/beb0fec36d0146ea40b7a0c308af0b5784f179f0))
* **bunkai-decomp:** leave no statement for a read nobody uses, and resolve RISC-V tables indexed by a 32-bit value ([#62](https://github.com/takumi-mr/Bunkai/issues/62)) ([a42964a](https://github.com/takumi-mr/Bunkai/commit/a42964a1f16832575dfe6a305dff66c47173b2de))
* **bunkai-decomp:** make the decompiled C compile ([#29](https://github.com/takumi-mr/Bunkai/issues/29)) ([2b382b1](https://github.com/takumi-mr/Bunkai/commit/2b382b1e02cfe1e6898e3512a2c5be2ab86ccde1))
* **bunkai-decomp:** read zext nneg as a signed extension to leave out the unsigned cast ([#63](https://github.com/takumi-mr/Bunkai/issues/63)) ([e274f0c](https://github.com/takumi-mr/Bunkai/commit/e274f0ccd63c59563f55fd7452e2dd36972d5d4f))
* **bunkai-decomp:** recover structures, signedness and import call names ([#19](https://github.com/takumi-mr/Bunkai/issues/19)) ([719f035](https://github.com/takumi-mr/Bunkai/commit/719f0350966080d0235b69ccae8f9d71b241aa56))
* **bunkai-decomp:** repeat small shared blocks instead of jumping to them with goto ([#46](https://github.com/takumi-mr/Bunkai/issues/46)) ([0b66cd4](https://github.com/takumi-mr/Bunkai/commit/0b66cd4727c2f14953a59f3b489f58f9b7793555))
* **bunkai-decomp:** share structures between functions and let users edit them ([#27](https://github.com/takumi-mr/Bunkai/issues/27)) ([6867a72](https://github.com/takumi-mr/Bunkai/commit/6867a723d2fd2e6ae3c2716c1577dd9abf368843))
* **bunkai-decomp:** show Go multiple return values as `a, b := f()` ([#13](https://github.com/takumi-mr/Bunkai/issues/13)) ([59d6fa3](https://github.com/takumi-mr/Bunkai/commit/59d6fa3124be09578c000a22c3306f621b1110e7))
* **bunkai-decomp:** 到達しない switch の default を出さない ([#61](https://github.com/takumi-mr/Bunkai/issues/61)) ([9e6b2f0](https://github.com/takumi-mr/Bunkai/commit/9e6b2f0f908bf647bc22b3c34895dbe9b2c943e3))
* **bunkai-emu:** step through programs in a WebAssembly sandbox from the GUI ([#57](https://github.com/takumi-mr/Bunkai/issues/57)) ([2330acd](https://github.com/takumi-mr/Bunkai/commit/2330acd699cb1f25dbd93a5842379763ba166f61))
* **bunkai-java:** decompile Java bytecode to Java-like code ([#21](https://github.com/takumi-mr/Bunkai/issues/21)) ([e80e23e](https://github.com/takumi-mr/Bunkai/commit/e80e23e51f4cb4def8fb477e02051d80bbdc24dc))
* **bunkai-java:** remove branches that always go one way ([#24](https://github.com/takumi-mr/Bunkai/issues/24)) ([b1f33c8](https://github.com/takumi-mr/Bunkai/commit/b1f33c80630af1351998f1e39a09efbb47bcd157))
* **bunkai-java:** restore try, catch, finally and synchronized ([#22](https://github.com/takumi-mr/Bunkai/issues/22)) ([172b2a1](https://github.com/takumi-mr/Bunkai/commit/172b2a1f3ec72510132c0fe3e727b1535a69206e))
* **bunkai-lang:** add Zig, Objective-C, and Swift profiles ([#78](https://github.com/takumi-mr/Bunkai/issues/78)) ([2540149](https://github.com/takumi-mr/Bunkai/commit/254014926267d154da9b736ad9fa019f59928d0b))
* **bunkai-lang:** demangle Swift symbols ([#81](https://github.com/takumi-mr/Bunkai/issues/81)) ([ffbaf54](https://github.com/takumi-mr/Bunkai/commit/ffbaf54c17828ed0adba20a18d423a2ade7ead95))
* **bunkai-lang:** recover Go defer statements ([#31](https://github.com/takumi-mr/Bunkai/issues/31)) ([cc7a020](https://github.com/takumi-mr/Bunkai/commit/cc7a02019baefa754ae4bae1d441164b4ceb39d7))
* **bunkai-lang:** recover Go pclntab across versions and formats ([#34](https://github.com/takumi-mr/Bunkai/issues/34)) ([2ad224c](https://github.com/takumi-mr/Bunkai/commit/2ad224c0bad0340f470dae311b5dbb79aed45261))
* **bunkai-lang:** resolve Objective-C selector stubs ([#79](https://github.com/takumi-mr/Bunkai/issues/79)) ([ee93f0f](https://github.com/takumi-mr/Bunkai/commit/ee93f0fed0c0880a287b2aa7c170b788ef4cace9))
* **bunkai-lang:** rewrite Go string concatenation and comparison runtime calls ([#18](https://github.com/takumi-mr/Bunkai/issues/18)) ([306f6e3](https://github.com/takumi-mr/Bunkai/commit/306f6e315a9e880e732712555f1ab2ec9cb07c1b))
* **bunkai-llvm:** decompile a resolved jump table as a switch ([#59](https://github.com/takumi-mr/Bunkai/issues/59)) ([feafd6e](https://github.com/takumi-mr/Bunkai/commit/feafd6e0f3663e7afc543a4a1997474e5de6c072))
* **bunkai-llvm:** extend AArch64 and RISC-V lifting ([#43](https://github.com/takumi-mr/Bunkai/issues/43)) ([255d48c](https://github.com/takumi-mr/Bunkai/commit/255d48cc137bee8accbbdd27e060c75f58870a07))
* **bunkai-llvm:** recover legacy Go stack calls ([#36](https://github.com/takumi-mr/Bunkai/issues/36)) ([893e6c4](https://github.com/takumi-mr/Bunkai/commit/893e6c4739e8ffe786186b8ee2cc6ccd5340e7ff))
* **bunkai-llvm:** resolve calls through the GOT to functions of the binary ([#45](https://github.com/takumi-mr/Bunkai/issues/45)) ([45002c5](https://github.com/takumi-mr/Bunkai/commit/45002c5521d8529d3be8a14a20b335d45284b2ae))
* **bunkai-service:** add projects grouping related files ([#15](https://github.com/takumi-mr/Bunkai/issues/15)) ([6054c7a](https://github.com/takumi-mr/Bunkai/commit/6054c7a86f2d423c5d84bfc121c791fc7edb6ed1))
* **bunkai-service:** decompile the functions of the shared analysis in parallel ([#52](https://github.com/takumi-mr/Bunkai/issues/52)) ([2cde16d](https://github.com/takumi-mr/Bunkai/commit/2cde16d46b8b6e535cc80a53bf3d8518b7dfd892))
* **bunkai-service:** demangle listing and disassembly names ([#11](https://github.com/takumi-mr/Bunkai/issues/11)) ([0a50395](https://github.com/takumi-mr/Bunkai/commit/0a5039550401bfca49e55bf6d602a7fffdfbacdb))
* **bunkai-service:** link imports to the exports of the libraries beside the binary ([#48](https://github.com/takumi-mr/Bunkai/issues/48)) ([cee2696](https://github.com/takumi-mr/Bunkai/commit/cee2696043500852f7944669948abf98832dc0d8))
* **bunkai-service:** show an APK's manifest and switch its analysis between DEX and native libraries (API, MCP, UI) ([#89](https://github.com/takumi-mr/Bunkai/issues/89)) ([72c98a3](https://github.com/takumi-mr/Bunkai/commit/72c98a3225810fb552395ddb248ece481086fd51))
* **bunkai-vuln:** add the skeleton of the vulnerability analysis (findings, CLI, API, MCP, SARIF) ([#66](https://github.com/takumi-mr/Bunkai/issues/66)) ([8984723](https://github.com/takumi-mr/Bunkai/commit/8984723eb4a7d36b9809a4f00ce7bb4197e7c9d2))
* **bunkai-vuln:** detect command injection, heap overflow, unbounded scanf and insecure temp names ([#70](https://github.com/takumi-mr/Bunkai/issues/70)) ([2950288](https://github.com/takumi-mr/Bunkai/commit/295028895e5f65baedb90ecfa42d6263469ca0c3))
* **bunkai-vuln:** detect gets, unbounded copies and non-constant format strings ([#67](https://github.com/takumi-mr/Bunkai/issues/67)) ([c88f148](https://github.com/takumi-mr/Bunkai/commit/c88f1480fe69bceae50f738ca16a91179c020361))
* **bunkai-vuln:** detect use after free, double free and overflowing allocation sizes ([#71](https://github.com/takumi-mr/Bunkai/issues/71)) ([9642465](https://github.com/takumi-mr/Bunkai/commit/9642465bc497d72699280e5dd7bd6b02540bab73))
* **bunkai-vuln:** detect writes past the end of a stack buffer (CWE-121) ([#69](https://github.com/takumi-mr/Bunkai/issues/69)) ([c6bde5f](https://github.com/takumi-mr/Bunkai/commit/c6bde5fa0a5f50c848a5fd7857b2832754f74949))
* **bunkai-vuln:** measure the detectors on a Juliet-layout suite (bunkai vuln-eval) ([#68](https://github.com/takumi-mr/Bunkai/issues/68)) ([8e0dc3e](https://github.com/takumi-mr/Bunkai/commit/8e0dc3ee4cee945bebd07ee21c173c9549a208db))
* **bunkai:** run lift --all and decompile --all on all cores, with --profile ([#51](https://github.com/takumi-mr/Bunkai/issues/51)) ([9bf8240](https://github.com/takumi-mr/Bunkai/commit/9bf82408be716d27ca70122fdde0254f1856b5e4))


### Bug Fixes

* **bunkai-app:** rebuild when the icons change ([#42](https://github.com/takumi-mr/Bunkai/issues/42)) ([4049fc9](https://github.com/takumi-mr/Bunkai/commit/4049fc9376bfe7deee8683173584f8cad0646153))
* **bunkai-core:** stop splitting functions that start with a CET landing pad ([#33](https://github.com/takumi-mr/Bunkai/issues/33)) ([d6f2e95](https://github.com/takumi-mr/Bunkai/commit/d6f2e950ef7a9a36ba61bd994b24b32048c1b8da))
* **bunkai-decomp:** extend by what the instruction says, not by the variable's type ([#37](https://github.com/takumi-mr/Bunkai/issues/37)) ([8ecc562](https://github.com/takumi-mr/Bunkai/commit/8ecc5626d716baea9abc0c3dbf6e493b342e6254))
* **bunkai-decomp:** print the distance between two globals instead of a comment ([#80](https://github.com/takumi-mr/Bunkai/issues/80)) ([642240c](https://github.com/takumi-mr/Bunkai/commit/642240c60e1e182c5d270314abf18e92f4768590))
* **bunkai-decomp:** spell the signedness of bytes in standalone C ([#35](https://github.com/takumi-mr/Bunkai/issues/35)) ([5b23449](https://github.com/takumi-mr/Bunkai/commit/5b23449e1b300cd7af1efae2b2352fc55773e25b))
* **bunkai-java:** print values as valid Java that means the same ([#23](https://github.com/takumi-mr/Bunkai/issues/23)) ([2ee3913](https://github.com/takumi-mr/Bunkai/commit/2ee3913ea5ff71bb88bc90d4a14135c6dd011783))
* **bunkai-lang:** give Go's bounds-check panics their two arguments ([#83](https://github.com/takumi-mr/Bunkai/issues/83)) ([c58f88c](https://github.com/takumi-mr/Bunkai/commit/c58f88c570c7abc14abddf8bc2bccd416b5912dc))
* **bunkai-lang:** leave no undefined variable behind in decompiled Go ([#74](https://github.com/takumi-mr/Bunkai/issues/74)) ([4561f76](https://github.com/takumi-mr/Bunkai/commit/4561f7697990b0316925c287ad62bc525312cf0b))
* **bunkai-llvm:** keep Go result registers tied to their call, and end at runtime.panicunsafe* ([#77](https://github.com/takumi-mr/Bunkai/issues/77)) ([d7e50b1](https://github.com/takumi-mr/Bunkai/commit/d7e50b11b59c3e46bf9eb8c8a3e82e9dcf5b14b2))
* **bunkai-llvm:** keep registers that a callee leaves alone ([#30](https://github.com/takumi-mr/Bunkai/issues/30)) ([eebca02](https://github.com/takumi-mr/Bunkai/commit/eebca02387178d20683bfcbe2fbd81e984a5f1af))
* **bunkai-llvm:** stop code from disappearing from the decompiled output ([#28](https://github.com/takumi-mr/Bunkai/issues/28)) ([c5c767a](https://github.com/takumi-mr/Bunkai/commit/c5c767ab1ccffe470fc7f1a81462d748af3f0696))
* **bunkai-service:** demangle the symbols of a program once, not for every function ([#53](https://github.com/takumi-mr/Bunkai/issues/53)) ([4bf5c0e](https://github.com/takumi-mr/Bunkai/commit/4bf5c0e32d29f124576d4848b6eb352c67d0a271))
* **bunkai-service:** make argument counts independent of the order functions are decompiled in ([#82](https://github.com/takumi-mr/Bunkai/issues/82)) ([364e0ae](https://github.com/takumi-mr/Bunkai/commit/364e0ae38f52fc70970f452caf336d7f3776e10d))
* **bunkai-service:** render Wasm memory operands as numbers ([#76](https://github.com/takumi-mr/Bunkai/issues/76)) ([747be99](https://github.com/takumi-mr/Bunkai/commit/747be99d3c1434fdca1042c24b64b6008660a685))


### Performance Improvements

* **bunkai-service:** reuse the functions the shared analysis decompiled ([#84](https://github.com/takumi-mr/Bunkai/issues/84)) ([7d570f2](https://github.com/takumi-mr/Bunkai/commit/7d570f2563a3944db590974c205664df597d4eb0))

## 0.1.0 (2026-12-10)


### Features

* **bunkai-lang:** improve Rust decompilation output ([#10](https://github.com/takumi-mr/Bunkai/issues/10)) ([5cf6274](https://github.com/takumi-mr/Bunkai/commit/5cf62746f6aa697a4812bf5a0822f7cf1a8e9d85))
* **bunkai-lang:** recover Go static string headers in interfaces ([#9](https://github.com/takumi-mr/Bunkai/issues/9)) ([d912652](https://github.com/takumi-mr/Bunkai/commit/d912652a4f0850c1467b2bd821c09448d1cf5dc1))
* **bunkai-llvm:** add AArch64 and RISC-V lifting ([6e52d36](https://github.com/takumi-mr/Bunkai/commit/6e52d365df4be91a86e64a2fa120a9df3d1b3398))
* **bunkai-llvm:** add AArch64 and RISC-V lifting ([b12384e](https://github.com/takumi-mr/Bunkai/commit/b12384e6a70a78845de2d10b974b26a0204de47d))


### Bug Fixes

* **bunkai:** use the language ABI for lift ([#4](https://github.com/takumi-mr/Bunkai/issues/4)) ([be1b248](https://github.com/takumi-mr/Bunkai/commit/be1b2480bb3f97458a07ac6926632ce68a04f0cd))


### Performance Improvements

* **bunkai-service:** reuse decompilation analysis per program ([#6](https://github.com/takumi-mr/Bunkai/issues/6)) ([d2e3551](https://github.com/takumi-mr/Bunkai/commit/d2e3551a8a4c2f09c3b422f0b83907372be440d4))
