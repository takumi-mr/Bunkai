;; Minimal guest for the bunkai:plugin/decoder@0.1.0 interface.
;; The integration test attaches the WIT metadata and componentizes this module.
(module
  (memory (export "memory") 1)
  ;; architecture record at 0: ID (ptr, len), description (ptr, len), width and alignment
  (data (i32.const 0) "\20\00\00\00\0a\00\00\00\30\00\00\00\0b\00\00\00\18\01\00\00")
  (data (i32.const 32) "demo:toy24")
  (data (i32.const 48) "Toy decoder")
  ;; decoded-window at 64: assembly (ptr, len), instruction list (ptr, len)
  (data (i32.const 64) "\50\00\00\00\06\00\00\00\60\00\00\00\03\00\00\00")
  (data (i32.const 80) "beqret")

  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
    i32.const 1024
  )
  (func (export "bunkai:plugin/decoder@0.1.0#describe") (result i32)
    i32.const 0
  )

  (func $ret (param $out i32)
    ;; Relative to each 56-byte instruction: size, text ranges, flow and optional addresses.
    (i32.store16 (local.get $out) (i32.const 1))
    (i32.store offset=4 (local.get $out) (i32.const 3))
    (i32.store16 offset=8 (local.get $out) (i32.const 3))
    (i32.store8 offset=20 (local.get $out) (i32.const 6))
  )

  (func (export "bunkai:plugin/decoder@0.1.0#decode")
    (param $address i64) (param $big-endian i32) (param $bytes i32) (param $len i32)
    (result i32)
    ;; A second call at either branch destination would trap. The first batch
    ;; must therefore supply the cached instructions for both paths.
    (if (i64.ne (local.get $address) (i64.const 0)) (then unreachable))
    (if (local.get $big-endian) (then unreachable))
    (if (i32.ne (local.get $len) (i32.const 3)) (then unreachable))
    (if (i32.ne (i32.load8_u (local.get $bytes)) (i32.const 1)) (then unreachable))

    (i32.store16 (i32.const 96) (i32.const 1))
    (i32.store16 offset=8 (i32.const 96) (i32.const 3))
    (i32.store8 offset=20 (i32.const 96) (i32.const 4))
    (i32.store8 offset=24 (i32.const 96) (i32.const 1))
    (i64.store offset=32 (i32.const 96) (i64.const 2))

    (call $ret (i32.const 152))
    (call $ret (i32.const 208))
    i32.const 64
  )
)
