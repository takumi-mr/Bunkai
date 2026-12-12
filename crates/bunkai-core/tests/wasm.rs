use bunkai_core::{Arch, Binary, Flow, Format, LoadOptions, Program, XrefKind};

fn load(source: &str) -> Binary {
    Binary::load(
        "test.wasm",
        wat::parse_str(source).unwrap(),
        &LoadOptions::default(),
    )
    .unwrap()
}

#[test]
fn loads_sections_symbols_and_resolves_references() {
    let p = Program::analyze(load(
        r#"
        (module
          (type $sink (func (param i32)))
          (import "env" "log" (func $log (type $sink)))
          (import "env" "base" (global i32))
          (memory (export "memory") 1)
          (global $counter (mut i32) (i32.const 99))
          (export "counter" (global $counter))
          (data (i32.const 128) "Hello Wasm\00")
          (data "passive data\00")
          (func $init (export "entry")
            i32.const 128
            call $log
            global.get $counter
            global.set $counter
            call $helper)
          (func $helper)
          (start $init))
    "#,
    ))
    .unwrap();
    let image = p.bin.wasm.as_ref().unwrap();
    assert_eq!(p.bin.info.format, Format::Wasm);
    assert_eq!(p.bin.info.arch, Arch::Wasm);
    assert_eq!(p.bin.info.libraries, ["env"]);
    assert_eq!(p.bin.imports.len(), 2);
    assert_eq!(p.bin.exports.len(), 3);
    assert_eq!(image.types[0].params().len(), 1);
    assert_eq!(image.memories[0].initial, 1);
    assert!(image.globals[0].init.is_none());
    assert!(image.globals[1].ty.mutable);
    assert_eq!(image.data[0].offset, Some(128));
    assert_eq!(image.data[1].memory_index, None);
    let init = &p.functions[&p.bin.info.entry];
    assert_eq!(init.name, "init");
    let helper = p.functions.values().find(|f| f.name == "helper").unwrap();
    let log = p.bin.imports[0].slot;
    assert!(init.calls.contains(&helper.addr));
    assert!(init.calls.contains(&log));
    let call = init.insns().find(|i| i.target == Some(log)).unwrap();
    assert_eq!(p.xrefs_from[&call.addr][0].kind, XrefKind::Call);
    let text = p.strings.iter().find(|s| s.value == "Hello Wasm").unwrap();
    let constant = init.insns().find(|i| i.mnemonic == "i32.const").unwrap();
    assert_eq!(p.xrefs_from[&constant.addr][0].to, text.addr);
    let global = image.globals[1].addr;
    for insn in init.insns().filter(|i| i.mnemonic.starts_with("global.")) {
        assert_eq!(p.xrefs_from[&insn.addr][0].to, global);
    }
    let first = init.insns().next().unwrap();
    assert_eq!(p.bin.offset_to_addr(first.addr), Some(first.addr));
    assert_eq!(
        p.bin.read(first.addr, first.size as usize).unwrap(),
        first.bytes
    );
}

#[test]
fn structured_control_flow_resolves_loop_if_and_table_labels() {
    let p = Program::analyze(load(
        r#"
        (module
          (func $test (param i32)
            (block $done
              (loop $again
                local.get 0
                (if
                  (then
                    local.get 0
                    br_if $again)
                  (else
                    nop))
                (block $inner
                  local.get 0
                  br_table $inner $done $inner)
                br $done))
            nop))
    "#,
    ))
    .unwrap();
    let func = p.functions.values().next().unwrap();
    let insns: Vec<_> = func.insns().collect();
    let op = |name| insns.iter().copied().find(|i| i.mnemonic == name).unwrap();
    assert_eq!(op("if").flow, Flow::CondJump);
    assert_eq!(op("if").target, Some(op("else").end()));
    assert_eq!(op("br_if").target, Some(op("loop").end()));
    assert_eq!(op("br_table").targets.len(), 2);
    assert_eq!(op("br_table").op_str, "[0, 2], default 0");
    let table = func
        .blocks
        .iter()
        .find(|b| b.insns.last().unwrap().addr == op("br_table").addr)
        .unwrap();
    assert_eq!(table.succs, op("br_table").targets);
    assert!(
        table
            .succs
            .iter()
            .all(|target| func.blocks.iter().any(|b| b.start == *target))
    );
    assert_eq!(insns.last().unwrap().flow, Flow::Ret);
}

#[test]
fn indirect_candidates_require_matching_signature_and_a_static_table() {
    let p = Program::analyze(load(
        r#"
        (module
          (type $expected (func (result i32)))
          (type $equivalent (func (result i32)))
          (table $private 3 funcref)
          (table $exported (export "public") 1 funcref)
          (table $mutable 1 funcref)
          (func $right (type $equivalent) i32.const 1)
          (func $wrong (result i64) i64.const 2)
          (func $overwritten (type $equivalent) i32.const 3)
          (elem (table $private) (i32.const 0) func $wrong $right $overwritten)
          (elem (table $private) (i32.const 2) funcref (ref.null func))
          (elem (table $exported) (i32.const 0) func $right)
          (elem (table $mutable) (i32.const 0) func $right)
          (func $change i32.const 0 ref.null func table.set $mutable)
          (func $caller
            i32.const 0 call_indirect $private (type $expected) drop
            i32.const 0 call_indirect $exported (type $expected) drop
            i32.const 0 call_indirect $mutable (type $expected) drop))
    "#,
    ))
    .unwrap();
    let caller = p.functions.values().find(|f| f.name == "caller").unwrap();
    let right = p.functions.values().find(|f| f.name == "right").unwrap();
    assert_eq!(caller.calls, [right.addr]);
    let mut calls = caller.insns().filter(|i| i.flow == Flow::IndirectCall);
    assert_eq!(p.xrefs_from[&calls.next().unwrap().addr][0].to, right.addr);
    assert!(calls.all(|insn| !p.xrefs_from.contains_key(&insn.addr)));
}

#[test]
fn invalid_and_unsupported_modules_report_load_errors() {
    for wasm in [
        b"\0asm".to_vec(),
        wat::parse_str("(module (func br 9))").unwrap(),
        wat::parse_str("(module (func (result i32)))").unwrap(),
        wat::parse_str("(module (func v128.const i32x4 0 0 0 0 drop))").unwrap(),
        b"\0asm\x0d\x00\x01\x00".to_vec(), // Empty component.
    ] {
        let error = Binary::load("invalid.wasm", wasm, &LoadOptions::default()).unwrap_err();
        assert!(error.to_string().contains("WebAssembly"), "{error}");
    }
}
