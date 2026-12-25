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
        // relaxed SIMD
        wat::parse_str(
            "(module (func (param v128) local.get 0 local.get 0 i8x16.relaxed_swizzle drop))",
        )
        .unwrap(),
        b"\0asm\x0d\x00\x01\x00".to_vec(), // Empty component.
    ] {
        let error = Binary::load("invalid.wasm", wasm, &LoadOptions::default()).unwrap_err();
        assert!(error.to_string().contains("WebAssembly"), "{error}");
    }
}

/// The instructions where an exception raised in each block with a call can continue.
fn handlers_of_calls(p: &Program, name: &str) -> Vec<Vec<String>> {
    let func = p.functions.values().find(|f| f.name == name).unwrap();
    let called = |b: &&bunkai_core::BasicBlock| b.insns.iter().any(|i| i.flow == Flow::Call);
    func.blocks
        .iter()
        .filter(called)
        .map(|b| {
            let at = |t: &u64| func.insns().find(|i| i.addr == *t).unwrap();
            b.handlers
                .iter()
                .map(|t| format!("{} {}", at(t).mnemonic, at(t).op_str))
                .collect()
        })
        .collect()
}

#[test]
fn try_table_leads_to_the_labels_outside_it() {
    let p = Program::analyze(load(
        r#"
        (module
          (type $payload (func (param i32)))
          (import "env" "imported" (tag $imported (type $payload)))
          (tag $own (export "own") (type $payload))
          (tag $plain)
          (func $may_throw)
          (func $test (result i32)
            (block $all
              (block $caught (result i32)
                (try_table (catch $own $caught) (catch_all $all)
                  call $may_throw
                  (block nop)
                  i32.const 7
                  throw $own)
                i32.const 1)
              return)
            i32.const 2)
          (func $again (result exnref)
            (block $ref (result exnref)
              (try_table (result i32) (catch_all_ref $ref)
                i32.const 3)
              unreachable)
            throw_ref))
    "#,
    ))
    .unwrap();
    let image = p.bin.wasm.as_ref().unwrap();
    let names: Vec<_> = image.tags.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["imported", "own", "plain"]);
    assert_eq!(p.bin.imports[0].slot, image.tags[0].addr);
    assert_eq!(p.bin.exports[0].addr, image.tags[1].addr);

    let test = p.functions.values().find(|f| f.name == "test").unwrap();
    let op = |name| test.insns().find(|i| i.mnemonic == name).unwrap();
    assert_eq!(op("try_table").op_str, "(catch 1 0) (catch_all 1)");
    assert_eq!(op("throw").flow, Flow::Halt);
    assert_eq!(p.xrefs_from[&op("throw").addr][0].to, image.tags[1].addr);
    // the ends of the two blocks that the labels name
    let caught = p.bin.handlers.iter().find(|h| h.catch.is_some()).unwrap();
    assert_eq!(caught.catch.as_deref(), Some("own"));
    assert_eq!(caught.start, op("try_table").end());
    let throwing = test
        .blocks
        .iter()
        .find(|b| b.insns.last().unwrap().mnemonic == "throw");
    let throwing = throwing.unwrap();
    assert!(throwing.succs.is_empty());
    assert_eq!(throwing.handlers.len(), 2);
    let after = |addr: u64| test.insns().find(|i| i.addr > addr).unwrap();
    assert_eq!(after(caught.target).mnemonic, "return");
    let all = throwing.handlers.iter().max().unwrap();
    assert_eq!(after(*all).op_str, "2");

    let again = p.functions.values().find(|f| f.name == "again").unwrap();
    let throw_ref = again.insns().find(|i| i.mnemonic == "throw_ref").unwrap();
    assert_eq!(throw_ref.flow, Flow::Halt);
    assert!(again.insns().any(|i| i.op_str == "i32 (catch_all_ref 0)"));
}

#[test]
fn legacy_try_leads_to_its_catches() {
    let p = Program::analyze(load(
        r#"
        (module
          (tag $a (param i32))
          (tag $b)
          (func $may_throw)
          (func $test
            try
              call $may_throw
              i32.const 1
              drop
            catch $a
              drop
              i64.const 10
              drop
            catch $b
              i64.const 20
              drop
            catch_all
              rethrow 0
            end
            i32.const 5
            drop))
    "#,
    ))
    .unwrap();
    assert_eq!(
        handlers_of_calls(&p, "test"),
        [["drop ", "i64.const 20", "rethrow 0"]]
    );
    let caught: Vec<_> = p.bin.handlers.iter().map(|h| h.catch.as_deref()).collect();
    assert_eq!(caught, [Some("a"), Some("b"), None]);
    let test = p.functions.values().find(|f| f.name == "test").unwrap();
    // a part that finishes continues after the whole `try`, not in the next part
    let end = test.insns().find(|i| i.mnemonic == "end").unwrap().addr;
    let parts = test.insns().filter(|i| i.mnemonic.starts_with("catch"));
    let continued: Vec<_> = parts.map(|i| (i.flow, i.target)).collect();
    assert_eq!(continued, [(Flow::Jump, Some(end)); 3]);
    let rethrow = test.insns().find(|i| i.mnemonic == "rethrow").unwrap();
    assert_eq!(rethrow.flow, Flow::Halt);
    // the bodies of the catches are not protected by this `try`
    let block = test.blocks.iter().find(|b| b.start == rethrow.addr);
    assert!(block.unwrap().handlers.is_empty());
}

#[test]
fn delegate_skips_the_handlers_between() {
    let p = Program::analyze(load(
        r#"
        (module
          (func $may_throw)
          (func $test
            try
              call $may_throw
              try
                call $may_throw
                try
                  call $may_throw
                  try
                    call $may_throw
                  delegate 0
                  call $may_throw
                delegate 1
                call $may_throw
              catch_all
                i32.const 2
                drop
                try
                  call $may_throw
                delegate 0
              end
            catch_all
              i32.const 1
              drop
            end
            try
              try
                call $may_throw
              delegate 1
            catch_all
              i32.const 3
              drop
            end))
    "#,
    ))
    .unwrap();
    let outer = vec!["i32.const 1".to_string()];
    let both = vec!["i32.const 2".to_string(), "i32.const 1".to_string()];
    assert_eq!(
        handlers_of_calls(&p, "test"),
        [
            outer.clone(),
            both.clone(),
            // three calls in a block, delegated past the inner `try`: one of them through
            // another delegate
            outer.clone(),
            both,
            // already in the inner catch, which its own `try` does not protect
            outer,
            // delegated to the caller
            vec![],
        ]
    );
}

#[test]
fn a_constant_refers_to_the_last_segment_that_sets_the_address() {
    let p = Program::analyze(load(
        r#"
        (module
          (import "env" "base" (global $base i32))
          (memory 1)
          (data (i32.const 0) "hidden")
          (data (global.get $base) "somewhere")
          (data (i32.const 64) "a long first text")
          (data (i32.const 70) "SECOND")
          (data (i32.const 72) "x")
          (func $test
            i32.const 0 drop
            i32.const 64 drop
            i32.const 71 drop
            i32.const 72 drop
            i32.const 77 drop
            i32.const 81 drop))
    "#,
    ))
    .unwrap();
    let func = p.functions.values().next().unwrap();
    let read: Vec<_> = func
        .insns()
        .filter(|i| i.mnemonic == "i32.const")
        .map(|i| i.mem_ref.map(|r| p.bin.read(r, 1).unwrap()[0] as char))
        .collect();
    assert_eq!(
        read,
        [None, Some('a'), Some('E'), Some('x'), Some('t'), None]
    );
}

#[test]
fn a_delegate_can_lead_back_into_a_try_that_the_one_around_it_skips() {
    let p = Program::analyze(load(
        r#"
        (module
          (func $may_throw)
          (func $test
            try
              i32.const 9
              drop
              try
                call $may_throw
                try
                  call $may_throw
                delegate 1
                call $may_throw
              delegate 1
              call $may_throw
            catch_all
              i32.const 1
              drop
            end))
    "#,
    ))
    .unwrap();
    let caught = vec!["i32.const 1".to_string()];
    let caller = Vec::<String>::new();
    assert_eq!(
        handlers_of_calls(&p, "test"),
        [caller.clone(), caught.clone(), caller, caught]
    );
}
