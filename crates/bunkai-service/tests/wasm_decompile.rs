use bunkai_core::{Binary, LoadOptions, Program};
use bunkai_service::decompile::{Rendered, render};

fn decompile(source: &str, name: &str) -> Rendered {
    let bytes = wat::parse_str(source).unwrap();
    let binary = Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap();
    let p = Program::analyze(binary).unwrap();
    let f = p.functions.values().find(|f| f.name == name).unwrap();
    let lang = bunkai_lang::select(&p, None).unwrap();
    let result = render(&p, f, lang, Default::default(), &|_| None, &[]).unwrap();
    let undefined = bunkai_decomp::undefined_vars(&result.functions[0]);
    assert!(undefined.is_empty(), "{undefined:?}\n{}", result.text);
    assert_eq!(result.text.lines().count(), result.lines.len());
    assert!(
        result
            .lines
            .iter()
            .flatten()
            .all(|a| f.insns().any(|i| i.addr == *a))
    );
    result
}

#[test]
fn arithmetic_and_calls_preserve_value_types_and_side_effects() {
    let result = decompile(
        r#"
        (module
          (func $effect (param i32) (result i32) local.get 0)
          (func $test (param i32 i32) (result i32)
            local.get 0 call $effect drop
            local.get 0 local.get 1 i32.add))
    "#,
        "test",
    );
    assert!(result.text.contains("effect("), "{}", result.text);
    assert!(result.text.contains(" + "), "{}", result.text);
    assert!(result.text.contains("return"), "{}", result.text);
    assert!(result.lines.iter().flatten().count() >= 4);
}

#[test]
fn carries_multiple_results_to_a_nonlocal_label() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32) (result i32 i64)
            (block $done (result i32 i64)
              i32.const 44
              i32.const 7
              i64.const 8
              local.get 0
              br_if $done
              drop drop drop
              i32.const 9 i64.const 10)))
    "#,
        "test",
    );
    assert!(result.text.contains("if ("), "{}", result.text);
    assert!(result.text.contains("s0_i32 = s1_i32"), "{}", result.text);
    assert!(result.text.contains("s1_i64 = s2_i64"), "{}", result.text);
    assert!(result.text.contains("__wasm_tuple"), "{}", result.text);
}

#[test]
fn structures_loops_switch_and_if_else() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32) (result i32)
            (block $done
              (loop $again
                (block $step
                  local.get 0
                  br_table $done $step $done)
                local.get 0 i32.const 1 i32.sub local.set 0
                br $again))
            local.get 0
            (if (result i32)
              (then i32.const 11)
              (else i32.const 22))))
    "#,
        "test",
    );
    for part in ["while (", "switch (", "case 1:", "default:", "if (", "else"] {
        assert!(
            result.text.contains(part),
            "missing {part}\n{}",
            result.text
        );
    }
}

#[test]
fn preserves_operations_that_can_trap_even_if_their_result_is_dropped() {
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $test (param i32)
            i32.const 1 local.get 0 i32.div_s drop
            local.get 0 i32.load offset=4 drop
            unreachable))
    "#,
        "test",
    );
    for intrinsic in [
        "__wasm_i32_div_s",
        "__wasm_i32_load(s0_i32, 4)",
        "__wasm_unreachable",
    ] {
        assert!(result.text.contains(intrinsic), "{}", result.text);
    }
}

#[test]
fn renders_scalar_memory_operands_as_byte_offsets_and_alignment() {
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $test (param i32 i64)
            local.get 0 i32.load8_s offset=4 drop
            local.get 0 i64.load32_u offset=4294967295 align=2 drop
            local.get 0 f32.load drop
            local.get 0 local.get 1 i64.store16 offset=8 align=1))
    "#,
        "test",
    );
    for intrinsic in [
        "__wasm_i32_load8_s(s0_i32, 4)",
        "__wasm_i64_load32_u(s0_i32, 0xffffffff, 2)",
        "__wasm_f32_load(s0_i32, 0)",
        "__wasm_i64_store16(s0_i32, s1_i64, 8, 1)",
    ] {
        assert!(result.text.contains(intrinsic), "{}", result.text);
    }
}
