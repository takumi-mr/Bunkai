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
    assert!(result.lines.iter().flatten().count() >= 2);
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
        "__wasm_i32_load(local_0, 4)",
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
        "__wasm_i32_load8_s(local_0, 4)",
        "__wasm_i64_load32_u(local_0, 0xffffffff, 2)",
        "__wasm_f32_load(local_0, 0)",
        "__wasm_i64_store16(local_0, local_1, 8, 1)",
    ] {
        assert!(result.text.contains(intrinsic), "{}", result.text);
    }
}

#[test]
fn folds_stack_temporaries_into_expressions() {
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $sum (param i32 i32) (result i32) (local i32 i32)
            (block $done
              (loop $again
                local.get 1 i32.eqz br_if $done
                local.get 2
                local.get 0 local.get 3 i32.const 2 i32.shl i32.add i32.load
                i32.add local.set 2
                local.get 3 i32.const 1 i32.add local.set 3
                local.get 3 local.get 1 i32.lt_u br_if $again))
            local.get 2))
    "#,
        "sum",
    );
    let text = &result.text;
    assert!(text.contains("if (local_1 == 0)"), "{text}");
    assert!(
        text.contains("local_2 = local_2 + __wasm_i32_load(local_0 + (local_3 << 2), 0);"),
        "{text}"
    );
    assert!(text.contains("local_3 = local_3 + 1;"), "{text}");
    assert!(text.contains("if (local_3 < local_1)"), "{text}");
    assert!(text.contains("return local_2;"), "{text}");
    assert!(!text.contains("s0_i32"), "{text}");
}

#[test]
fn keeps_the_order_of_effects_when_folding() {
    // `a` (a load) must not move past the store, and the calls must run in order
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $f (param i32) (result i32) local.get 0)
          (func $test (param i32) (result i32)
            local.get 0 i32.load
            local.get 0 i32.const 7 i32.store
            call $f
            local.get 0 call $f
            i32.add))
    "#,
        "test",
    );
    let text = &result.text;
    let load = text.find("__wasm_i32_load").expect(text);
    let store = text.find("__wasm_i32_store").expect(text);
    assert!(load < store, "{text}");
    let calls: Vec<_> = text.match_indices("f(").map(|(i, _)| i).collect();
    assert!(calls.len() >= 2 && calls[0] < calls[1], "{text}");
}

#[test]
fn writes_conversions_and_comparisons_as_c() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32 i64 f64) (result i64)
            local.get 0 local.get 0 i32.lt_s drop
            local.get 0 i32.eqz drop
            local.get 2 f64.neg drop
            local.get 1 i32.wrap_i64 drop
            local.get 0 local.get 0 i32.shr_s drop
            local.get 0 i64.extend_i32_s))
    "#,
        "test",
    );
    let text = &result.text;
    assert!(
        text.contains("(int32_t)local_0 < (int32_t)local_0"),
        "{text}"
    );
    assert!(text.contains("local_0 == 0"), "{text}");
    assert!(text.contains("-local_2"), "{text}");
    assert!(text.contains("(uint32_t)local_1"), "{text}");
    assert!(text.contains("(uint64_t)(int32_t)local_0"), "{text}");
    assert!(!text.contains("__wasm_i32_lt_s"), "{text}");
}

#[test]
fn reads_the_local_a_tee_wrote_instead_of_the_temporary() {
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $test (param i32) (result i32) (local i32)
            local.get 0 i32.load offset=4 local.tee 1
            i32.load16_u offset=8
            local.get 1 i32.add))
    "#,
        "test",
    );
    let text = &result.text;
    assert!(
        text.contains("local_1 = __wasm_i32_load(local_0, 4);"),
        "{text}"
    );
    assert!(
        text.contains("return __wasm_i32_load16_u(local_1, 8) + local_1;"),
        "{text}"
    );
    assert!(!text.contains("s0_i32"), "{text}");
}
