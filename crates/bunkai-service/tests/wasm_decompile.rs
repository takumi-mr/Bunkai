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
    assert!(text.contains("while (local_1 != 0)"), "{text}");
    assert!(
        text.contains("local_2 = local_2 + __wasm_i32_load(local_0 + (local_3 << 2), 0);"),
        "{text}"
    );
    assert!(text.contains("local_3 = local_3 + 1;"), "{text}");
    assert!(text.contains("if (local_3 >= local_1)"), "{text}");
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

#[test]
fn keeps_the_zero_of_a_local_only_where_it_can_be_read() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32) (result i32) (local i32 i32 i32)
            ;; 1 is set on one way only, 2 on every way, 3 is not used
            i32.const 7 local.set 2
            (if (local.get 0) (then i32.const 5 local.set 1 i32.const 6 local.set 2))
            local.get 1 local.get 2 i32.add))
    "#,
        "test",
    );
    let text = &result.text;
    assert!(text.contains("local_1 = 0;"), "{text}");
    assert!(!text.contains("local_2 = 0;"), "{text}");
    assert!(!text.contains("local_3"), "{text}");
}

#[test]
fn keeps_the_zero_of_a_local_that_a_loop_reads_before_it_sets_it() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32) (result i32) (local i32)
            (loop $again
              local.get 1 i32.const 1 i32.add local.set 1
              local.get 1 local.get 0 i32.lt_u br_if $again)
            local.get 1))
    "#,
        "test",
    );
    assert!(result.text.contains("local_1 = 0;"), "{}", result.text);
}

#[test]
fn writes_branches_without_empty_arms_and_labels_nothing_jumps_to() {
    let result = decompile(
        r#"
        (module
          (func $f (param i32))
          (func $test (param i32 f32)
            (block $done
              local.get 0 br_if $done
              i32.const 1 call $f)
            (block $done
              local.get 1 f32.const 1 f32.lt br_if $done
              i32.const 2 call $f)))
    "#,
        "test",
    );
    let text = &result.text;
    assert!(!text.contains("else"), "{text}");
    assert!(!text.contains("loc_"), "{text}");
    assert!(
        text.contains("if (local_0 == 0)") || text.contains("if (!local_0)"),
        "{text}"
    );
    // the opposite of `<` is not `>=` for a NaN
    assert!(text.contains("if (!("), "{text}");
}

#[test]
fn subtracts_instead_of_adding_a_negative_number() {
    let result = decompile(
        r#"
        (module
          (func $test (param i32 i64) (result i32) (local i32)
            local.get 0 i32.const -8 i32.add local.set 0
            local.get 1 i64.const -1 i64.add local.set 1
            ;; as large in 64 bits: not a negative number
            local.get 1 i64.const 0xfffffff8 i64.add local.set 1
            ;; mixed bits, not an offset
            local.get 0 i32.const 0x9e3779b9 i32.add local.set 0
            ;; the constant is used twice
            local.get 0 i32.const -4 local.tee 2 i32.add local.set 0
            local.get 0 i32.const -1 i32.gt_s
            local.get 1 i64.const -5 i64.lt_s i32.add
            i64.const 5 local.get 1 i64.shr_s i32.wrap_i64 i32.add
            local.get 2 i32.add))
    "#,
        "test",
    );
    let text = &result.text;
    for part in [
        "local_0 = local_0 - 8;",
        "local_1 = local_1 - 1;",
        "local_1 + 0xfffffff8",
        "local_0 + 0x9e3779b9",
        "local_2 = 0xfffffffc;",
        "(int32_t)local_0 > -1",
        "(int64_t)local_1 < -5",
        // `5 >> n` would shift an `int`
        "(int64_t)5 >>",
    ] {
        assert!(text.contains(part), "missing {part}\n{text}");
    }
}

/// Every way out of the function goes through the lines that put the stack pointer back.
#[test]
fn repeats_the_end_of_the_function_instead_of_jumping_to_it() {
    let result = decompile(
        r#"
        (module
          (global $sp (mut i32) (i32.const 1024))
          (memory 1)
          (func $a (param i32) (result i32) local.get 0)
          (func $tail (param i32))
          (func $test (param i32)
            global.get $sp i32.const -16 i32.add global.set $sp
            (block $done
              (block $shared
                (block $two
                  (block $one
                    local.get 0 br_table $one $two $done)
                  i32.const 1 call $a br_if $shared
                  i32.const 2 call $a br_if $done
                  i32.const 3 call $tail
                  br $shared)
                i32.const 4 call $a br_if $done
                i32.const 5 call $a br_if $shared
                i32.const 6 call $tail
                br $done)
              i32.const 7 call $tail)
            global.get $sp i32.const 16 i32.add global.set $sp))
    "#,
        "test",
    );
    let text = &result.text;
    assert!(!text.contains("goto"), "{text}");
    assert!(text.contains("global_0 = global_0 - 0x10;"), "{text}");
    // only the end is repeated: not the calls
    for n in 1..=7 {
        assert_eq!(text.matches(&format!("({n})")).count(), 1, "{n}\n{text}");
    }
}

#[test]
fn does_not_repeat_an_end_that_does_work() {
    let result = decompile(
        r#"
        (module
          (func $f (param i32) (result i32) local.get 0)
          (func $test (param i32) (result i32)
            (block $done
              (block $two
                (block $one
                  local.get 0 br_table $one $two $done)
                i32.const 1 call $f br_if $done
                i32.const 2 call $f drop br $done)
              i32.const 3 call $f br_if $done
              i32.const 4 call $f drop)
            i32.const 5 call $f))
    "#,
        "test",
    );
    let text = &result.text;
    for n in 1..=5 {
        assert_eq!(text.matches(&format!("({n})")).count(), 1, "{n}\n{text}");
    }
}

const EXCEPTIONS: &str = r#"
    (module
      (tag $error (param i32 i64))
      (tag $empty)
      (func $work (param i32) (result i32) local.get 0)
      (func $done (param i32))
      (func $legacy (param i32) (result i32) (local i64)
        try (result i32)
          local.get 0
          call $work
        catch $error
          local.set 1
          call $done
          i32.const 1
        catch $empty
          i32.const 2
        catch_all
          i32.const 3
          call $done
          rethrow 0
        end)
      (func $throws (param i32)
        local.get 0
        i32.eqz
        (if (then i32.const 5 i64.const 6 throw $error))
        local.get 0
        call $done)
      (func $table (param i32) (result i32)
        (block $h (result i32 i64)
          (try_table (result i32) (catch $error $h)
            local.get 0
            call $work)
          return)
        drop)
      (func $all (param i32)
        (block $h (result exnref)
          (try_table (catch_all_ref $h)
            local.get 0
            call $done)
          return)
        i32.const 9
        call $done
        throw_ref)
      (func $nested (param i32)
        try
          try
            i32.const 10
            call $done
            try
              i32.const 11
              call $done
            delegate 1
            try
              i32.const 12
              call $done
            delegate 2
          catch $empty
            i32.const 13
            call $done
          end
        catch_all
          i32.const 14
          call $done
        end)
      (func $loop (param i32)
        loop $again
          try
            local.get 0
            call $work
            br_if $again
          catch_all
            local.get 0
            call $done
            br $again
          end
        end)
      (func $dead (param i32)
        try
          local.get 0
          throw $empty
        catch $empty
        end
        local.get 0
        call $done))
"#;

/// The lines of the body, without the declarations, joined by spaces.
fn flat(name: &str) -> String {
    let text = decompile(EXCEPTIONS, name).text;
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    lines.join(" ")
}

#[test]
fn writes_catch_clauses_with_the_values_of_the_exception() {
    let text = flat("legacy");
    assert!(
        text.contains(
            "try { s0_i32 = work(local_0); } catch (error ex) { \
             local_1 = __wasm_exception_value(ex, 1); \
             done(__wasm_exception_value(ex, 0)); s0_i32 = 1; } \
             catch (empty) { s0_i32 = 2; } \
             catch (... ex2) { done(3); throw ex2; } return s0_i32;"
        ),
        "{text}"
    );
    let text = flat("throws");
    assert!(
        text.contains("if (local_0 == 0) { throw error(5, 6); } done(local_0);"),
        "{text}"
    );
}

#[test]
fn writes_try_table_like_the_older_form() {
    let text = flat("table");
    assert!(
        text.contains("try { s0_i32 = work(local_0); } catch (error ex) {"),
        "{text}"
    );
    assert!(text.contains("return __wasm_exception_value(ex, 0); } return s0_i32;"));
    let text = flat("all");
    assert!(
        text.contains(
            "try { done(local_0); } catch (... ex) { \
             s0_ref = __wasm_exception_ref(ex); done(9); throw s0_ref; } return;"
        ),
        "{text}"
    );
}

#[test]
fn tells_which_handlers_a_delegate_skips() {
    let text = flat("nested");
    assert!(
        text.contains(
            "try { try { done(0xa); \
             try { done(0xb); } catch (...) { __wasm_delegate(1); } \
             try { done(0xc); } catch (...) { __wasm_delegate_to_caller(); } \
             } catch (empty) { done(0xd); } } catch (...) { done(0xe); } return;"
        ),
        "{text}"
    );
}

#[test]
fn keeps_try_apart_from_the_control_flow_around_it() {
    let text = flat("loop");
    assert!(!text.contains("goto"), "{text}");
    assert!(
        text.contains("catch (...) { done(local_0); continue; }"),
        "{text}"
    );
    // what follows the `try` is reached only through the clause
    let text = flat("dead");
    assert!(
        text.contains("throw empty(); } catch (empty) { done(local_0); return; }"),
        "{text}"
    );
}
