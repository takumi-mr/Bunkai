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
    // the results go where the label takes them, without the operand that was below them
    assert!(result.text.contains("s0_i32 = 7;"), "{}", result.text);
    assert!(result.text.contains("s1_i64 = 8;"), "{}", result.text);
    assert!(!result.text.contains("0x2c"), "{}", result.text);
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
              (then i32.const 11 call $f)
              (else i32.const 22 call $f)))
          (func $f (param i32) (result i32) local.get 0))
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
          (func $i (param i32))
          (func $f (param f64))
          (func $test (param i32 i64 f64) (result i64)
            local.get 0 local.get 0 i32.lt_s call $i
            local.get 0 i32.eqz call $i
            local.get 2 f64.neg call $f
            local.get 1 i32.wrap_i64 call $i
            local.get 0 local.get 0 i32.shr_s call $i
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
          (global $count (mut i64) (i64.const 1024))
          (memory 1)
          (func $a (param i32) (result i32) local.get 0)
          (func $tail (param i32))
          (func $test (param i32)
            global.get $count i64.const -16 i64.add global.set $count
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
            global.get $count i64.const 16 i64.add global.set $count))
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

const ACROSS_BLOCKS: &str = r#"
    (module
      (memory 1)
      (tag $error)
      (func $get (result i32) i32.const 1)
      (func $work)
      (func $use (param i32))
      (func $use2 (param i32 i32))
      (func $drops (param i32)
        call $get
        drop
        local.get 0
        i32.const 1
        i32.add
        drop
        (if (local.get 0) (then call $work))
        local.get 0
        call $use)
      (func $flag (param i32)
        local.get 0
        i32.load
        local.tee 0
        i32.const 7
        i32.const 8
        local.get 0
        select
        call $use2)
      (func $assigns (param i32) (result i32) (local i32)
        (if (result i32) (local.get 0) (then call $get) (else call $work i32.const 5))
        local.set 1
        (loop $again
          local.get 1
          call $use
          local.get 1
          br_if $again)
        local.get 1)
      (func $selects (param i32)
        local.get 0
        i32.load offset=4
        (if (result i32) (local.get 0)
          (then local.get 0 i32.load offset=8)
          (else i32.const 5))
        call $use2)
      (func $effects (param i32)
        (if (result i32) (local.get 0) (then call $get) (else i32.const 5))
        call $use)
      (func $forward (param i32 i32)
        local.get 0
        i32.const 12
        i32.add
        (if (local.get 1) (then call $work))
        call $use)
      (func $changed (param i32 i32)
        local.get 0
        i32.const 12
        i32.add
        (if (local.get 1) (then call $get local.set 0))
        local.get 0
        call $use2)
      (func $order (param i32 i32)
        local.get 0
        i32.load
        (if (local.get 1) (then call $work))
        call $use)
      (func $copy (param i32) (result i32)
        call $get
        local.tee 0
        local.get 0
        i32.load
        local.tee 0
        call $use2
        local.get 0)
      (func $memory (param i32)
        local.get 0 i32.const 1 i32.const 2 memory.copy
        local.get 0 i32.const 3 i32.const 4 memory.fill
        memory.size
        call $use)
      ;; the clause can run after the body changed the local
      (func $clause (param i32) (result i32)
        local.get 0
        try
          call $get
          local.set 0
          call $work
          i32.const 0
          return
        catch_all
        end)
      ;; the clause must see the parameter if `$work` throws
      (func $late (param i32) (result i32)
        try
          (if (result i32) (call $get) (then call $get) (else call $work i32.const 5))
          call $work
          local.set 0
          local.get 0
          call $use
        catch_all
        end
        local.get 0)
      ;; the clause must see the first value if `$work` throws
      (func $repeats (param i32) (result i32)
        try
          call $get
          local.tee 0
          call $work
          local.get 0
          i32.load
          local.tee 0
          call $use2
        catch_all
        end
        local.get 0))
"#;

fn across(name: &str) -> String {
    let text = decompile(ACROSS_BLOCKS, name).text;
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    lines.join(" ")
}

#[track_caller]
fn has(text: &str, part: &str) {
    assert!(text.contains(part), "missing {part}\n{text}");
}

#[test]
fn drops_values_that_nothing_uses() {
    let text = across("drops");
    has(&text, "{ get(); if (local_0) { work(); } use(local_0);");
}

#[test]
fn folds_values_into_the_condition_of_a_select() {
    let text = across("flag");
    has(&text, "local_0 = __wasm_i32_load(local_0, 0);");
    has(&text, "use2(local_0, (local_0 ? 7 : 8));");
}

#[test]
fn sets_the_local_where_the_value_comes_from() {
    let text = across("assigns");
    has(&text, "local_1 = get(); } else { work(); local_1 = 5; }");
    assert!(!text.contains("s0_i32"), "{text}");
}

#[test]
fn writes_a_branch_between_two_values_as_a_conditional_expression() {
    let text = across("selects");
    has(
        &text,
        "use2(__wasm_i32_load(local_0, 4), (local_0 ? __wasm_i32_load(local_0, 8) : 5));",
    );
    // a call is easier to see in a branch
    let text = across("effects");
    has(&text, "s0_i32 = get(); } else { s0_i32 = 5; } use(s0_i32);");
}

#[test]
fn folds_values_into_later_blocks_only_if_they_stay_the_same() {
    has(&across("forward"), "work(); } use(local_0 + 0xc);");
    let text = across("changed");
    has(&text, "s0_i32 = local_0 + 0xc;");
    has(&text, "use2(s0_i32, local_0);");
    // the call can write to the memory
    let text = across("order");
    has(&text, "s0_i32 = __wasm_i32_load(local_0, 0); if (local_1)");
}

#[test]
fn does_not_copy_a_temporary_to_a_local_that_is_overwritten() {
    let text = across("copy");
    has(
        &text,
        "s0_i32 = get(); local_0 = __wasm_i32_load(s0_i32, 0); use2(s0_i32, local_0);",
    );
}

#[test]
fn leaves_out_the_index_of_the_first_memory() {
    let text = across("memory");
    has(&text, "__wasm_memory_copy(local_0, 1, 2);");
    has(&text, "__wasm_memory_fill(local_0, 3, 4);");
    has(&text, "use(__wasm_memory_size());");
}

#[test]
fn keeps_what_the_clause_of_a_try_can_see() {
    let text = across("clause");
    has(&text, "s0_i32 = local_0;");
    has(&text, "return s0_i32;");
    let text = across("late");
    has(&text, "work(); local_0 = s0_i32; use(local_0);");
    let text = across("repeats");
    has(&text, "local_0 = s0_i32; work();");
}

const FRAMES: &str = r#"
    (module
      (memory 1)
      (tag $error)
      (global $sp (mut i32) (i32.const 1024))
      (func $init (param i32))
      (func $use (param i32))
      (func $get (result i32) i32.const 1)
      (func $passes (param i32) (result i32) (local i32)
        global.get $sp i32.const 32 i32.sub local.tee 1 global.set $sp
        local.get 1 local.get 0 i32.store
        local.get 1 i32.const 12 i32.add call $init
        local.get 1 i64.load8_s offset=16 i32.wrap_i64 call $use
        local.get 1 i32.load offset=12 local.set 0
        local.get 1 i32.load call $use
        local.get 1 i32.const 32 i32.add global.set $sp
        local.get 0)
      ;; two ways out, and the pointer goes back by subtracting a negative number
      (func $twice (param i32) (local i32)
        global.get $sp i32.const 64 i32.sub local.tee 1 global.set $sp
        local.get 1 call $init
        (if (local.get 0) (then
          local.get 1 i32.const -64 i32.sub global.set $sp
          return))
        local.get 1 i32.load offset=8 call $use
        local.get 1 i32.const -64 i32.sub global.set $sp)
      ;; calls nothing, so the pointer stays where it is
      (func $leaf (param i32) (result i32) (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 1
        local.get 0 i32.store offset=12
        local.get 1 i32.load offset=12)
      (func $index (param i32) (result i32) (local i32)
        global.get $sp i32.const 32 i32.sub local.tee 1 global.set $sp
        local.get 1 i32.const 16 i32.add call $init
        local.get 1 local.get 0 i32.add i32.load8_u offset=16
        local.get 1 i32.const 32 i32.add global.set $sp)
      ;; takes as much as the parameter says
      (func $dynamic (param i32) (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 1 global.set $sp
        local.get 1 local.get 0 i32.sub global.set $sp
        local.get 1 i32.load call $use
        local.get 1 i32.const 16 i32.add global.set $sp)
      ;; gives back more on one way
      (func $uneven (param i32) (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 1 global.set $sp
        local.get 1 call $init
        (if (local.get 0) (then return))
        local.get 1 i32.const 16 i32.add global.set $sp)
      ;; reads above its own part
      (func $above (result i32) (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 0 global.set $sp
        local.get 0 call $init
        local.get 0 i32.load offset=16
        local.get 0 i32.const 16 i32.add global.set $sp)
      (func $count (result i32)
        global.get $sp i32.const 16 i32.sub)
      (func $catches (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 0 global.set $sp
        try
          local.get 0 call $init
        catch_all
          local.get 0 global.set $sp
          local.get 0 i32.load offset=4 call $use
        end
        local.get 0 i32.const 16 i32.add global.set $sp)
      ;; the clause goes on with the pointer that the callee left
      (func $lost (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 0 global.set $sp
        try
          local.get 0 call $init
        catch_all
          local.get 0 call $use
        end
        local.get 0 i32.const 16 i32.add global.set $sp)
      ;; the base can be another address in the clause
      (func $moves (local i32)
        global.get $sp i32.const 16 i32.sub local.tee 0 global.set $sp
        try
          local.get 0 call $init
          call $get local.set 0
          call $get drop
          i32.const 0 local.set 0
        catch_all
          global.get $sp local.get 0 i32.store
        end))
"#;

fn frames(name: &str) -> String {
    let text = decompile(FRAMES, name).text;
    let lines: Vec<_> = text.lines().map(str::trim).collect();
    lines.join(" ")
}

#[test]
fn names_the_parts_of_the_stack_frame() {
    let text = frames("passes");
    // nothing that is given away can reach the part below it
    has(&text, "frame_0 = local_0;");
    has(&text, "init(&frame.field_c);");
    has(
        &text,
        "use((uint32_t)(uint64_t)(int64_t)frame.field_10); local_0 = frame.field_c; use(frame_0);",
    );
    has(&text, "return local_0;");
    assert!(!text.contains("global_0"), "{text}");
    let text = frames("twice");
    has(&text, "if (local_0) { return; } use(frame.field_8);");
    assert!(!text.contains("global_0"), "{text}");
    let text = frames("leaf");
    has(&text, "frame_c = local_0;");
    has(&text, "return frame_c;");
    let text = frames("index");
    has(
        &text,
        "__wasm_i32_load8_u((uint32_t)(frame.field_10 + local_0), 0)",
    );
}

#[test]
fn leaves_a_stack_pointer_that_it_does_not_understand() {
    for name in ["dynamic", "uneven", "above", "count", "lost", "moves"] {
        let text = frames(name);
        assert!(text.contains("global_0"), "{name}\n{text}");
        assert!(!text.contains("frame"), "{name}\n{text}");
    }
    let text = frames("catches");
    has(&text, "catch (...) { use(frame.field_4); } return;");
}

#[test]
fn has_room_for_code_that_nests_deeply() {
    const LEVELS: usize = 400;
    let open = "local.get 0 call $f if ".repeat(LEVELS);
    let close = "i32.const 1 call $f drop end ".repeat(LEVELS);
    let source = format!(
        "(module (func $f (param i32) (result i32) local.get 0)
          (func $test (param i32) {open} {close}))"
    );
    let bytes = wat::parse_str(source).unwrap();
    let binary = Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap();
    let p = Program::analyze(binary).unwrap();
    let f = p.functions.values().find(|f| f.name == "test").unwrap();
    let lang = bunkai_lang::select(&p, None).unwrap();
    // the caller has little of the stack left
    let text = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn_scoped(s, || {
                let shown = render(&p, f, lang, Default::default(), &|_| None, &[]).unwrap();
                shown.text
            })
            .unwrap()
            .join()
            .unwrap()
    });
    assert_eq!(text.matches("if (").count(), LEVELS);
}

#[test]
fn shows_the_names_of_rust_functions() {
    let result = decompile(
        r#"
        (module
          (func $_RNvCs1234_4demo5other (param i32) (result i32) local.get 0)
          (func $_ZN4demo4main17h0123456789abcdefE (param i32) (result i32)
            local.get 0 call $_RNvCs1234_4demo5other))
    "#,
        "_ZN4demo4main17h0123456789abcdefE",
    );
    assert!(result.text.contains(" demo::main("), "{}", result.text);
    assert!(result.text.contains(" demo::other("), "{}", result.text);
}

/// Overloads read the same in code, so their addresses tell them apart, and each links to its own.
#[test]
fn cpp_overloads_stay_apart_and_link_to_their_functions() {
    let bytes = wat::parse_str(
        r#"
        (module
          (func $_ZN3app3putEi (param i32) (result i32) local.get 0)
          (func $_ZN3app3putEl (param i32) (result i32) local.get 0 i32.const 1 i32.add)
          (func $_ZN3app3getEv (result i32) i32.const 7)
          (func $_ZN3app3runEv (export "run") (result i32)
            call $_ZN3app3getEv
            call $_ZN3app3putEi
            call $_ZN3app3putEl))
    "#,
    )
    .unwrap();
    let svc = bunkai_service::Service::new();
    svc.open_bytes("app.wasm", bytes, &Default::default())
        .unwrap();
    let at = |name: &str| svc.resolve(name).unwrap().addr;
    let (int, long) = (at("app::put(int)"), at("app::put(long)"));
    // the short name works where it is unique
    assert_eq!(at("app::get"), at("_ZN3app3getEv"));
    assert!(svc.resolve("app::put").is_err());

    let run = at("_ZN3app3runEv");
    let shown = |addr: &str| format!("app::put_{}", addr.trim_start_matches("0x"));
    let out = svc.decompile(&run).unwrap();
    for addr in [&int, &long] {
        let shown = shown(addr);
        assert!(out.c.contains(&format!("{shown}(")), "{}", out.c);
        assert_eq!(out.links.get(&shown), Some(addr));
        assert_eq!(out.names[&shown].name, shown);
    }
    assert!(out.c.contains("app::get()"), "{}", out.c);
    assert_eq!(out.names["app::get"].name, "app::get");

    // a name that the user gave wins
    svc.rename(&int, "store").unwrap();
    let out = svc.decompile(&run).unwrap();
    assert_eq!(out.names[&shown(&int)].name, "store");
}

/// `samples/wasm_dwarf.c`, built with `-g -O0`.
#[test]
fn takes_the_names_of_variables_from_dwarf() {
    let bytes = include_bytes!("../../../samples/wasm_dwarf.wasm").to_vec();
    let binary = Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap();
    let p = Program::analyze(binary).unwrap();
    let text = |name: &str| {
        let f = p.functions.values().find(|f| f.name == name).unwrap();
        let lang = bunkai_lang::select(&p, None).unwrap();
        render(&p, f, lang, Default::default(), &|_| None, &[])
            .unwrap()
            .text
    };

    let dot = text("dot");
    // the parameters are copied into the frame, and the code reads the copies
    for part in [
        "uint32_t dot(uint32_t a_arg, uint32_t b_arg)",
        "/* int dot(const Point *a, const Point *b) */",
        "a = a_arg;",
        "b = b_arg;",
    ] {
        assert!(dot.contains(part), "{part}: {dot}");
    }

    let run = text("run");
    for part in [
        "uint32_t run(uint32_t n)",
        "frame.n = n;",
        "total = ",
        "i = ",
    ] {
        assert!(run.contains(part), "{part}: {run}");
    }
    // a structure keeps the names of its offsets
    assert!(run.contains("frame.field_14 = "), "{run}");
}

/// `wasm-ld` writes the names of C++ functions demangled into the module.
#[test]
fn cuts_the_demangled_names_of_the_linker_to_their_paths() {
    let result = decompile(
        r#"
        (module
          (func $"app::put(long)" (param i32) (result i32) local.get 0)
          (func $"app::put(int)" (param i32) (result i32) local.get 0)
          (func $"app::Box<int>::get(int) const" (param i32) (result i32) local.get 0)
          (func $"app::run(int)" (param i32) (result i32)
            local.get 0
            call $"app::put(long)"
            call $"app::put(int)"
            call $"app::Box<int>::get(int) const"))
    "#,
        "app::run(int)",
    );
    for part in [" app::run(", "app::Box::get(", "app::put_"] {
        assert!(result.text.contains(part), "{part}: {}", result.text);
    }
    assert!(!result.text.contains("(long)"), "{}", result.text);
}

#[test]
fn a_tail_call_returns_what_the_callee_returns() {
    let source = r#"
        (module
          (type $unary (func (param i32) (result i32)))
          (table 1 funcref)
          (elem (i32.const 0) $double)
          (func $double (type $unary) local.get 0 i32.const 2 i32.mul)
          (func $drop (param i32))
          (func $direct (param i32) (result i32)
            local.get 0 return_call $double)
          (func $indirect (param i32) (result i32)
            local.get 0 i32.const 0 return_call_indirect (type $unary))
          (func $nothing (param i32)
            local.get 0 return_call $drop))
    "#;
    let direct = decompile(source, "direct").text;
    assert!(direct.contains("return double(local_0);"), "{direct}");
    let indirect = decompile(source, "indirect").text;
    assert!(
        indirect.contains("return __wasm_call_indirect("),
        "{indirect}"
    );
    let nothing = decompile(source, "nothing").text;
    assert!(nothing.contains("drop(local_0);"), "{nothing}");

    // the callees are calls of the function, as with `call`
    let bytes = wat::parse_str(source).unwrap();
    let binary = Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap();
    let p = Program::analyze(binary).unwrap();
    let named = |name: &str| p.functions.values().find(|f| f.name == name).unwrap();
    for caller in ["direct", "indirect"] {
        assert!(named(caller).calls.contains(&named("double").addr));
    }
    assert_eq!(p.xrefs_to[&named("double").addr].len(), 2);
}

#[test]
fn a_tail_call_inside_a_try_is_not_written() {
    let bytes = wat::parse_str(
        r#"
        (module
          (func $throws (result i32) unreachable)
          (func $test (result i32)
            (block $caught
              (try_table (result i32) (catch_all $caught)
                return_call $throws)
              return)
            i32.const 0))
    "#,
    )
    .unwrap();
    let binary = Binary::load("test.wasm", bytes, &LoadOptions::default()).unwrap();
    let p = Program::analyze(binary).unwrap();
    let f = p.functions.values().find(|f| f.name == "test").unwrap();
    let lang = bunkai_lang::select(&p, None).unwrap();
    let error = render(&p, f, lang, Default::default(), &|_| None, &[])
        .err()
        .unwrap();
    assert!(error.contains("tail call inside a `try`"), "{error}");
}

#[test]
fn writes_vector_operators_as_intrinsics() {
    let result = decompile(
        r#"
        (module
          (memory 1)
          (func $test (param i32 v128) (result i32) (local v128)
            local.get 0
            local.get 1
            v128.const i64x2 1 2
            i32x4.add
            v128.store offset=16
            local.get 0
            local.get 2
            v128.load32_lane offset=4 2
            local.get 1
            i8x16.shuffle 15 14 13 12 11 10 9 8 7 6 5 4 3 2 1 0
            i32x4.extract_lane 3))
    "#,
        "test",
    );
    for part in [
        "wasm_v128 local_2",
        "__wasm_v128_store(local_0, __wasm_i32x4_add(local_1, __wasm_v128_const(1, 2)), 0x10)",
        "__wasm_v128_load32_lane(local_0, local_2, 4, 2)",
        "__wasm_i32x4_extract_lane(",
    ] {
        assert!(result.text.contains(part), "{part}: {}", result.text);
    }
}

/// A vector access writes 16 bytes, which the frame would not know of.
#[test]
fn a_vector_access_to_the_stack_keeps_the_frame_as_it_is() {
    let module = |access: &str| {
        format!(
            r#"
            (module
              (memory 1)
              (global $sp (mut i32) (i32.const 65536))
              (func $test (param i32) (result i32) (local i32)
                global.get $sp i32.const 32 i32.sub local.tee 1 global.set $sp
                local.get 1 local.get 0 i32.store offset=4
                {access}
                local.get 1 i32.load offset=4
                local.get 1 i32.const 32 i32.add global.set $sp))
            "#
        )
    };
    let scalar = decompile(&module("local.get 1 i64.const 0 i64.store"), "test").text;
    assert!(scalar.contains("frame"), "{scalar}");
    let vector = decompile(
        &module("local.get 1 v128.const i64x2 0 0 v128.store"),
        "test",
    )
    .text;
    assert!(vector.contains("global_0"), "{vector}");
    assert!(!vector.contains("frame"), "{vector}");
}

const TWO_WAYS_TO_AN_END: &str = r#"
    (module
      (tag $error)
      (func $a (param i32) (result i32) local.get 0)
      (func $done (param i32) (result i32) local.get 0)
      (func $test (param i32) (result i32)
        ;; (here)
        (block $ready
          (block $slow
            local.get 0 call $a i32.eqz br_if $slow
            local.get 0 call $done br_if $ready)
          i32.const 10 call $done i32.eqz
          (if (then i32.const 30 return)))
        i32.const 20 call $done call $a call $done))
"#;

/// A short end that two ways lead to is written on both.
#[test]
fn writes_a_short_end_instead_of_jumping_to_it() {
    let text = decompile(TWO_WAYS_TO_AN_END, "test").text;
    assert!(!text.contains("goto"), "{text}");
    assert_eq!(text.matches("done(0xa)").count(), 1, "{text}");
    assert_eq!(text.matches("done(0x14)").count(), 2, "{text}");
}

/// Nothing is moved in a function with a `try`: it might get under the protection of the `try`.
#[test]
fn moves_no_code_in_a_function_with_a_try() {
    let source = TWO_WAYS_TO_AN_END.replace(
        ";; (here)",
        "try local.get 0 call $done drop catch $error end",
    );
    let text = decompile(&source, "test").text;
    assert!(text.contains("try {"), "{text}");
    assert!(text.contains("goto"), "{text}");
}
