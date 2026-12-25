use bunkai_decomp::{DataModel, Layouts, Options, decompile, extent, structs};

/// The decompiled functions of an IR module, structures recovered.
fn c(ir: &str) -> String {
    let mut fs = decompile(ir, &Options::default()).unwrap();
    fs.iter_mut()
        .map(|f| {
            structs::recover(f, &DataModel::LP64);
            f.to_c()
        })
        .collect()
}

#[test]
fn offsets_of_one_pointer_become_fields() {
    let out = c(r#"
define i64 @sum(i64 %rdi) {
entry:
  br label %loop
loop:
  %p = phi i64 [ %rdi, %entry ], [ %next, %loop ]
  %s = phi i64 [ 0, %entry ], [ %t, %loop ]
  %a = inttoptr i64 %p to ptr
  %id = load i32, ptr %a
  %w = sext i32 %id to i64
  %t = add i64 %s, %w
  %b = add i64 %p, 16
  %q = inttoptr i64 %b to ptr
  %next = load i64, ptr %q
  %done = icmp eq i64 %next, 0
  br i1 %done, label %out, label %loop
out:
  ret i64 %t
}
"#);
    assert!(out.contains("struct s1 {"), "{out}");
    assert!(out.contains("int32_t field_0;"), "{out}");
    assert!(
        out.contains("char gap_4[0xc]") || out.contains("int8_t gap_4[0xc]"),
        "{out}"
    );
    assert!(out.contains("struct s1 *field_10;"), "{out}");
    assert!(out.contains("sum(struct s1 *rdi)"), "{out}");
    assert!(out.contains("->field_10"), "{out}");
    assert!(!out.contains("*)(rdi"), "{out}");
}

#[test]
fn a_floating_point_field_keeps_its_type() {
    // `+8` is also read as an integer: the bits, not the number
    let out = c(r#"
@g = global float 0.0
@h = global float 0.0

define i32 @f(ptr %p, double %x) {
entry:
  %a = getelementptr i8, ptr %p, i64 8
  %f = load float, ptr %a
  store float 1.5, ptr @g
  store float %f, ptr @h
  %b = getelementptr i8, ptr %p, i64 16
  store double %x, ptr %b
  store i32 7, ptr %p
  %c = getelementptr i8, ptr %p, i64 8
  %i = load i32, ptr %c
  ret i32 %i
}
"#);
    assert!(out.contains("float field_8;"), "{out}");
    assert!(out.contains("double field_10;"), "{out}");
    assert!(out.contains("p->field_10 = x;"), "{out}");
    assert!(out.contains("*(int32_t *)&p->field_8"), "{out}");
}

#[test]
fn stores_are_fields_too() {
    let out = c(r#"
define void @set(i64 %rdi, i64 %rsi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 %rsi, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i32 7, ptr %p
  ret void
}
"#);
    assert!(out.contains("rdi->field_0 = rsi;"), "{out}");
    assert!(out.contains("rdi->field_8 = 7;"), "{out}");
}

const LIBRARY_FIELDS: &str = r#"
define void @fill(i64 %rdi, i64 %name, i64 %mode) {
  %a = inttoptr i64 %rdi to ptr
  %p = add i64 %rdi, 8
  %b = inttoptr i64 %p to ptr
  store i64 0, ptr %a
  %label = call i64 @strdup(i64 %name)
  store i64 %label, ptr %a
  %file = call i64 @fopen(i64 %name, i64 %mode)
  store i64 %file, ptr %b
  call void @use_file(i64 %file)
  %len = call i64 @read_label(i64 %rdi)
  ret void
}

define i64 @read_label(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  %label = load i64, ptr %a
  %p = add i64 %rdi, 8
  %b = inttoptr i64 %p to ptr
  %file = load i64, ptr %b
  call void @use_file(i64 %file)
  %len = call i64 @strlen(i64 %label)
  ret i64 %len
}
"#;

#[test]
fn library_returns_type_shared_pointer_fields() {
    let output = shared(LIBRARY_FIELDS, &[]);
    for out in &output {
        assert!(out.contains("char *field_0;"), "{out}");
        assert!(out.contains("FILE *field_8;"), "{out}");
    }

    let edit = structs::Edit {
        fields: [(
            0,
            structs::FieldEdit {
                ty: Some("void *".into()),
                ..Default::default()
            },
        )]
        .into(),
        sites: [(0, "rdi".into())].into(),
        ..Default::default()
    };
    for out in shared(LIBRARY_FIELDS, &[edit]) {
        assert!(out.contains("void *field_0;"), "{out}");
    }
}

#[test]
fn most_uses_decide_what_a_pointer_field_holds() {
    for (store, ty) in [
        (
            "%other = call i64 @getenv(i64 %name)\n  store i64 %other, ptr %a",
            "char *",
        ),
        (
            "%other = call i64 @fopen(i64 %name, i64 %mode)\n  store i64 %other, ptr %a",
            "void *",
        ),
        // the text is measured and made elsewhere
        ("store i64 %mode, ptr %a", "char *"),
        ("store i64 1, ptr %a", "char *"),
    ] {
        let ir = LIBRARY_FIELDS.replace("store i64 0, ptr %a", store);
        let output = shared(&ir, &[]);
        for out in &output {
            assert!(out.contains(&format!("{ty}field_0;")), "{out}");
            assert!(out.contains("FILE *field_8;"), "{out}");
        }
    }
}

#[test]
fn pointer_stores_use_the_target_width() {
    let ir = r#"
define void @fill(i32 %p, ptr %name) {
  %a = inttoptr i32 %p to ptr
  %label = call ptr @strdup(ptr %name)
  store ptr %label, ptr %a
  %b = add i32 %p, 4
  %n = inttoptr i32 %b to ptr
  store i32 7, ptr %n
  ret void
}
"#;
    let model = DataModel::ILP32;
    let mut functions = decompile(
        ir,
        &Options {
            model: Some(model),
            ..Default::default()
        },
    )
    .unwrap();
    structs::recover(&mut functions[0], &model);
    let out = functions[0].to_c();
    assert!(out.contains("char *field_0;"), "{out}");
    assert!(out.contains("field_4;"), "{out}");
}

#[test]
fn arrays_and_contradictions_are_left_alone() {
    // a variable index
    let indexed = c(r#"
define i64 @f(i64 %rdi, i64 %rsi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i64, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  %y = load i64, ptr %p
  %i = add i64 %rdi, %rsi
  %q = inttoptr i64 %i to ptr
  %z = load i64, ptr %q
  %s = add i64 %x, %y
  %t = add i64 %s, %z
  ret i64 %t
}
"#);
    // characters of a string
    let text = c(r#"
define i64 @h(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i8, ptr %a
  %b = add i64 %rdi, 1
  %p = inttoptr i64 %b to ptr
  %y = load i8, ptr %p
  %s = add i8 %x, %y
  %t = zext i8 %s to i64
  ret i64 %t
}
"#);
    for out in [indexed, text] {
        assert!(!out.contains("struct"), "{out}");
    }
}

#[test]
fn signs_come_from_the_instructions() {
    let out = c(r#"
define i64 @f(i64 %rdi, i64 %rsi, i64 %rdx) {
  %u = icmp ult i64 %rdi, %rsi
  %p = inttoptr i64 %rdx to ptr
  %b = load i8, ptr %p
  %w = sext i8 %b to i64
  %r = select i1 %u, i64 %w, i64 0
  ret i64 %r
}
"#);
    assert!(out.contains("uint64_t rdi, uint64_t rsi"), "{out}");
    assert!(out.contains("*(int8_t *)"), "{out}");
}

#[test]
fn offsets_of_typed_pointers_count_elements() {
    let out = c(r#"
declare i64 @wcslen(i64)
define i64 @f(i64 %rdi) {
  %n = call i64 @wcslen(i64 %rdi)
  %a = add i64 %rdi, 8
  %m = call i64 @wcslen(i64 %a)
  %b = add i64 %rdi, 3
  %k = call i64 @wcslen(i64 %b)
  %s = add i64 %n, %m
  %t = add i64 %s, %k
  ret i64 %t
}
"#);
    // `wchar_t` is 32 bits here (no data model given)
    assert!(out.contains("wcslen(rdi + 2)"), "{out}");
    assert!(out.contains("wcslen((char *)rdi + 3)"), "{out}");
}

#[test]
fn what_fits_no_field_leaves_the_others() {
    // a part of a number that is written on its own
    let low = c(r#"
define i64 @g(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  %x = load i64, ptr %a
  store i32 0, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  %z = load i64, ptr %p
  %t = add i64 %x, %z
  ret i64 %t
}
"#);
    assert!(low.contains("int64_t field_0;"), "{low}");
    assert!(low.contains("*(int32_t *)&v1->field_0 = 0;"), "{low}");
    // two numbers are cleared at once, and one bit of a third is looked at and set
    let flags = c(r#"
define i64 @h(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 0, ptr %a
  %b = add i64 %rdi, 4
  %p = inttoptr i64 %b to ptr
  %x = load i32, ptr %p
  store i32 %x, ptr %a
  %e = add i64 %rdi, 10
  %w = inttoptr i64 %e to ptr
  store i8 3, ptr %w
  %c = add i64 %rdi, 8
  %q = inttoptr i64 %c to ptr
  %y = load i32, ptr %q
  call void @use(i32 %y)
  %d = add i64 %rdi, 9
  %r = inttoptr i64 %d to ptr
  %z = load i8, ptr %r
  %s = and i8 %z, 1
  %g = add i64 %rdi, 11
  %l = inttoptr i64 %g to ptr
  %m = load i8, ptr %l
  %o = or i8 %m, 16
  store i8 %o, ptr %l
  %t = zext i8 %s to i64
  ret i64 %t
}
"#);
    assert!(
        flags.contains("int32_t field_0;\n    int32_t field_4;\n    int32_t field_8;"),
        "{flags}"
    );
    assert!(flags.contains("rdi->field_8 >> 8"), "{flags}");
    assert!(flags.contains("->field_8 |= 0x10000000;"), "{flags}");
    assert!(
        flags.contains("((int8_t *)&rdi->field_8)[2] = 3;"),
        "{flags}"
    );
}

/// The functions of an IR module solved together, with `edits`.
fn shared(ir: &str, edits: &[structs::Edit]) -> Vec<String> {
    let model = DataModel::LP64;
    let mut fs = decompile(ir, &Options::default()).unwrap();
    let facts: Vec<_> = fs
        .iter()
        .enumerate()
        .map(|(i, f)| (i as u64, structs::facts(f, 64)))
        .collect();
    let names: Vec<String> = fs.iter().map(|f| f.name.clone()).collect();
    let resolve = |n: &str| names.iter().position(|x| x == n).map(|i| i as u64);
    let table = structs::solve(&facts, &resolve, &DataModel::LP64);
    for (i, f) in fs.iter_mut().enumerate() {
        table.apply(f, i as u64, &resolve, edits, &model);
    }
    fs.iter().map(|f| f.to_c()).collect()
}

/// `make` fills two fields, `sum` reads two others; `main` hands the one to the other.
const PROGRAM: &str = r#"
define i64 @make() {
  %n = call i64 @malloc(i64 32)
  %a = inttoptr i64 %n to ptr
  store i32 1, ptr %a
  %b = add i64 %n, 8
  %p = inttoptr i64 %b to ptr
  store i64 2, ptr %p
  ret i64 %n
}

define i64 @sum(i64 %rdi) {
  %b = add i64 %rdi, 16
  %p = inttoptr i64 %b to ptr
  %x = load i64, ptr %p
  %c = add i64 %rdi, 24
  %q = inttoptr i64 %c to ptr
  %y = load i64, ptr %q
  %s = add i64 %x, %y
  ret i64 %s
}

define i64 @main() {
  %n = call i64 @make()
  %s = call i64 @sum(i64 %n)
  ret i64 %s
}
"#;

#[test]
fn a_structure_is_the_same_in_caller_and_callee() {
    let out = shared(PROGRAM, &[]);
    // `main` only passes the result on and declares nothing
    assert!(out[2].contains("sum(make())"), "{}", out[2]);
    for f in &out[..2] {
        for field in ["field_0;", "field_8;", "field_10;", "field_18;"] {
            assert!(f.contains("struct s1 {") && f.contains(field), "{f}");
        }
    }
    assert!(out[0].contains("struct s1 *make(void)"), "{}", out[0]);
    assert!(out[1].contains("sum(struct s1 *rdi)"), "{}", out[1]);
}

#[test]
fn edits_apply_wherever_the_structure_is() {
    let edit = structs::Edit {
        name: Some("Node".into()),
        fields: [(
            8,
            structs::FieldEdit {
                name: Some("name".into()),
                ty: Some("char *".into()),
                ..Default::default()
            },
        )]
        .into(),
        // one of the variables that point to it is enough
        sites: [(1, "rdi".to_string())].into(),
    };
    let out = shared(PROGRAM, &[edit]);
    for f in &out[..2] {
        assert!(f.contains("struct Node {"), "{f}");
        assert!(f.contains("char *name;"), "{f}");
        assert!(!f.contains("field_8"), "{f}");
    }
    assert!(out[0].contains("->name = 2;"), "{}", out[0]);
    assert!(out[1].contains("sum(struct Node *rdi)"), "{}", out[1]);
}

#[test]
fn recovered_layout_takes_precedence_over_saved_additions() {
    let edit = structs::Edit {
        fields: [
            (4, "gap_value", "int", true),
            (8, "observed", "long", true),
            (12, "overlap", "int", true),
            (32, "legacy", "int", false),
        ]
        .into_iter()
        .map(|(offset, name, ty, added)| {
            (
                offset,
                structs::FieldEdit {
                    name: Some(name.into()),
                    ty: Some(ty.into()),
                    added,
                },
            )
        })
        .collect(),
        sites: [(1, "rdi".to_string())].into(),
        ..Default::default()
    };
    for f in &shared(PROGRAM, &[edit])[..2] {
        assert!(f.contains("int gap_value;"), "{f}");
        assert!(f.contains("long observed;"), "{f}");
        assert!(!f.contains("overlap") && !f.contains("legacy"), "{f}");
        assert!(!f.contains("#pragma pack"), "{f}");
    }
}

#[test]
fn passing_pointers_on_does_not_join_their_types() {
    let out = shared(
        r#"
define void @release(i64 %rdi) {
  call void @free(i64 %rdi)
  ret void
}

define void @first(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 1, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i32 2, ptr %p
  call void @release(i64 %rdi)
  ret void
}

define void @second(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 1, ptr %a
  %b = add i64 %rdi, 16
  %p = inttoptr i64 %b to ptr
  store i64 2, ptr %p
  call void @release(i64 %rdi)
  ret void
}
"#,
        &[],
    );
    assert!(!out[0].contains("struct"), "{}", out[0]);
    assert!(!out[1].contains("field_10"), "{}", out[1]);
    assert!(!out[2].contains("field_8"), "{}", out[2]);
}

#[test]
fn contradicting_layouts_stay_apart() {
    let out = shared(
        r#"
define void @wide(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i64 1, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i64 2, ptr %p
  ret void
}

define void @narrow(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i32 1, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i64 2, ptr %p
  call void @wide(i64 %rdi)
  ret void
}
"#,
        &[],
    );
    assert!(out[0].contains("wide(struct s1 *rdi)"), "{}", out[0]);
    assert!(out[1].contains("narrow(struct s2 *rdi)"), "{}", out[1]);
}

#[test]
fn field_types_are_checked() {
    let m = DataModel::LLP64;
    let of = |t: &str| structs::field_type_of(t, &m);
    assert_eq!(of("unsigned  int").unwrap().1, 32);
    assert_eq!(of("long").unwrap().1, 32);
    assert_eq!(of("struct Node*").unwrap().0, "struct Node *");
    assert_eq!(of("char **").unwrap().1, 64);
    assert!(of("HANDLE").is_err());
    assert!(of("int[4]").is_err());
    assert!(of("*").is_err());
    assert!(of("int; int").is_err());
}

#[test]
fn a_narrow_read_is_part_of_a_wider_field() {
    let out = c(r#"
define i64 @flags(i64 %rdi) {
  %a = inttoptr i64 %rdi to ptr
  store i32 1, ptr %a
  %b = add i64 %rdi, 8
  %p = inttoptr i64 %b to ptr
  store i64 2, ptr %p
  %f = load i8, ptr %a
  %w = zext i8 %f to i64
  ret i64 %w
}
"#);
    assert!(out.contains("int32_t field_0;"), "{out}");
    assert!(out.contains("(uint8_t)v1->field_0"), "{out}");
}

/// `probe` fills a `stat` buffer and reads two of its fields.
const PROBE: &str = r#"
define i64 @probe(i64 %rdi, i64 %rsi) {
  %r = call i64 @stat(i64 %rdi, i64 %rsi)
  %m = add i64 %rsi, 24
  %mp = inttoptr i64 %m to ptr
  %mode = load i32, ptr %mp
  %b = add i64 %rsi, 48
  %q = inttoptr i64 %b to ptr
  %size = load i64, ptr %q
  %wide = zext i32 %mode to i64
  %t = add i64 %size, %wide
  %u = add i64 %t, %r
  ret i64 %u
}
"#;

/// The first function of `ir`, with its structures recovered for `model`.
fn recovered(ir: &str, model: &DataModel) -> String {
    let mut fs = decompile(ir, &Options::default()).unwrap();
    structs::recover(&mut fs[0], model);
    fs[0].to_c()
}

#[test]
fn a_library_buffer_takes_the_catalog_field_names() {
    let model = DataModel {
        layouts: Some(Layouts::new("glibc", "x86_64")),
        ..DataModel::LP64
    };
    let out = recovered(PROBE, &model);
    assert!(out.contains("->st_size"), "{out}");
    assert!(out.contains("->st_mode"), "{out}");
    assert!(!out.contains("field_30"), "{out}");
}

#[test]
fn darwin_stat_uses_the_inode64_layout_only_for_matching_imports() {
    for (arch, symbol) in [("x86_64", "_stat$INODE64"), ("arm64", "_stat")] {
        let model = DataModel {
            layouts: Some(Layouts::new("darwin", arch)),
            ..DataModel::LP64
        };
        let ir = PROBE
            .replace("@stat", &format!("@{symbol}"))
            .replace(", 24", ", 16")
            .replace(", 48", ", 96");
        let out = recovered(&ir, &model);
        assert!(
            out.contains("->st_uid") && out.contains("->st_size"),
            "{out}"
        );
        let other = if arch == "arm64" { "x86_64" } else { "arm64" };
        let wrong = DataModel {
            layouts: Some(Layouts::new("darwin", other)),
            ..model
        };
        assert!(!recovered(&ir, &wrong).contains("->st_size"));
    }
}

#[test]
fn each_architecture_and_library_has_its_own_layout() {
    // the same offsets name other fields on AArch64: 24 is `st_uid` there, `st_mode` on x86-64
    let name_at_24 = |library, arch| {
        let model = DataModel {
            layouts: Some(Layouts::new(library, arch)),
            ..DataModel::LP64
        };
        recovered(PROBE, &model)
    };
    for (library, arch, field) in [
        ("glibc", "x86_64", "->st_mode"),
        ("musl", "x86_64", "->st_mode"),
        ("glibc", "arm64", "->st_uid"),
        ("musl", "arm64", "->st_uid"),
    ] {
        let out = name_at_24(library, arch);
        assert!(out.contains(field), "{library} {arch}: {out}");
        assert!(out.contains("->st_size"), "{library} {arch}: {out}");
    }
}

#[test]
fn the_catalog_layout_is_used_only_for_its_target() {
    // another architecture has other offsets; without a target nothing is known
    for model in [
        DataModel {
            layouts: Some(Layouts::new("glibc", "s390x")),
            ..DataModel::LP64
        },
        DataModel::LP64,
    ] {
        let out = recovered(PROBE, &model);
        assert!(!out.contains("st_size"), "{out}");
        assert!(out.contains("field_30"), "{out}");
    }
}

#[test]
fn an_offset_the_layout_lacks_keeps_the_catalog_out() {
    // offset 4 is not a field of `struct stat`, so the layout is not this one
    let ir = PROBE.replace("add i64 %rsi, 24", "add i64 %rsi, 4");
    let model = DataModel {
        layouts: Some(Layouts::new("glibc", "x86_64")),
        ..DataModel::LP64
    };
    let out = recovered(&ir, &model);
    assert!(!out.contains("st_size"), "{out}");
}

/// `probe` keeps a `struct stat` at frame + 24 and reads its mode and size.
const FRAME_PROBE: &str = r#"
define i64 @probe(i64 %rdi) {
  %frame = alloca [256 x i8]
  %f1 = ptrtoint ptr %frame to i64
  %s = add i64 %f1, 24
  %r = call i64 @stat(i64 %rdi, i64 %s)
  %f2 = ptrtoint ptr %frame to i64
  %m = add i64 %f2, 48
  %mp = inttoptr i64 %m to ptr
  %mode = load i32, ptr %mp
  %f3 = ptrtoint ptr %frame to i64
  %z = add i64 %f3, 72
  %zp = inttoptr i64 %z to ptr
  %size = load i64, ptr %zp
  %wide = zext i32 %mode to i64
  %t = add i64 %size, %wide
  %u = add i64 %t, %r
  ret i64 %u
}
"#;

fn glibc() -> DataModel {
    DataModel {
        layouts: Some(Layouts::new("glibc", "x86_64")),
        ..DataModel::LP64
    }
}

#[test]
fn darwin_frame_reads_use_the_padded_device_field_and_size() {
    let model = DataModel {
        layouts: Some(Layouts::new("darwin", "x86_64")),
        ..DataModel::LP64
    };
    let ir = FRAME_PROBE
        .replace("@stat", "@_stat_INODE64")
        .replace(", 72", ", 120");
    let out = recovered(&ir, &model);
    assert!(out.contains("stat_buf.st_rdev"), "{out}");
    assert!(out.contains("stat_buf.st_size"), "{out}");
    let legacy = ir.replace("_stat_INODE64", "_stat");
    assert!(!recovered(&legacy, &model).contains("stat_buf"));
}

#[test]
fn a_stat_buffer_in_the_frame_becomes_a_local_structure() {
    let out = recovered(FRAME_PROBE, &glibc());
    assert!(out.contains("struct stat stat_buf;"), "{out}");
    assert!(out.contains("stat(rdi, &stat_buf)"), "{out}");
    assert!(out.contains("stat_buf.st_size"), "{out}");
    assert!(out.contains("stat_buf.st_mode"), "{out}");
    assert!(!out.contains("0x48"), "{out}");
}

#[test]
fn a_frame_buffer_that_is_used_as_something_else_stays_as_it_was() {
    // a store that is not one of a field, and a field read at the wrong width
    let stored = FRAME_PROBE.replace("  %wide = zext", "  store i8 1, ptr %mp\n  %wide = zext");
    let narrow = FRAME_PROBE
        .replace("load i64, ptr %zp", "load i32, ptr %zp")
        .replace(
            "%t = add i64 %size, %wide",
            "%sz = zext i32 %size to i64\n  %t = add i64 %sz, %wide",
        );
    for ir in [stored, narrow] {
        let out = recovered(&ir, &glibc());
        assert!(!out.contains("stat_buf"), "{out}");
    }
    assert!(!recovered(FRAME_PROBE, &DataModel::LP64).contains("stat_buf"));
}

#[test]
fn a_frame_address_may_be_reached_by_a_subtraction() {
    // AArch64 writes `frame + 0x90 - 0x98` for an address 8 bytes below the frame's start
    let ir = FRAME_PROBE
        .replace(
            "%s = add i64 %f1, 24",
            "%s0 = add i64 %f1, 144\n  %s = sub i64 %s0, 152",
        )
        .replace("add i64 %f2, 48", "add i64 %f2, 8")
        .replace("add i64 %f3, 72", "add i64 %f3, 40");
    let model = DataModel {
        layouts: Some(Layouts::new("glibc", "arm64")),
        ..DataModel::LP64
    };
    // the structure starts at -8: st_mode (16) is at 8, st_size (48) at 40
    let out = recovered(&ir, &model);
    assert!(out.contains("stat_buf.st_mode"), "{out}");
    assert!(out.contains("stat_buf.st_size"), "{out}");
}

#[test]
fn another_address_in_the_frame_does_not_spoil_a_structure_that_lies_below() {
    // the structure starts at -8, so offset 0 is inside it; the canary slot at
    // `frame + 0x78` holds `frame` too, which is not a use of offset 0
    let ir = FRAME_PROBE
        .replace("%s = add i64 %f1, 24", "%s0 = add i64 %f1, 144\n  %s = sub i64 %s0, 152")
        .replace("add i64 %f2, 48", "add i64 %f2, 8")
        .replace("add i64 %f3, 72", "add i64 %f3, 40")
        .replace(
            "  %wide = zext",
            "  %f4 = ptrtoint ptr %frame to i64\n  %c = add i64 %f4, 120\n  %cp = inttoptr i64 %c to ptr\n  store i64 7, ptr %cp\n  %wide = zext",
        );
    let model = DataModel {
        layouts: Some(Layouts::new("glibc", "arm64")),
        ..DataModel::LP64
    };
    let out = recovered(&ir, &model);
    assert!(out.contains("stat_buf.st_size"), "{out}");
    // a store inside the structure is one of a field, or keeps it as it was
    let inside = ir.replace("store i64 7, ptr %cp", "store i64 7, ptr %zp");
    assert!(recovered(&inside, &model).contains("stat_buf.st_size"));
    let across = ir.replace("add i64 %f4, 120", "add i64 %f4, 116");
    assert!(!recovered(&across, &model).contains("stat_buf"));
}

#[test]
fn a_stat_buffer_in_the_frame_has_the_whole_structure() {
    // every byte, so that `stat` has as much room as it writes
    let out = recovered(FRAME_PROBE, &glibc());
    assert!(out.contains("struct stat {"), "{out}");
    assert!(out.contains("uint32_t st_mode;"), "{out}");
    assert!(
        out.contains("        int64_t tv_nsec;\n    } st_atim;"),
        "{out}"
    );
    assert!(out.contains("int64_t __glibc_reserved[3];"), "{out}");
}

#[test]
fn a_structure_that_a_library_function_gives_has_its_names() {
    let ir = r#"
define i64 @year(i64 %rdi) {
  %t = call i64 @localtime(i64 %rdi)
  %a = add i64 %t, 20
  %p = inttoptr i64 %a to ptr
  %y = load i32, ptr %p
  %w = sext i32 %y to i64
  ret i64 %w
}
define i64 @hidden(i64 %rdi) {
  %d = call i64 @readdir(i64 %rdi)
  %a = add i64 %d, 19
  %p = inttoptr i64 %a to ptr
  %c = load i8, ptr %p
  %w = zext i8 %c to i64
  %n = call i64 @puts(i64 %a)
  %r = add i64 %n, %w
  ret i64 %r
}
"#;
    let out = recovered(ir, &glibc());
    assert!(out.contains("->tm_year"), "{out}");
    let out = recovered(&ir.replace("@year", "@z"), &glibc());
    assert!(out.contains("localtime(rdi)->tm_year"), "{out}");
    let hidden = ir.split_once("define i64 @hidden").unwrap().1;
    let out = recovered(&format!("define i64 @hidden{hidden}"), &glibc());
    assert!(out.contains("char d_name[256];"), "{out}");
    assert!(out.contains("= readdir(rdi)->d_name;"), "{out}");
    // nothing is known of another system
    assert!(!recovered(ir, &DataModel::LP64).contains("tm_year"));
}

#[test]
fn an_address_of_the_network_is_the_kind_its_length_says() {
    let ir = r#"
define i64 @dial(i64 %rdi) {
  %frame = alloca [64 x i8]
  %f1 = ptrtoint ptr %frame to i64
  %s = add i64 %f1, 16
  %sp = inttoptr i64 %s to ptr
  store i16 2, ptr %sp
  %o = add i64 %f1, 18
  %op = inttoptr i64 %o to ptr
  store i16 20480, ptr %op
  %h = add i64 %f1, 20
  %hp = inttoptr i64 %h to ptr
  store i32 16777343, ptr %hp
  %r = call i64 @connect(i64 %rdi, i64 %s, i64 16)
  ret i64 %r
}
"#;
    let out = recovered(ir, &glibc());
    assert!(out.contains("sockaddr_in_buf.sin_family = 2"), "{out}");
    assert!(out.contains("sockaddr_in_buf.sin_addr.s_addr = "), "{out}");
    let unknown = ir.replace("i64 16)", "i64 %rdi)");
    assert!(!recovered(&unknown, &glibc()).contains("sockaddr_in"));
}

#[test]
fn an_index_over_more_than_is_read_goes_over_structures() {
    let out = c(r#"
define i64 @get(i64 %rdi, i64 %rsi) {
  %o = mul i64 %rsi, 24
  %e = add i64 %rdi, %o
  %a = add i64 %e, 8
  %p = inttoptr i64 %a to ptr
  %x = load i32, ptr %p
  %b = add i64 %e, 16
  %q = inttoptr i64 %b to ptr
  %y = load i64, ptr %q
  %w = sext i32 %x to i64
  %t = add i64 %w, %y
  ret i64 %t
}
"#);
    assert!(out.contains("= &rdi[rsi];"), "{out}");
    assert!(out.contains("->field_10"), "{out}");
    assert!(out.contains("get(struct s1 *rdi"), "{out}");
}

#[test]
fn an_array_of_numbers_is_not_one_of_structures() {
    let out = c(r#"
define i64 @get(i64 %rdi, i64 %rsi) {
  %o = shl i64 %rsi, 3
  %a = add i64 %rdi, %o
  %p = inttoptr i64 %a to ptr
  %x = load i64, ptr %p
  %b = add i64 %a, 8
  %q = inttoptr i64 %b to ptr
  %y = load i64, ptr %q
  %t = add i64 %x, %y
  ret i64 %t
}
"#);
    assert!(!out.contains("struct"), "{out}");
}

#[test]
fn a_structure_on_the_stack_frame_is_a_variable() {
    let ir = r#"
define void @set(i64 %arg_rdi, i64 %arg_rsi) {
entry:
  %p = inttoptr i64 %arg_rdi to ptr
  store i64 %arg_rsi, ptr %p
  %a = add i64 %arg_rdi, 8
  %q = inttoptr i64 %a to ptr
  store i32 1, ptr %q
  ret void
}

define i64 @f(i64 %arg_rdi) {
entry:
  %frame = alloca [48 x i8]
  %p = getelementptr i8, ptr %frame, i64 16
  %a = ptrtoint ptr %p to i64
  %q = getelementptr i8, ptr %frame, i64 28
  store i32 3, ptr %q
  call void @set(i64 %a, i64 %arg_rdi)
  %x = load i64, ptr %p
  %y = load i32, ptr %q
  %z = sext i32 %y to i64
  %r = add i64 %x, %z
  ret i64 %r
}
"#;
    let model = DataModel::LP64;
    let mut fs = decompile(ir, &Options::default()).unwrap();
    let names: Vec<String> = fs.iter().map(|f| f.name.clone()).collect();
    let resolve = |n: &str| names.iter().position(|x| x == n).map(|i| i as u64);
    let numbered = || fs.iter().enumerate();
    let facts: Vec<_> = numbered()
        .map(|(i, f)| (i as u64, structs::facts(f, 64)))
        .collect();
    let ends = numbered().map(|(i, f)| (i as u64, extent::facts(f, &model)));
    let mut ends = extent::solve(&ends.collect(), &resolve, &|_| false);
    // the callee reaches the field that only the caller reads
    ends.insert(0, vec![Some(16), Some(0)]);
    let mut table = structs::solve(&facts, &resolve, &model);
    table.enlarge(&facts, &ends, &resolve, &model);
    let own = |n: &str| resolve(n).map(|i| ends[&i].clone());
    let f = &mut fs[1];
    f.reaches = extent::of_calls(f, &own, &|_| false, &model);
    table.apply(f, 1, &resolve, &[], &model);
    let out = f.to_c();
    assert!(out.contains("struct s1 s1_buf;"), "{out}");
    assert!(out.contains("s1_buf.field_c = 3;"), "{out}");
    assert!(out.contains("set(&s1_buf, rdi)"), "{out}");
    assert!(out.contains("s1_buf.field_0 + "), "{out}");
    assert!(!out.contains("frame"), "{out}");

    // how far the callee goes is not known
    let mut f = decompile(ir, &Options::default()).unwrap().remove(1);
    table.apply(&mut f, 1, &resolve, &[], &model);
    assert!(f.to_c().contains("frame"), "{}", f.to_c());
}

#[test]
fn an_array_inside_a_structure_is_indexed() {
    let out = c(r#"
define i64 @f(ptr %p, i64 %i, i32 %v) {
entry:
  %n = load i64, ptr %p
  %q = getelementptr i8, ptr %p, i64 24
  %end = load i16, ptr %q
  %o = shl i64 %i, 2
  %a = getelementptr i8, ptr %p, i64 8
  %b = getelementptr i8, ptr %a, i64 %o
  store i32 %v, ptr %b
  %c = getelementptr i8, ptr %p, i64 12
  %d = getelementptr i8, ptr %c, i64 %o
  %w = load i32, ptr %d
  %x = sext i32 %w to i64
  %e = sext i16 %end to i64
  %r = add i64 %x, %e
  %s = add i64 %r, %n
  ret i64 %s
}
"#);
    assert!(out.contains("    int32_t field_8[4];\n"), "{out}");
    assert!(out.contains("p->field_8[v1] = v;"), "{out}");
    assert!(out.contains("p->field_8[v1 + 1]"), "{out}");
    assert!(!out.contains("(char *)"), "{out}");
}

/// Two functions that look at different parts of the nodes of one list.
const NODES: &str = r#"
define i64 @first(i64 %p) {
  %a = add i64 %p, 16
  %q = inttoptr i64 %a to ptr
  %n = load i64, ptr %q
  %b = add i64 %n, 8
  %r = inttoptr i64 %b to ptr
  %x = load i32, ptr %r
  %c = add i64 %n, 16
  %s = inttoptr i64 %c to ptr
  %y = load i64, ptr %s
  call void @use(i32 %x, i64 %y)
  %z = call i64 @second(i64 %p)
  ret i64 %z
}

define i64 @second(i64 %p) {
  %a = add i64 %p, 16
  %q = inttoptr i64 %a to ptr
  %n = load i64, ptr %q
  %b = add i64 %n, 16
  %r = inttoptr i64 %b to ptr
  %x = load i64, ptr %r
  %c = add i64 %n, 24
  %s = inttoptr i64 %c to ptr
  %y = load i64, ptr %s
  %t = add i64 %p, 40
  %u = inttoptr i64 %t to ptr
  store i64 %x, ptr %u
  ret i64 %y
}
"#;

#[test]
fn what_one_field_points_to_is_one_structure() {
    let output = shared(NODES, &[]);
    for out in &output {
        assert!(out.contains("struct s2 *field_10;"), "{out}");
        assert!(out.contains("int32_t field_8;"), "{out}");
        assert!(out.contains("int64_t field_18;"), "{out}");
    }
}

#[test]
fn what_is_read_through_a_field_tells_its_type() {
    let ir = r#"
define i32 @f(i64 %p, i64 %i) {
  %a = inttoptr i64 %p to ptr
  %n = load i64, ptr %a
  %k = shl i64 %i, 2
  %b = add i64 %n, %k
  %q = inttoptr i64 %b to ptr
  %x = load i32, ptr %q
  %c = add i64 %p, 8
  %r = inttoptr i64 %c to ptr
  %m = load i64, ptr %r
  %y = and i64 %m, 255
  %z = trunc i64 %y to i32
  %w = add i32 %x, %z
  ret i32 %w
}
"#;
    let out = &shared(ir, &[])[0];
    assert!(out.contains("*field_0;"), "{out}");
    // a number is one
    assert!(out.contains("int64_t field_8;"), "{out}");
}

#[test]
fn a_global_variable_holds_what_all_functions_do_with_it() {
    // `f` takes the first node of the list, of which `g` uses another part
    let ir = r#"
@list = external global i8
@text = external global i8
@total = external global i8
declare i64 @strlen(i64)
define i64 @f() {
  %h = load i64, ptr @list
  %a = add i64 %h, 8
  %p = inttoptr i64 %a to ptr
  %n = load i64, ptr %p
  store i64 %n, ptr @list
  %b = add i64 %h, 24
  %q = inttoptr i64 %b to ptr
  %v = load i32, ptr %q
  %w = sext i32 %v to i64
  ret i64 %w
}
define i64 @g() {
  %h = load i64, ptr @list
  %a = add i64 %h, 16
  %p = inttoptr i64 %a to ptr
  %v = load i64, ptr %p
  %b = add i64 %h, 24
  %q = inttoptr i64 %b to ptr
  store i32 1, ptr %q
  %t = load i64, ptr @text
  %l = call i64 @strlen(i64 %t)
  %m = mul i64 %v, %l
  store i64 %m, ptr @total
  ret i64 %m
}
"#;
    let model = DataModel::LP64;
    let fs = decompile(ir, &Options::default()).unwrap();
    let facts: Vec<_> = (0..)
        .zip(fs.iter().map(|f| structs::facts(f, 64)))
        .collect();
    let table = structs::solve(&facts, &|_| None, &model);
    let held = |name: &str| {
        table.held_by(name, 0, &[], &model).map(|t| match t {
            bunkai_decomp::ast::Ty::Other(t) => t,
            t => format!("{t:?}"),
        })
    };
    assert!(held("list").is_some_and(|t| t.starts_with("struct s") && t.ends_with(" *")));
    assert_eq!(held("text").as_deref(), Some("char *"));
    assert_eq!(held("total"), None);
}

#[test]
fn an_address_that_is_kept_for_a_field_is_the_field() {
    // the address is computed once for two uses, from a variable that is a pointer itself
    let out = c(r#"
declare i64 @malloc(i64)
declare i64 @use(i64)
define i64 @f(i64 %n) {
  %p = call i64 @malloc(i64 32)
  %first = inttoptr i64 %p to ptr
  store i64 %n, ptr %first
  %a = add i64 %p, 16
  %q = inttoptr i64 %a to ptr
  store i64 7, ptr %q
  %r = call i64 @use(i64 %p)
  %x = load i64, ptr %q
  ret i64 %x
}
"#);
    assert!(out.contains("->field_10 = 7;"), "{out}");
    assert!(out.contains("return v1->field_10;"), "{out}");
    assert!(!out.contains("+ 0x10"), "{out}");
}
