use bunkai_decomp::ast::{Expr, Stmt};

/// Elide adjacent, balanced ARC operations on the same local value. A standalone
/// release, a used return value, or any code between the calls can be significant.
pub(crate) fn fold_pairs(body: &mut Vec<Stmt>, retain: &str, release: &str) {
    for stmt in body.iter_mut() {
        for block in stmt.blocks_mut() {
            fold_pairs(block, retain, release);
        }
    }
    let mut previous = None;
    let mut hidden = Vec::new();
    for (index, stmt) in body.iter().enumerate() {
        if matches!(stmt, Stmt::Loc(_)) {
            continue;
        }
        if let Some((prior, object)) = previous.take()
            && operand(stmt, release) == Some(object)
        {
            hidden.extend([prior, index]);
        } else if let Some(object) = operand(stmt, retain) {
            previous = Some((index, object));
        }
    }
    let mut hidden = hidden.into_iter().peekable();
    let mut index = 0;
    body.retain(|_| {
        let keep = hidden.next_if_eq(&index).is_none();
        index += 1;
        keep
    });
}

fn operand<'a>(stmt: &'a Stmt, function: &str) -> Option<&'a Expr> {
    let Stmt::Expr(Expr::Call { callee, args }) = stmt else {
        return None;
    };
    let [object @ Expr::Var(_)] = args.as_slice() else {
        return None;
    };
    let Expr::Global(name) = callee.as_ref() else {
        return None;
    };
    (name.strip_prefix('_').unwrap_or(name) == function).then_some(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(name: &str, value: &str) -> Stmt {
        Stmt::Expr(Expr::Call {
            callee: Box::new(Expr::Global(name.into())),
            args: vec![Expr::Var(value.into())],
        })
    }

    #[test]
    fn folds_only_unused_adjacent_pairs_in_the_same_block() {
        let retain = call("_swift_retain", "object");
        let release = call("_swift_release", "object");
        let other = call("_swift_release", "other");
        let separated = vec![
            retain.clone(),
            Stmt::Label("target".into()),
            release.clone(),
        ];
        let mut body = vec![
            Stmt::Loop(vec![retain.clone(), Stmt::Loc(7), release]),
            retain.clone(),
            other.clone(),
        ];
        body.extend(separated.iter().cloned());
        fold_pairs(&mut body, "swift_retain", "swift_release");
        assert_eq!(&body[..3], &[Stmt::Loop(vec![Stmt::Loc(7)]), retain, other]);
        assert_eq!(&body[3..], separated.as_slice());
    }
}
