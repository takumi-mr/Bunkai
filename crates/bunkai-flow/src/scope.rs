//! How a name read in a scope finds its symbol. Languages differ, so the
//! front end picks the rules that match its language (or writes its own).

use crate::ir::{ScopeId, ScopeKind, SymbolKind, Unit, VarId};

pub trait ScopeRules {
    /// The symbol that `name` refers to when read in `scope`, if any.
    fn resolve(&self, unit: &Unit, scope: ScopeId, name: &str) -> Option<VarId>;
}

/// Python: the scope itself, then the enclosing function scopes, then the
/// module. Class scopes are visible only to the class body itself, not to
/// the functions nested in it. A symbol declared `global` is followed to the
/// module and one declared `nonlocal` to the enclosing scopes.
#[derive(Debug, Clone, Copy, Default)]
pub struct PythonScopes;

impl ScopeRules for PythonScopes {
    fn resolve(&self, unit: &Unit, scope: ScopeId, name: &str) -> Option<VarId> {
        let mut cur = Some(scope);
        let mut first = true;
        while let Some(s) = cur {
            let sc = unit.scope(s);
            if (first || sc.kind != ScopeKind::Class)
                && let Some(v) = unit.declared(s, name)
            {
                match unit.symbol(v).kind {
                    SymbolKind::Global => return module_symbol(unit, s, name),
                    SymbolKind::Nonlocal => {
                        return sc.parent.and_then(|p| self.resolve(unit, p, name));
                    }
                    _ => return Some(v),
                }
            }
            first = false;
            cur = sc.parent;
        }
        None
    }
}

/// The module-level symbol `name`, for a `global` declaration made in `from`.
fn module_symbol(unit: &Unit, from: ScopeId, name: &str) -> Option<VarId> {
    let mut cur = Some(from);
    let mut module = None;
    while let Some(s) = cur {
        if unit.scope(s).kind == ScopeKind::Module {
            module = Some(s);
        }
        cur = unit.scope(s).parent;
    }
    let v = unit.declared(module?, name)?;
    (!matches!(
        unit.symbol(v).kind,
        SymbolKind::Global | SymbolKind::Nonlocal
    ))
    .then_some(v)
}

/// Plain lexical scoping, as in C, Java and JavaScript's `let`: the scope
/// itself, then each enclosing scope in turn. Every kind of scope is visible
/// from the scopes nested in it.
#[derive(Debug, Clone, Copy, Default)]
pub struct LexicalScopes;

impl ScopeRules for LexicalScopes {
    fn resolve(&self, unit: &Unit, scope: ScopeId, name: &str) -> Option<VarId> {
        let mut cur = Some(scope);
        while let Some(s) = cur {
            if let Some(v) = unit.declared(s, name) {
                return Some(v);
            }
            cur = unit.scope(s).parent;
        }
        None
    }
}
