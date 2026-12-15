//! Stages: steps that take typed artifacts and give typed artifacts ([ADR-0037]).
//!
//! The passes of [`AnalysisPass`](crate::AnalysisPass) build a [`Program`](crate::Program).
//! The steps after it (lifting, structuring, printing, scanning) differ by language and
//! carry their own types, so they are described here, one level up: a stage names the
//! kinds it needs and the kinds it gives, and a [`Route`] (the stages of one language
//! profile) runs those that a goal needs, in the order that the kinds ask for.
//!
//! The engine is generic over the context `C` that stages read (the program, the
//! function, the options of a request), so it does not depend on the crates that define
//! the artifact types.
//!
//! [ADR-0037]: ../../../docs/adr/0037-compose-analysis-as-typed-stages-chosen-by-language.md

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

/// The name of a kind of artifact. The Rust type that a kind holds is fixed by the stages
/// that give it, and checked when a stage takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Kind(pub &'static str);

/// One requirement of a stage.
#[derive(Debug, Clone, Copy)]
pub enum Need {
    /// this kind
    One(Kind),
    /// any one of these kinds; the first that the route can give is used
    Any(&'static [Kind]),
}

/// A step from artifacts to artifacts.
pub trait Stage<C>: Send + Sync {
    fn name(&self) -> &'static str;
    /// What must be there for the stage to run: all of these.
    fn needs(&self) -> &[Need];
    /// What the stage uses if it is already there, and works without. It is never made for it.
    fn optional(&self) -> &[Kind] {
        &[]
    }
    fn gives(&self) -> &[Kind];
    fn run(&self, cx: &C, store: &mut Store) -> Result<(), String>;
}

/// The artifacts of one run.
#[derive(Default)]
pub struct Store {
    items: HashMap<Kind, Arc<dyn Any + Send + Sync>>,
    ran: Vec<&'static str>,
    failed: Option<&'static str>,
}

impl Store {
    pub fn new() -> Store {
        Store::default()
    }
    pub fn put<T: Any + Send + Sync>(&mut self, kind: Kind, value: T) {
        self.items.insert(kind, Arc::new(value));
    }
    pub fn has(&self, kind: Kind) -> bool {
        self.items.contains_key(&kind)
    }
    /// The artifact of `kind`, if it is there and holds a `T`.
    pub fn get<T: Any + Send + Sync>(&self, kind: Kind) -> Option<Arc<T>> {
        Arc::clone(self.items.get(&kind)?).downcast::<T>().ok()
    }
    /// The artifact of `kind`, or the reason that a stage cannot go on.
    pub fn need<T: Any + Send + Sync>(&self, kind: Kind) -> Result<Arc<T>, String> {
        self.get(kind).ok_or_else(|| {
            format!(
                "`{}` is not available as the type that was asked for",
                kind.0
            )
        })
    }
    /// The stage that failed, when a run ended in an error. The error itself is returned
    /// as the stage gave it, so that a route does not change the messages of what it wraps.
    pub fn failed(&self) -> Option<&'static str> {
        self.failed
    }
    /// The names of the stages that ran, in order.
    pub fn ran(&self) -> &[&'static str] {
        &self.ran
    }
}

/// The stages of one language profile.
pub struct Route<C> {
    stages: Vec<Box<dyn Stage<C>>>,
}

impl<C> Route<C> {
    pub fn new(stages: Vec<Box<dyn Stage<C>>>) -> Route<C> {
        Route { stages }
    }

    /// The stages to run, in order, to get `goal` when `have` is already in the store.
    /// Fails when a kind is not given by any stage of the route, when two stages give the
    /// same kind (the profile has to name the route, so it does not leave a choice), or when
    /// the stages need each other in a cycle.
    pub fn plan(&self, have: &[Kind], goal: Kind) -> Result<Vec<&'static str>, String> {
        let mut order: Vec<usize> = vec![];
        let mut open: Vec<Kind> = vec![];
        self.visit(goal, have, &mut order, &mut open)?;
        Ok(order.iter().map(|&i| self.stages[i].name()).collect())
    }

    fn provider(&self, kind: Kind) -> Result<Option<usize>, String> {
        let mut found = (0..self.stages.len()).filter(|&i| self.stages[i].gives().contains(&kind));
        let first = found.next();
        if let Some(second) = found.next() {
            return Err(format!(
                "`{}` is given by `{}` and by `{}`: the route has to give one",
                kind.0,
                self.stages[first.unwrap()].name(),
                self.stages[second].name()
            ));
        }
        Ok(first)
    }

    fn visit(
        &self,
        kind: Kind,
        have: &[Kind],
        order: &mut Vec<usize>,
        open: &mut Vec<Kind>,
    ) -> Result<(), String> {
        if have.contains(&kind) {
            return Ok(());
        }
        let Some(i) = self.provider(kind)? else {
            return Err(format!("no stage of the route gives `{}`", kind.0));
        };
        if order.contains(&i) {
            return Ok(());
        }
        if open.contains(&kind) {
            return Err(format!("the stages need `{}` in a cycle", kind.0));
        }
        open.push(kind);
        for need in self.stages[i].needs() {
            match need {
                Need::One(k) => self.visit(*k, have, order, open)?,
                Need::Any(alternatives) => {
                    let mut last = Err(String::from("an empty choice"));
                    let mut done = false;
                    for k in *alternatives {
                        // try on a copy: a failed alternative leaves nothing behind
                        let (mut o, mut op) = (order.clone(), open.clone());
                        match self.visit(*k, have, &mut o, &mut op) {
                            Ok(()) => {
                                *order = o;
                                done = true;
                                break;
                            }
                            Err(e) => last = Err(e),
                        }
                    }
                    if !done {
                        return last;
                    }
                }
            }
        }
        open.pop();
        order.push(i);
        Ok(())
    }

    /// Run what `goal` needs on top of what `store` holds, and return the goal.
    pub fn run<T: Any + Send + Sync>(
        &self,
        cx: &C,
        store: &mut Store,
        goal: Kind,
    ) -> Result<Arc<T>, String> {
        let have: Vec<Kind> = store.items.keys().copied().collect();
        for name in self.plan(&have, goal)? {
            let stage = self.stages.iter().find(|s| s.name() == name).unwrap();
            if let Err(e) = stage.run(cx, store) {
                store.failed = Some(name);
                return Err(e);
            }
            store.ran.push(name);
        }
        store.need(goal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: Kind = Kind("bytes");
    const IR: Kind = Kind("ir");
    const AST: Kind = Kind("ast");
    const SRC: Kind = Kind("src");
    const FINDINGS: Kind = Kind("findings");

    /// a stage that writes `text` (its name and what it saw) into each kind that it gives
    struct Step {
        name: &'static str,
        needs: Vec<Need>,
        optional: Vec<Kind>,
        gives: Vec<Kind>,
    }

    impl Stage<()> for Step {
        fn name(&self) -> &'static str {
            self.name
        }
        fn needs(&self) -> &[Need] {
            &self.needs
        }
        fn optional(&self) -> &[Kind] {
            &self.optional
        }
        fn gives(&self) -> &[Kind] {
            &self.gives
        }
        fn run(&self, _: &(), store: &mut Store) -> Result<(), String> {
            let mut seen = vec![];
            for n in &self.needs {
                match n {
                    Need::One(k) => seen.push(k.0),
                    Need::Any(ks) => seen.extend(ks.iter().filter(|k| store.has(**k)).map(|k| k.0)),
                }
            }
            seen.extend(self.optional.iter().filter(|k| store.has(**k)).map(|k| k.0));
            for g in &self.gives {
                store.put(*g, format!("{}({})", self.name, seen.join("+")));
            }
            Ok(())
        }
    }

    fn step(
        name: &'static str,
        needs: Vec<Need>,
        optional: Vec<Kind>,
        gives: Vec<Kind>,
    ) -> Box<dyn Stage<()>> {
        Box::new(Step {
            name,
            needs,
            optional,
            gives,
        })
    }

    fn native() -> Route<()> {
        Route::new(vec![
            step("lift", vec![Need::One(BYTES)], vec![], vec![IR]),
            step("structure", vec![Need::One(IR)], vec![], vec![AST]),
            step("print", vec![Need::One(AST)], vec![], vec![SRC]),
            // a detector that takes the source and the AST or the IR
            step(
                "detect",
                vec![Need::One(SRC), Need::Any(&[AST, IR])],
                vec![],
                vec![FINDINGS],
            ),
        ])
    }

    #[test]
    fn only_the_stages_that_a_goal_needs_run_in_the_order_of_the_kinds() {
        let r = native();
        assert_eq!(
            r.plan(&[BYTES], SRC).unwrap(),
            ["lift", "structure", "print"]
        );
        assert_eq!(r.plan(&[BYTES], IR).unwrap(), ["lift"]);
        // what is already there is not made again
        assert_eq!(r.plan(&[BYTES, IR], SRC).unwrap(), ["structure", "print"]);
        assert!(r.plan(&[BYTES, SRC], SRC).unwrap().is_empty());
    }

    #[test]
    fn a_choice_takes_the_first_kind_that_the_route_can_give() {
        let r = native();
        assert_eq!(
            r.plan(&[BYTES], FINDINGS).unwrap(),
            ["lift", "structure", "print", "detect"]
        );
        // a script has a source and nothing else: the choice is open, so it is not met
        assert!(r.plan(&[SRC], FINDINGS).is_err());
        // with only the IR given, the choice falls to it
        let only_ir = Route::new(vec![
            step("print", vec![Need::One(IR)], vec![], vec![SRC]),
            step(
                "detect",
                vec![Need::One(SRC), Need::Any(&[AST, IR])],
                vec![],
                vec![FINDINGS],
            ),
        ]);
        assert_eq!(only_ir.plan(&[IR], FINDINGS).unwrap(), ["print", "detect"]);
    }

    #[test]
    fn an_optional_input_is_used_when_it_is_there_and_never_made() {
        let r = Route::new(vec![
            step("print", vec![Need::One(BYTES)], vec![], vec![SRC]),
            step("lift", vec![Need::One(BYTES)], vec![], vec![IR]),
            step("detect", vec![Need::One(SRC)], vec![IR], vec![FINDINGS]),
        ]);
        assert_eq!(r.plan(&[BYTES], FINDINGS).unwrap(), ["print", "detect"]);
        let mut with = Store::new();
        with.put(BYTES, String::from("b"));
        with.put(IR, String::from("ir"));
        let f = r.run::<String>(&(), &mut with, FINDINGS).unwrap();
        assert_eq!(*f, "detect(src+ir)");
        let mut without = Store::new();
        without.put(BYTES, String::from("b"));
        let f = r.run::<String>(&(), &mut without, FINDINGS).unwrap();
        assert_eq!(*f, "detect(src)");
        assert_eq!(without.ran(), ["print", "detect"]);
    }

    #[test]
    fn a_route_that_leaves_a_choice_or_a_gap_is_refused() {
        let twice = Route::new(vec![
            step("a", vec![], vec![], vec![AST]),
            step("b", vec![], vec![], vec![AST]),
        ]);
        let e = twice.plan(&[], AST).unwrap_err();
        assert!(e.contains("`a` and by `b`"), "{e}");
        let gap = native();
        assert!(gap.plan(&[], SRC).unwrap_err().contains("`bytes`"));
        let cycle = Route::new(vec![
            step("a", vec![Need::One(IR)], vec![], vec![AST]),
            step("b", vec![Need::One(AST)], vec![], vec![IR]),
        ]);
        assert!(cycle.plan(&[], AST).unwrap_err().contains("cycle"));
    }

    #[test]
    fn a_failing_stage_is_recorded_and_stops_the_run() {
        struct Fails;
        impl Stage<()> for Fails {
            fn name(&self) -> &'static str {
                "fails"
            }
            fn needs(&self) -> &[Need] {
                &[]
            }
            fn gives(&self) -> &[Kind] {
                &[IR]
            }
            fn run(&self, _: &(), _: &mut Store) -> Result<(), String> {
                Err("no lifter".into())
            }
        }
        let r = Route::new(vec![Box::new(Fails)]);
        let mut s = Store::new();
        assert_eq!(r.run::<String>(&(), &mut s, IR).unwrap_err(), "no lifter");
        assert_eq!(s.failed(), Some("fails"));
        assert!(s.ran().is_empty());
    }
}
