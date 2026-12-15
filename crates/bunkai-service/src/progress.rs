//! What the engine is doing, and how long each step took ([ADR-0038]).
//!
//! A job (opening a file, and later the decompiler's preparation) is a graph of steps. Its
//! state is kept apart from the open program, so that it can be read while the job holds the
//! program: the UI asks for it every moment while it waits, and can ask to stop.
//!
//! [ADR-0038]: ../../../docs/adr/0038-show-the-analysis-as-a-pipeline-with-progress-and-cancel.md

use crate::types::{PipelineKind, PipelineNode, PipelineProgress, PipelineState, PipelineStatus};
use bunkai_core::{CANCELLED, PassObserver, PluginRegistry};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// the step that reads and parses the file
pub const LOAD: &str = "load";
/// the step that matches the code of well-known library functions
pub const SIGNATURES: &str = "signatures";
/// the step of a scan for vulnerabilities
pub const SCAN: &str = "scan";
/// the step of the user's edit of a function
pub const EDIT: &str = "edit";
/// the decompiler's work on the whole program, which goes on after the file is open
pub const DECOMPILE: &str = "decompile";

#[derive(Default)]
struct Inner {
    busy: bool,
    label: String,
    nodes: Vec<Node>,
    /// the work that goes on in the background after the job
    background: Option<Node>,
}

struct Node {
    info: PipelineNode,
    started: Option<Instant>,
}

/// The state of the job that runs or ran last, and the request to stop it.
#[derive(Default)]
pub struct Progress {
    inner: Mutex<Inner>,
    cancel: AtomicBool,
    /// counts the files and the runs of the background work; work of an older one stops
    epoch: AtomicU64,
}

thread_local! {
    /// the job that the code on this thread belongs to
    static CURRENT: RefCell<Option<Arc<Progress>>> = const { RefCell::new(None) };
}

/// The job that the calling thread runs, if any.
pub fn current() -> Option<Arc<Progress>> {
    CURRENT.with(|c| c.borrow().clone())
}

/// Ends the job when it goes out of scope.
pub struct Job {
    progress: Arc<Progress>,
    /// the job began here; a job inside another one is part of it
    owner: bool,
}

impl Drop for Job {
    fn drop(&mut self) {
        if self.owner {
            let mut g = self.progress.lock();
            g.busy = false;
            // a run that ended well and left steps that never ran: their results were there
            // already (a program restored from the cache of the project)
            let stopped = g.nodes.iter().any(|n| {
                matches!(
                    n.info.status,
                    PipelineStatus::Failed | PipelineStatus::Cancelled
                )
            });
            if !stopped {
                for n in g.nodes.iter_mut() {
                    if n.info.status == PipelineStatus::Pending {
                        n.info.status = PipelineStatus::Skipped;
                    }
                }
            }
            drop(g);
            CURRENT.with(|c| *c.borrow_mut() = None);
        }
    }
}

impl Progress {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begin a job whose steps are `nodes`, on this thread. A job that is already running
    /// here keeps its steps: the file that a project opens is part of the opening.
    pub fn begin(self: &Arc<Self>, label: &str, nodes: Vec<PipelineNode>) -> Job {
        if current().is_some() {
            return Job {
                progress: Arc::clone(self),
                owner: false,
            };
        }
        self.cancel.store(false, Ordering::SeqCst);
        self.epoch.fetch_add(1, Ordering::SeqCst);
        {
            let mut g = self.lock();
            g.busy = true;
            g.label = label.to_string();
            g.background = None;
            g.nodes = nodes
                .into_iter()
                .map(|info| Node {
                    info,
                    started: None,
                })
                .collect();
        }
        CURRENT.with(|c| *c.borrow_mut() = Some(Arc::clone(self)));
        Job {
            progress: Arc::clone(self),
            owner: true,
        }
    }

    /// Ask the job to stop at the next step.
    pub fn request_cancel(&self) {
        let mut g = self.lock();
        if g.busy {
            self.cancel.store(true, Ordering::SeqCst);
        } else if let Some(n) = g
            .background
            .as_mut()
            .filter(|n| n.info.status == PipelineStatus::Running)
        {
            // the background work ends at its next step
            self.epoch.fetch_add(1, Ordering::SeqCst);
            n.info.status = PipelineStatus::Cancelled;
            if let Some(t) = n.started.take() {
                n.info.elapsed_ms = Some(t.elapsed().as_millis() as u64);
            }
        }
    }

    /// Begin the work that goes on in the background; the number tells it from later ones.
    pub fn begin_background(&self, label: &str) -> u64 {
        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let mut g = self.lock();
        let requires = vec![SIGNATURES.to_string()];
        g.background = Some(Node {
            info: PipelineNode {
                id: DECOMPILE.to_string(),
                label: label.to_string(),
                kind: PipelineKind::Decompile,
                status: PipelineStatus::Running,
                elapsed_ms: None,
                detail: None,
                progress: None,
                requires,
            },
            started: Some(Instant::now()),
        });
        epoch
    }

    /// Whether the background work of `epoch` goes on: no other file was opened and
    /// nothing asked it to stop.
    pub fn background_goes_on(&self, epoch: u64) -> bool {
        self.epoch.load(Ordering::SeqCst) == epoch
    }

    /// How far the background work is; false when it should stop.
    pub fn background_progress(&self, epoch: u64, done: u64, total: u64) -> bool {
        if !self.background_goes_on(epoch) {
            return false;
        }
        if let Some(n) = self.lock().background.as_mut() {
            n.info.progress = Some(PipelineProgress { done, total });
        }
        true
    }

    /// The background work of `epoch` finished (a stop was already shown by the request).
    pub fn end_background(&self, epoch: u64) {
        let mut g = self.lock();
        if self.background_goes_on(epoch)
            && let Some(n) = g.background.as_mut()
            && n.info.status == PipelineStatus::Running
        {
            n.info.status = PipelineStatus::Done;
            if let Some(t) = n.started.take() {
                n.info.elapsed_ms = Some(t.elapsed().as_millis() as u64);
            }
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// The state, with the time of the step that runs counted up to now.
    pub fn snapshot(&self) -> PipelineState {
        let g = self.lock();
        PipelineState {
            busy: g.busy,
            cancelling: g.busy && self.is_cancelled(),
            label: g.label.clone(),
            nodes: g
                .nodes
                .iter()
                .chain(g.background.iter())
                .map(|n| {
                    let mut info = n.info.clone();
                    if info.status == PipelineStatus::Running
                        && let Some(t) = n.started
                    {
                        info.elapsed_ms = Some(t.elapsed().as_millis() as u64);
                    }
                    info
                })
                .collect(),
        }
    }

    fn with_node(&self, id: &str, f: impl FnOnce(&mut Node)) {
        if let Some(n) = self.lock().nodes.iter_mut().find(|n| n.info.id == id) {
            f(n);
        }
    }

    pub fn start(&self, id: &str) {
        self.with_node(id, |n| {
            n.info.status = PipelineStatus::Running;
            n.started = Some(Instant::now());
        });
    }

    pub fn finish(&self, id: &str, elapsed: Duration) {
        self.with_node(id, |n| {
            n.info.status = PipelineStatus::Done;
            n.info.elapsed_ms = Some(elapsed.as_millis() as u64);
            n.started = None;
        });
    }

    pub fn skip(&self, id: &str) {
        self.with_node(id, |n| n.info.status = PipelineStatus::Skipped);
    }

    pub fn detail(&self, id: &str, text: String) {
        self.with_node(id, |n| n.info.detail = Some(text));
    }

    pub fn progress(&self, id: &str, done: u64, total: u64) {
        self.with_node(id, |n| {
            n.info.progress = Some(PipelineProgress { done, total })
        });
    }

    /// The step that runs ends with an error: the job was stopped, or it failed.
    pub fn fail(&self, error: &str) {
        let cancelled = error == CANCELLED;
        let mut g = self.lock();
        for n in g.nodes.iter_mut() {
            match n.info.status {
                PipelineStatus::Running => {
                    n.info.status = if cancelled {
                        PipelineStatus::Cancelled
                    } else {
                        PipelineStatus::Failed
                    };
                    if let Some(t) = n.started.take() {
                        n.info.elapsed_ms = Some(t.elapsed().as_millis() as u64);
                    }
                    if !cancelled {
                        n.info.detail = Some(error.to_string());
                    }
                }
                PipelineStatus::Pending if cancelled => n.info.status = PipelineStatus::Cancelled,
                _ => {}
            }
        }
    }

    /// Run a step that is not a pass: it is shown while it runs, and its time is kept.
    pub fn step<T>(&self, id: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        if self.is_cancelled() {
            self.fail(CANCELLED);
            return Err(CANCELLED.to_string());
        }
        self.start(id);
        let t = Instant::now();
        let r = f();
        match &r {
            Ok(_) => self.finish(id, t.elapsed()),
            Err(e) => self.fail(e),
        }
        r
    }
}

impl PassObserver for Progress {
    fn started(&self, pass: &str) {
        self.start(pass);
    }
    fn finished(&self, pass: &str, elapsed: Duration) {
        self.finish(pass, elapsed);
    }
    fn skipped(&self, pass: &str) {
        self.skip(pass);
    }
    fn cancelled(&self) -> bool {
        self.is_cancelled()
    }
}

/// Tells a [`Progress`] of the passes, and never asks them to stop: the passes that run after an
/// edit leave the program as the edit made it only when all of them ran.
pub struct NoCancel<'a>(pub &'a Progress);

impl PassObserver for NoCancel<'_> {
    fn started(&self, pass: &str) {
        self.0.start(pass);
    }
    fn finished(&self, pass: &str, elapsed: Duration) {
        self.0.finish(pass, elapsed);
    }
    fn skipped(&self, pass: &str) {
        self.0.skip(pass);
    }
}

/// Shows how far a scan is, and stops it when the job is asked to.
pub struct ScanWatch(pub Arc<Progress>);

impl bunkai_vuln::ScanObserver for ScanWatch {
    fn done(&self, done: usize, total: usize) {
        self.0.progress(SCAN, done as u64, total as u64);
    }
    fn cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

/// The step of a scan.
pub fn scan_nodes() -> Vec<PipelineNode> {
    vec![PipelineNode {
        id: SCAN.to_string(),
        label: "vulnerability scan".to_string(),
        kind: PipelineKind::Pass,
        status: PipelineStatus::Pending,
        elapsed_ms: None,
        detail: None,
        progress: None,
        requires: vec![],
    }]
}

/// The steps of editing a function: the edit, and each pass that depends on the functions.
pub fn editing_nodes(registry: &PluginRegistry, label: &str) -> Vec<PipelineNode> {
    let node = |id: &str, label: &str, requires: Vec<String>| PipelineNode {
        id: id.to_string(),
        label: label.to_string(),
        kind: PipelineKind::Pass,
        status: PipelineStatus::Pending,
        elapsed_ms: None,
        detail: None,
        progress: None,
        requires,
    };
    let mut out = vec![node(EDIT, label, vec![])];
    let stale = bunkai_core::Program::dependents(registry, "functions");
    for pass in registry.passes() {
        let name = pass.info().name;
        if stale.contains(&name) {
            out.push(node(&name, &name, vec![EDIT.to_string()]));
        }
    }
    out
}

/// The steps of opening a file: reading it, the passes of the registry in the order they
/// run (each after the passes that give what it needs), and the matching of library code.
pub fn opening_nodes(
    registry: &PluginRegistry,
    pipeline: &crate::config::Pipeline,
) -> Vec<PipelineNode> {
    let node = |id: &str, label: &str, kind, requires: Vec<String>| PipelineNode {
        id: id.to_string(),
        label: label.to_string(),
        kind,
        status: PipelineStatus::Pending,
        elapsed_ms: None,
        detail: None,
        progress: None,
        requires,
    };
    let mut out = vec![node(LOAD, "load", PipelineKind::Load, vec![])];
    let goals = pipeline.goals(registry).ok().flatten();
    let goals: Option<Vec<&str>> = goals
        .as_ref()
        .map(|g| g.iter().map(String::as_str).collect());
    let passes = registry.pipeline(goals.as_deref()).unwrap_or_default();
    for pass in &passes {
        let name = pass.info().name;
        let mut requires: Vec<String> = pass
            .requires()
            .iter()
            .flat_map(|r| {
                passes
                    .iter()
                    .filter(move |q| q.provides().contains(r))
                    .map(|q| q.info().name)
            })
            .filter(|q| *q != name)
            .collect();
        requires.sort();
        requires.dedup();
        if requires.is_empty() {
            requires.push(LOAD.to_string());
        }
        out.push(node(&name, &name, PipelineKind::Pass, requires));
    }
    let last: Vec<String> = out
        .iter()
        .filter(|n| n.kind == PipelineKind::Pass)
        .map(|n| n.id.clone())
        .collect();
    let last = if last.is_empty() {
        vec![LOAD.to_string()]
    } else {
        last
    };
    if pipeline.signatures {
        out.push(node(
            SIGNATURES,
            "signatures",
            PipelineKind::Pass,
            last.clone(),
        ));
    }
    if pipeline.decompile == crate::config::Decompile::Eager {
        let after = if pipeline.signatures {
            vec![SIGNATURES.to_string()]
        } else {
            last
        };
        out.push(node(
            DECOMPILE,
            "decompiler",
            PipelineKind::Decompile,
            after,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes() -> Vec<PipelineNode> {
        opening_nodes(
            PluginRegistry::global(),
            &crate::config::Pipeline::default(),
        )
    }

    fn status(p: &Progress, id: &str) -> PipelineStatus {
        p.snapshot()
            .nodes
            .into_iter()
            .find(|n| n.id == id)
            .unwrap()
            .status
    }

    #[test]
    fn the_steps_of_opening_are_the_passes_after_each_other_that_they_need() {
        let n = nodes();
        assert_eq!(n[0].id, LOAD);
        assert_eq!(n.last().unwrap().id, SIGNATURES);
        let ids: Vec<&str> = n.iter().map(|x| x.id.as_str()).collect();
        for x in &n {
            for r in &x.requires {
                // what a step needs comes before it
                assert!(
                    ids.iter().position(|i| i == r) < ids.iter().position(|i| *i == x.id),
                    "{} needs {r}",
                    x.id
                );
            }
        }
        // every step but the first has something it comes after
        assert!(n[1..].iter().all(|x| !x.requires.is_empty()));
    }

    #[test]
    fn a_job_shows_the_step_that_runs_and_the_time_of_those_that_ran() {
        let p = Arc::new(Progress::default());
        let first = nodes()[1].id.clone();
        {
            let _job = p.begin("a.bin", nodes());
            assert!(p.snapshot().busy);
            assert_eq!(p.snapshot().label, "a.bin");
            let pr = current().unwrap();
            pr.step(LOAD, || Ok(())).unwrap();
            assert_eq!(status(&p, LOAD), PipelineStatus::Done);
            pr.start(&first);
            assert_eq!(status(&p, &first), PipelineStatus::Running);
            pr.finish(&first, Duration::from_millis(7));
        }
        let s = p.snapshot();
        assert!(!s.busy);
        let f = s.nodes.iter().find(|n| n.id == first).unwrap();
        assert_eq!((f.status, f.elapsed_ms), (PipelineStatus::Done, Some(7)));
        // steps that never ran, in a job that ended well, had their results already
        assert_eq!(status(&p, SIGNATURES), PipelineStatus::Skipped);
        assert!(current().is_none());
    }

    #[test]
    fn a_job_that_is_asked_to_stop_ends_at_the_next_step() {
        let p = Arc::new(Progress::default());
        let _job = p.begin("a.bin", nodes());
        let pr = current().unwrap();
        pr.step(LOAD, || Ok(())).unwrap();
        assert!(!p.snapshot().cancelling);
        p.request_cancel();
        assert!(p.snapshot().cancelling);
        let e = pr.step(SIGNATURES, || Ok(())).unwrap_err();
        assert_eq!(e, CANCELLED);
        assert_eq!(status(&p, SIGNATURES), PipelineStatus::Cancelled);
        assert_eq!(status(&p, LOAD), PipelineStatus::Done);
    }

    #[test]
    fn a_job_inside_a_job_is_part_of_it() {
        let p = Arc::new(Progress::default());
        let _outer = p.begin("project", nodes());
        {
            let _inner = p.begin("file", vec![]);
            assert_eq!(p.snapshot().label, "project");
        }
        assert!(
            p.snapshot().busy,
            "the inner job does not end the outer one"
        );
    }

    #[test]
    fn a_stop_request_with_no_job_does_nothing() {
        let p = Arc::new(Progress::default());
        p.request_cancel();
        let _job = p.begin("a.bin", nodes());
        assert!(!p.is_cancelled());
    }
}

#[cfg(test)]
mod background_tests {
    use super::*;

    #[test]
    fn the_background_work_shows_as_a_node_and_ends_once() {
        let p = Arc::new(Progress::default());
        let epoch = p.begin_background("decompiler");
        assert!(p.background_progress(epoch, 2, 10));
        let n = p.snapshot().nodes.pop().unwrap();
        assert_eq!(n.id, DECOMPILE);
        assert_eq!(n.status, PipelineStatus::Running);
        assert_eq!(n.progress.unwrap().done, 2);
        p.end_background(epoch);
        assert_eq!(p.snapshot().nodes[0].status, PipelineStatus::Done);
    }

    #[test]
    fn a_stop_ends_the_background_work_at_its_next_step() {
        let p = Arc::new(Progress::default());
        let epoch = p.begin_background("decompiler");
        p.request_cancel();
        assert_eq!(p.snapshot().nodes[0].status, PipelineStatus::Cancelled);
        assert!(!p.background_progress(epoch, 3, 10));
        p.end_background(epoch);
        assert_eq!(p.snapshot().nodes[0].status, PipelineStatus::Cancelled);
    }

    #[test]
    fn a_new_file_ends_the_background_work_of_the_old_one() {
        let p = Arc::new(Progress::default());
        let old = p.begin_background("decompiler");
        let job = p.begin("b", vec![]);
        assert!(!p.background_goes_on(old));
        drop(job);
        assert!(p.snapshot().nodes.is_empty());
    }
}
