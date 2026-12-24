//! The dependency manifests of a Python program (ADR-0029): which packages it
//! declares, and which versions of them.
//!
//! Every declaration counts: development and optional dependencies too, and
//! environment markers are ignored. A part that cannot be read is skipped,
//! and a version that cannot be read is an unknown one.

use bunkai_flow::Packages;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Requirements,
    Pyproject,
    PipfileLock,
    PoetryLock,
    Dockerfile,
}

fn kind_of(path: &str) -> Option<Kind> {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let is_txt = name.ends_with(".txt");
    let in_requirements = dir.rsplit('/').next() == Some("requirements");
    match name {
        "pyproject.toml" => Some(Kind::Pyproject),
        "pipfile.lock" => Some(Kind::PipfileLock),
        "poetry.lock" => Some(Kind::PoetryLock),
        _ if is_txt && (name.starts_with("requirements") || in_requirements) => {
            Some(Kind::Requirements)
        }
        _ if name == "dockerfile"
            || name.starts_with("dockerfile.")
            || name.ends_with(".dockerfile") =>
        {
            Some(Kind::Dockerfile)
        }
        _ => None,
    }
}

/// Is this file a dependency manifest, going by its name?
pub fn is_manifest(path: &str) -> bool {
    kind_of(path).is_some()
}

/// Adds the packages that the manifest at `path` declares. A file that is not
/// a manifest, or does not parse, adds nothing.
pub fn read_manifest(path: &str, text: &str, out: &mut Packages) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match kind_of(path) {
        Some(Kind::Requirements) => {
            for line in logical_lines(text) {
                // a comment starts the line or follows a space
                let end = if line.starts_with('#') {
                    0
                } else {
                    line.find(" #").unwrap_or(line.len())
                };
                requirement(&line[..end], path, out);
            }
        }
        Some(Kind::Pyproject) => pyproject(path, text, out),
        Some(Kind::PipfileLock) => {
            let Ok(v) = serde_json::from_str::<Value>(text) else {
                return;
            };
            for group in ["default", "develop"] {
                for (name, d) in v[group].as_object().into_iter().flatten() {
                    out.declare(name, d["version"].as_str().unwrap_or(""), path);
                }
            }
        }
        Some(Kind::PoetryLock) => {
            let Ok(t) = text.parse::<toml::Table>() else {
                return;
            };
            let packages = t.get("package").and_then(toml::Value::as_array);
            for p in packages.into_iter().flatten() {
                let field = |k| p.get(k).and_then(toml::Value::as_str);
                if let Some(name) = field("name") {
                    let pin = field("version").map(|v| format!("=={v}"));
                    out.declare(name, &pin.unwrap_or_default(), path);
                }
            }
        }
        Some(Kind::Dockerfile) => dockerfile(path, text, out),
        None => {}
    }
}

/// The lines, with a trailing `\` joining the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut current = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
        } else {
            current.push_str(line);
            out.push(std::mem::take(&mut current));
        }
    }
    out.push(current);
    out
}

/// One requirement of PEP 508 (`name[extra] >=1,<2 ; marker`), or a line of a
/// requirements file, whose options (`-r`, `--hash=`) are left out.
fn requirement(text: &str, from: &str, out: &mut Packages) {
    let text = text.split(';').next().unwrap_or("");
    let text = text.split(" --").next().unwrap_or("").trim();
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(text.len());
    let (name, rest) = text.split_at(end);
    let is_file = [".whl", ".zip", ".gz"].iter().any(|e| name.ends_with(e));
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric()) || is_file {
        return;
    }
    let mut rest = rest.trim_start();
    if let Some(extras) = rest.strip_prefix('[') {
        rest = extras.split_once(']').map_or("", |(_, r)| r).trim_start();
    }
    let spec = rest.trim_start_matches('(').trim_end_matches(')').trim();
    if spec.starts_with('@') {
        // from a URL: the version is not written
        out.declare(name, "", from);
    } else if spec.is_empty() || spec.starts_with(['=', '<', '>', '~', '!']) {
        out.declare(name, spec, from);
    }
    // anything else is a path or a URL
}

fn pyproject(path: &str, text: &str, out: &mut Packages) {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return;
    };
    let table = |keys: &[&str]| -> Option<&toml::Table> {
        keys.iter()
            .try_fold(&doc, |t, k| t.get(*k).and_then(toml::Value::as_table))
    };
    // PEP 621 and PEP 735: arrays of requirements
    let main = table(&["project"]).and_then(|p| p.get("dependencies"));
    let groups = [
        table(&["project", "optional-dependencies"]),
        table(&["dependency-groups"]),
    ];
    let lists = main
        .into_iter()
        .chain(groups.into_iter().flatten().flat_map(toml::Table::values));
    for r in lists.filter_map(toml::Value::as_array).flatten() {
        if let Some(r) = r.as_str() {
            requirement(r, path, out);
        }
    }
    // Poetry: tables from the name to the version
    let grouped = table(&["tool", "poetry", "group"])
        .into_iter()
        .flat_map(toml::Table::values)
        .filter_map(|g| g.get("dependencies").and_then(toml::Value::as_table));
    let poetry = [
        table(&["tool", "poetry", "dependencies"]),
        table(&["tool", "poetry", "dev-dependencies"]),
    ];
    for (name, value) in poetry.into_iter().flatten().chain(grouped).flatten() {
        if name == "python" {
            continue;
        }
        // one version, `{ version = ".." }`, or one such table per platform
        let several = match value.as_array() {
            Some(a) => a.iter().collect(),
            None => vec![value],
        };
        for v in several {
            let version = v.as_str().or_else(|| v.get("version")?.as_str());
            out.declare(name, version.unwrap_or(""), path);
        }
    }
}

/// The packages named by the `pip install` commands of the `RUN` lines.
fn dockerfile(path: &str, text: &str, out: &mut Packages) {
    // comment lines may stand between continued lines
    let text: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| [l, "\n"])
        .collect();
    for line in logical_lines(&text) {
        let Some((instruction, command)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if !instruction.eq_ignore_ascii_case("run") {
            continue;
        }
        // `RUN ["pip", "install", "x"]` or a shell command
        let commands = match serde_json::from_str::<Vec<String>>(command.trim()) {
            Ok(words) => vec![words],
            Err(_) => shell_commands(command),
        };
        for words in commands {
            pip_install(&words, path, out);
        }
    }
}

/// The commands of a shell line as words, without quotes.
fn shell_commands(line: &str) -> Vec<Vec<String>> {
    let mut commands = vec![vec![]];
    let mut word: Option<String> = None;
    let mut quote = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.get_or_insert_default().push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if c.is_whitespace() || matches!(c, '&' | ';' | '|' | '(' | ')') => {
                if let (Some(w), Some(words)) = (word.take(), commands.last_mut()) {
                    words.push(w);
                }
                if !c.is_whitespace() {
                    commands.push(vec![]);
                }
            }
            None => word.get_or_insert_default().push(c),
        }
    }
    if let (Some(w), Some(words)) = (word, commands.last_mut()) {
        words.push(w);
    }
    commands
}

fn pip_install(words: &[String], path: &str, out: &mut Packages) {
    /// Options followed by a value, which is not a package.
    const WITH_VALUE: &[&str] = &[
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--trusted-host",
        "--cache-dir",
        "--timeout",
        "--retries",
        "--proxy",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--no-binary",
        "--only-binary",
        "--progress-bar",
        "--upgrade-strategy",
        "--log",
        "--cert",
        "--client-cert",
        "--config-settings",
        "--root-user-action",
    ];
    // `pip`, `pip3.12`, `/venv/bin/pip`, `python -m pip`
    let is_pip = |w: &String| {
        let name = w.rsplit('/').next().unwrap_or(w);
        name.strip_prefix("pip")
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
    };
    let Some(pip) = words.iter().position(is_pip) else {
        return;
    };
    let mut words = words[pip + 1..].iter();
    let mut installing = false;
    while let Some(w) = words.next() {
        if w.starts_with('-') {
            if WITH_VALUE.contains(&w.as_str()) {
                words.next();
            }
        } else if installing {
            requirement(w, path, out);
        } else if w == "install" {
            installing = true;
        } else {
            return;
        }
    }
}
