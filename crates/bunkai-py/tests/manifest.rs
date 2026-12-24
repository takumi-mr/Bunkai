use bunkai_flow::{Packages, TaintFinding};
use bunkai_py::{Source, is_manifest, lower, read_manifest, scan_with_packages};

fn read(path: &str, text: &str) -> Packages {
    let mut p = Packages::default();
    read_manifest(path, text, &mut p);
    p
}

/// The version of a package as written; panics when it is not declared once.
fn spec<'a>(p: &'a Packages, name: &str) -> &'a str {
    let d = p.declarations(name);
    assert_eq!(d.len(), 1, "{name}: {d:?}");
    &d[0].spec
}

#[test]
fn manifests_are_known_by_name() {
    for yes in [
        "requirements.txt",
        "a/requirements-dev.txt",
        "a\\requirements\\base.txt",
        "pyproject.toml",
        "Pipfile.lock",
        "poetry.lock",
        "Dockerfile",
        "docker/Dockerfile.web",
        "web.dockerfile",
    ] {
        assert!(is_manifest(yes), "{yes}");
    }
    for no in ["app.py", "notes.txt", "Cargo.lock", "package.json"] {
        assert!(!is_manifest(no), "{no}");
    }
}

#[test]
fn a_requirements_file() {
    let p = read(
        "requirements.txt",
        "\u{feff}# web\nFlask==2.0.1  # pinned\nPyYAML >=5.1, <6 ; python_version > '3'\n\
         uvicorn[standard]~=0.20\nrequests\n-r other.txt\n--index-url https://example.com\n\
         jinja2==2.10 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n\
         mine @ https://example.com/mine-1.0.zip\ngit+https://example.com/x.git#egg=x\n\
         ./local/pkg\nwheels/foo-1.0-py3-none-any.whl\nlxml (<5)\n",
    );
    assert_eq!(spec(&p, "flask"), "==2.0.1");
    assert_eq!(spec(&p, "pyyaml"), ">=5.1, <6");
    assert_eq!(spec(&p, "uvicorn"), "~=0.20");
    assert_eq!(spec(&p, "requests"), "");
    assert_eq!(spec(&p, "jinja2"), "==2.10");
    assert_eq!(spec(&p, "mine"), "");
    assert_eq!(spec(&p, "lxml"), "<5");
    for no in ["git", "local", "wheels", "other.txt", "r"] {
        assert!(!p.uses(no), "{no}");
    }
}

#[test]
fn a_pyproject_file() {
    let p = read(
        "pyproject.toml",
        r#"
[build-system]
requires = ["setuptools>=61"]
[project]
name = "app"
dependencies = ["flask>=2,<3", "pyyaml==5.3"]
[project.optional-dependencies]
xml = ["lxml<5"]
[dependency-groups]
dev = ["pytest", { include-group = "lint" }]
[tool.poetry.dependencies]
python = "^3.10"
numpy = "^1.15"
torch = { version = "2.1.0", extras = ["x"] }
local = { path = "../local" }
[tool.poetry.group.test.dependencies]
httpx = "*"
"#,
    );
    assert_eq!(spec(&p, "flask"), ">=2,<3");
    assert_eq!(spec(&p, "pyyaml"), "==5.3");
    assert_eq!(spec(&p, "lxml"), "<5");
    assert_eq!(spec(&p, "pytest"), "");
    assert_eq!(spec(&p, "numpy"), "^1.15");
    assert_eq!(spec(&p, "torch"), "2.1.0");
    assert_eq!(spec(&p, "local"), "");
    assert_eq!(spec(&p, "httpx"), "*");
    assert!(!p.uses("python") && !p.uses("setuptools"));
}

#[test]
fn lock_files() {
    let p = read(
        "Pipfile.lock",
        r#"{"_meta": {}, "default": {"pyyaml": {"version": "==5.3.1"}, "mine": {"path": "."}},
            "develop": {"pytest": {"version": "==8.0"}}}"#,
    );
    assert_eq!(spec(&p, "PyYAML"), "==5.3.1");
    assert_eq!(spec(&p, "mine"), "");
    assert_eq!(spec(&p, "pytest"), "==8.0");
    let p = read(
        "poetry.lock",
        "[[package]]\nname = \"PyYAML\"\nversion = \"6.0.1\"\n\n[[package]]\nname = \"flask\"\nversion = \"3.0\"\n[metadata]\nlock-version = \"2.0\"\n",
    );
    assert_eq!(spec(&p, "pyyaml"), "==6.0.1");
    assert_eq!(spec(&p, "flask"), "==3.0");
}

#[test]
fn the_pip_install_lines_of_a_dockerfile() {
    let p = read(
        "Dockerfile",
        "FROM python:3.9\nARG V=1\nENV pip install envvar\n\
         RUN apt-get install -y curl && pip3 install --no-cache-dir -r requirements.txt \\\n\
         # why\n    'pyyaml<5.4' \"flask==2.0\" && echo done\n\
         RUN python -m pip --quiet install -i https://example.com/simple lxml==$V .\n\
         RUN [\"pip\", \"install\", \"numpy==1.16.0\"]\nRUN pip uninstall requests\n",
    );
    assert_eq!(spec(&p, "pyyaml"), "<5.4");
    assert_eq!(spec(&p, "flask"), "==2.0");
    assert_eq!(spec(&p, "lxml"), "==$V");
    assert_eq!(spec(&p, "numpy"), "==1.16.0");
    for no in [
        "curl",
        "requirements.txt",
        "echo",
        "done",
        "requests",
        "envvar",
    ] {
        assert!(!p.uses(no), "{no}");
    }
}

#[test]
fn a_broken_manifest_declares_nothing() {
    for name in ["pyproject.toml", "poetry.lock", "Pipfile.lock"] {
        assert!(read(name, "[[[ not this").is_empty(), "{name}");
    }
    assert!(read("notes.txt", "flask==2").is_empty());
}

fn scan(text: &str, requirements: Option<&str>) -> Vec<TaintFinding> {
    let l = lower(&[Source {
        path: "app.py".into(),
        text: text.into(),
    }]);
    let p = requirements.map_or_else(Packages::default, |r| read("requirements.txt", r));
    scan_with_packages(&l, &p)
}

#[test]
fn the_declared_version_decides_whether_a_call_is_dangerous() {
    let src = "import yaml\ndef f():\n    return yaml.load(input())\n";
    let old = scan(src, Some("pyyaml==5.3.1"));
    assert_eq!(old.len(), 1);
    assert!((old[0].confidence - 0.9).abs() < 1e-6);
    assert_eq!(
        old[0].package.as_deref(),
        Some("affects pyyaml<5.4; requirements.txt declares ==5.3.1")
    );
    assert!(scan(src, Some("pyyaml==6.0")).is_empty());
    // a loose version, none, or no manifest at all: found, with less confidence
    for r in [Some("pyyaml>=5"), Some("pyyaml"), Some("flask"), None] {
        let f = scan(src, r);
        assert_eq!(f.len(), 1, "{r:?}");
        assert!((f[0].confidence - 0.63).abs() < 1e-6, "{r:?} {f:?}");
    }
}

#[test]
fn defaults_that_a_later_version_made_safe() {
    let src = "import numpy as np, torch, jwt\ndef f():\n    np.load(input())\n\
        def g():\n    torch.load(input())\n\
        def h():\n    torch.load(input(), weights_only=False)\n\
        def i(t, k):\n    jwt.decode(t, k, verify=False)\n";
    let lines = |r: &str| {
        let mut v: Vec<u32> = scan(src, Some(r))
            .iter()
            .map(|f| f.span.unwrap().line)
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(
        lines("numpy==1.16.0\ntorch==2.5\npyjwt==1.7.1"),
        [3, 5, 7, 9]
    );
    assert_eq!(lines("numpy==2.0\ntorch==2.6.0\npyjwt==2.8.0"), [7]);
}

#[test]
fn an_explicit_xml_parser_is_not_vouched_for_by_the_version() {
    let src = "from lxml import etree\ndef f():\n    etree.fromstring(input())\n\
        def g(p):\n    etree.fromstring(input(), p)\n\
        def h(p):\n    etree.fromstring(input(), parser=p)\n";
    assert_eq!(scan(src, Some("lxml==4.9")).len(), 3);
    assert_eq!(scan(src, Some("lxml==5.2")).len(), 2);
}

#[test]
fn a_request_parameter_is_input_only_with_a_web_framework() {
    let src = "import os\ndef view(request):\n    os.system(request.GET['cmd'])\n";
    assert_eq!(scan(src, None).len(), 1);
    assert_eq!(scan(src, Some("Django==4.2")).len(), 1);
    assert!(scan(src, Some("numpy==1.26")).is_empty());
    // a manifest that forgets the framework the code imports
    let importing = format!("from django.http import HttpResponse\n{src}");
    assert_eq!(scan(&importing, Some("numpy==1.26")).len(), 1);
}
