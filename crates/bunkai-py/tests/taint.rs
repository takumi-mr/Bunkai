use bunkai_flow::{Catalog, Severity, TaintFinding};
use bunkai_py::{Source, lower, python_catalog, scan};

fn run(list: &[(&str, &str)]) -> Vec<TaintFinding> {
    let srcs: Vec<Source> = list
        .iter()
        .map(|(p, t)| Source {
            path: (*p).into(),
            text: (*t).into(),
        })
        .collect();
    let l = lower(&srcs);
    assert!(l.syntax_errors.is_empty(), "{:?}", l.syntax_errors);
    scan(&l)
}

fn one(text: &str) -> Vec<TaintFinding> {
    run(&[("app.py", text)])
}

fn rules(f: &[TaintFinding]) -> Vec<(&str, u32)> {
    let mut v: Vec<_> = f.iter().map(|x| (x.rule.as_str(), x.cwe)).collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn the_bundled_catalog_parses() {
    let c = python_catalog();
    assert!(*c != Catalog::default());
}

#[test]
fn flask_command_injection() {
    let f = one(
        "from flask import Flask, request\nimport os\napp = Flask(__name__)\n\
         @app.route('/ping')\ndef ping():\n    host = request.args.get('host')\n    os.system('ping -c1 ' + host)\n",
    );
    assert_eq!(rules(&f), vec![("command-injection", 78)]);
    let x = &f[0];
    assert_eq!(x.source.as_deref(), Some("flask.request.args.get"));
    assert_eq!(x.sink, "os.system");
    assert_eq!(x.severity, Severity::High);
    assert_eq!(x.span.unwrap().line, 7);
    assert!(x.via.is_none());
}

#[test]
fn constants_and_clean_values_are_not_findings() {
    let f = one("import os, shlex\nfrom flask import request\n\
         def a():\n    os.system('ls -l')\n\
         def b():\n    os.system('echo ' + shlex.quote(request.args['x']))\n\
         def c():\n    n = int(request.args['n'])\n    os.system('sleep %d' % n)\n");
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn subprocess_needs_a_shell_to_be_injectable() {
    let src = |call: &str| format!("import subprocess\ndef f():\n    c = input()\n    {call}\n");
    assert!(one(&src("subprocess.run(['ls', c])")).is_empty());
    assert!(one(&src("subprocess.run(c)")).is_empty());
    let f = one(&src("subprocess.run(c, shell=True)"));
    assert_eq!(rules(&f), vec![("command-injection", 78)]);
    assert_eq!(f[0].source.as_deref(), Some("input"));
    // a variable that is not a constant does not count as `shell=True`
    assert!(one("import subprocess\ndef f(s):\n    subprocess.run(input(), shell=s)\n").is_empty());
}

#[test]
fn code_injection_and_deserialization() {
    let f = one("import pickle, yaml\nfrom flask import request\n\
         def a():\n    return eval(input())\n\
         def b():\n    return pickle.loads(request.data)\n\
         def c():\n    return yaml.load(request.data)\n\
         def d():\n    return yaml.load(request.data, Loader=yaml.SafeLoader)\n\
         def e():\n    return yaml.safe_load(request.data)\n");
    let by_fn = |name: &str| -> Vec<&TaintFinding> {
        f.iter()
            .filter(|x| {
                x.span.map(|s| s.line)
                    == Some(match name {
                        "a" => 4,
                        "b" => 6,
                        "c" => 8,
                        "d" => 10,
                        _ => 12,
                    })
            })
            .collect()
    };
    assert_eq!(by_fn("a")[0].cwe, 94);
    assert_eq!(by_fn("b")[0].cwe, 502);
    assert_eq!(by_fn("c")[0].cwe, 502);
    assert!(by_fn("d").is_empty(), "an explicit safe Loader");
    assert!(by_fn("e").is_empty());
}

#[test]
fn sql_injection_only_through_the_query_text() {
    let f = one("import sqlite3\nfrom flask import request\n\
         def bad(cur):\n    cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % request.args['n'])\n\
         def bad2(cur):\n    q = f\"SELECT * FROM t WHERE n = '{request.form['n']}'\"\n    cur.execute(q)\n\
         def good(cur):\n    cur.execute('SELECT * FROM t WHERE n = ?', (request.args['n'],))\n");
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().all(|x| x.cwe == 89 && x.sink == ".execute"));
}

#[test]
fn path_traversal_through_a_join() {
    let f = one("import os\nfrom flask import request\n\
         def get():\n    p = os.path.join('/srv/files', request.args['f'])\n    return open(p).read()\n\
         def safe():\n    n = os.path.basename(request.args['f'])\n    return open('/srv/' + n).read()\n");
    assert_eq!(rules(&f), vec![("path-traversal", 22)]);
    assert_eq!(f.len(), 1);
}

#[test]
fn a_view_parameter_named_request_is_input() {
    let f = one("import os\ndef view(request):\n    os.system(request.GET['cmd'])\n");
    assert_eq!(rules(&f), vec![("command-injection", 78)]);
    assert_eq!(f[0].source.as_deref(), Some("param:request"));
}

#[test]
fn a_flow_through_functions_in_other_files_is_found() {
    let f = run(&[
        (
            "svc/shell.py",
            "import os\ndef execute(cmd):\n    os.system('sh -c ' + cmd)\n",
        ),
        (
            "svc/main.py",
            "from svc.shell import execute\nfrom flask import request\n\
             def handler():\n    execute(request.args['c'])\n",
        ),
    ]);
    // reported where the value enters, naming the function it passes through
    assert_eq!(f.len(), 1, "{f:?}");
    let x = &f[0];
    assert_eq!(x.source.as_deref(), Some("flask.request.args"));
    assert_eq!(x.sink, "os.system");
    assert!(x.via.is_some());
    assert_eq!(x.span.unwrap().file, 1);
}

#[test]
fn calls_that_are_wrong_by_themselves_are_checks() {
    let f = one(
        "import requests, hashlib\nfrom flask import Flask\napp = Flask(__name__)\n\
         def a(u):\n    return requests.get(u, verify=False)\n\
         def b(u):\n    return requests.get(u, verify=True)\n\
         def c(d):\n    return hashlib.md5(d)\n\
         if __name__ == '__main__':\n    app.run(debug=True)\n",
    );
    let r = rules(&f);
    assert!(r.contains(&("tls-verify-disabled", 295)), "{r:?}");
    assert!(r.contains(&("weak-hash", 327)));
    assert!(r.contains(&("debug-enabled", 489)));
    assert_eq!(
        f.iter().filter(|x| x.rule == "tls-verify-disabled").count(),
        1,
        "only the call with verify=False"
    );
    assert!(f.iter().all(|x| x.source.is_none()));
}

#[test]
fn findings_come_most_likely_first() {
    let f = one("import os, hashlib\ndef a(d):\n    hashlib.md5(d)\n    os.system(input())\n");
    assert!(f.len() >= 2);
    assert!(f.windows(2).all(|w| w[0].confidence >= w[1].confidence));
    assert_eq!(f[0].rule, "command-injection");
}

#[test]
fn a_ctf_style_server() {
    // a small socket service: the line it reads reaches a shell, a query and eval
    let f = one("import socket, subprocess, sqlite3\n\
         def serve(conn):\n    data = conn.recv(1024).decode().strip()\n\
         \x20   if data.startswith('ping '):\n        out = subprocess.check_output('ping -c1 ' + data[5:], shell=True)\n\
         \x20       conn.send(out)\n\
         \x20   elif data.startswith('calc '):\n        conn.send(str(eval(data[5:])).encode())\n");
    let r = rules(&f);
    assert!(r.contains(&("command-injection", 78)), "{r:?}");
    assert!(r.contains(&("code-injection", 94)), "{r:?}");
    assert!(f.iter().all(|x| x.source.as_deref() == Some(".recv")));
}

#[test]
fn catalog_text_errors_name_the_line() {
    let e = Catalog::parse("source a\nsink b arg=x\n").unwrap_err();
    assert!(e.starts_with("line 2:"), "{e}");
    assert!(Catalog::parse("bogus a\n").is_err());
    assert!(Catalog::parse("sink a severity=huge\n").is_err());
    assert!(Catalog::parse("sink a when=nonsense\n").is_err());
    assert!(Catalog::parse("# only a comment\n\nsource x # note\n").is_ok());
}

/// How many findings a function with this body has.
fn count(imports: &str, body: &str) -> usize {
    let body = body.replace('\n', "\n    ");
    one(&format!("import {imports}\ndef f():\n    {body}\n")).len()
}

#[test]
fn a_condition_sees_names_dictionaries_and_positions() {
    let n = |body: &str| count("yaml", body);
    assert_eq!(n("yaml.load(input(), Loader=yaml.UnsafeLoader)"), 1);
    assert_eq!(n("yaml.load(input(), yaml.Loader)"), 1);
    assert_eq!(n("yaml.load(input(), yaml.SafeLoader)"), 0);
    assert_eq!(n("k = yaml.CLoader\nyaml.load(input(), Loader=k)"), 1);

    let n = |body: &str| count("jwt", body);
    assert_eq!(n("jwt.decode(t, options={'verify_signature': False})"), 1);
    assert_eq!(n("jwt.decode(t, options={'verify_signature': True})"), 0);
    assert_eq!(n("jwt.decode(t, options={'verify_exp': False})"), 0);
    assert_eq!(
        n("o = {'verify_signature': False}\njwt.decode(t, options=o)"),
        1
    );
    // changed before the call: no guess
    assert_eq!(
        n(
            "o = {'verify_signature': False}\no['verify_signature'] = True\njwt.decode(t, options=o)"
        ),
        0
    );

    let n = |body: &str| count("hashlib", body);
    assert_eq!(n("hashlib.md5(b)"), 1);
    assert_eq!(n("hashlib.md5(b, usedforsecurity=True)"), 1);
    assert_eq!(n("hashlib.md5(b, usedforsecurity=False)"), 0);
}

#[test]
fn the_value_of_a_dictionary_still_flows() {
    let n = |body: &str| count("os", body);
    assert_eq!(n("d = {'a': input()}\nos.system(d['a'])"), 1);
    assert_eq!(n("d = {input(): 'ls'}\nos.system(str(d))"), 1);
}

#[test]
fn the_key_of_a_lookup_does_not_flow_into_the_result() {
    let n = |body: &str| count("os", body);
    assert_eq!(n("d = {'a': 'ls'}\nos.system(d.get(input()))"), 0);
    // the default does, and so does what the table holds
    assert_eq!(n("d = {'a': 'ls'}\nos.system(d.get('a', input()))"), 1);
    assert_eq!(n("d = {'a': input()}\nos.system(d.get('a'))"), 1);
}

#[test]
fn the_stream_of_a_request_handler_is_input() {
    let f = one(
        "import os\nclass H:\n    def handle(self):\n        os.system(self.rfile.readline().decode())\n        os.system(self.wfile.name)\n",
    );
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].source.as_deref(), Some("field:rfile"));
}

#[test]
fn the_filter_of_an_ldap_search() {
    let n = |body: &str| count("ldap, ldap.filter", body);
    let pre = "s = ldap.initialize('x')\nu = input()\n";
    assert_eq!(
        n(&format!("{pre}s.search_s('ou=x', 2, '(uid=' + u + ')')")),
        1
    );
    assert_eq!(
        n(&format!(
            "{pre}s.search_s('ou=x', 2, filterstr='(uid=' + u + ')')"
        )),
        1
    );
    assert_eq!(
        n(&format!(
            "{pre}s.search_s('ou=x', 2, ldap.filter.escape_filter_chars(u))"
        )),
        0
    );
}

/// Whether a value reaches `os.system(x)` in a view with this decorator and parameters.
fn view(imports: &str, route: &str, params: &str, body: &str) -> bool {
    let f = one(&format!(
        "import os, re\n{imports}\n@app.{route}\ndef view({params}):\n    {}\n",
        body.replace('\n', "\n    ")
    ));
    f.iter().any(|x| x.cwe == 78)
}

#[test]
fn the_parts_of_a_url_are_input() {
    let v = |route: &str, params: &str| view("import flask", route, params, "os.system(x)");
    assert!(v("route('/a/<x>')", "x"));
    assert!(v("get('/a/<path:x>')", "x"));
    assert!(v("route(rule='/a/<string(length=2):x>')", "x"));
    assert!(v("get('/a/<x:str>')", "x"));
    // a converter that leaves nothing, a parameter that is not in the URL, no route
    assert!(!v("route('/a/<int:x>')", "x"));
    assert!(!v("route('/a/<uuid:x>')", "x"));
    assert!(!v("route('/a/<y>')", "y, x='ls'"));
    assert!(!v("errorhandler(404)", "x"));
    // Flask does not check annotations
    assert!(v("route('/a/<x>')", "x: int"));
    // one of several routes is enough
    assert!(v("route('/a/<int:x>')\n@app.route('/b/<x>')", "x"));
}

#[test]
fn the_parameters_of_a_fastapi_view_are_input_by_their_type() {
    let v = |params: &str| {
        view(
            "from fastapi import FastAPI\nfrom enum import Enum\nclass Kind(str, Enum):\n    A = 'a'\napp = FastAPI()",
            "get('/a/{x}')",
            params,
            "os.system(x)",
        )
    };
    for p in [
        "x",
        "x: str",
        "x: str = 'a'",
        "x: str | None = None",
        "x: Annotated[str, Query()]",
        "x: str = Form()",
        "x: Item",
    ] {
        assert!(v(p), "{p}");
    }
    for p in [
        "x: int",
        "x: Optional[int] = None",
        "x: uuid.UUID",
        "x: Kind",
        "x: str = Depends(user)",
        "x: Annotated[str, Depends(user)]",
        "x: str = Query(pattern='^[a-z]+$')",
        "x: BackgroundTasks",
    ] {
        assert!(!v(p), "{p}");
    }
    // the same code without FastAPI says nothing about who calls it
    assert!(!view("import other", "get('/a')", "x: str", "os.system(x)"));
}

#[test]
fn a_value_that_an_if_has_checked_is_harmless() {
    let safe = |body: &str| !view("from flask import abort", "route('/<x>')", "x", body);
    for body in [
        "if x in ('date', 'uptime'):\n    os.system(x)",
        "if x not in COMMANDS:\n    abort(404)\nos.system(x)",
        "if x not in COMMANDS:\n    return\nos.system(x)",
        "if x is None or x not in COMMANDS:\n    raise ValueError\nos.system(x)",
        "if re.fullmatch(r'[a-z]+', x) is None:\n    abort(400)\nos.system(x)",
        "if re.match(r'^[a-z]+$', x) and x:\n    os.system(x)",
        "if x.isalnum():\n    os.system(x)",
        "if x == 'date':\n    os.system(x)",
        "os.system(x if x in ('a', 'b') else 'a')",
        "if x not in COMMANDS:\n    x = 'date'\nos.system(x)",
    ] {
        assert!(safe(body), "{body}");
    }
    for body in [
        // checked, but not where it counts
        "if x in COMMANDS:\n    print(x)\nos.system(x)",
        "if x not in COMMANDS:\n    os.system(x)",
        "if x not in COMMANDS:\n    print('no')\nos.system(x)",
        "if x in COMMANDS or x:\n    os.system(x)",
        // not a check of what the value may be
        "if ';' not in x:\n    os.system(x)",
        "if x in flask.request.args:\n    os.system(x)",
        "if x != 'rm':\n    os.system(x)",
        "if re.match(r'[a-z]+', x):\n    os.system(x)",
        "if re.fullmatch(r'ls.*', x):\n    os.system(x)",
        "if x in (y, 'a'):\n    os.system(x)",
    ] {
        assert!(!safe(body), "{body}");
    }
}

#[test]
fn a_sink_leaves_out_what_does_not_matter_to_it() {
    let n = |body: &str| count("io, os, shutil, sys, flask", body);
    // who runs the program may name any file, but not any command
    assert_eq!(n("open(sys.argv[1])"), 0);
    assert_eq!(n("open(os.environ['LOG'])"), 0);
    assert_eq!(n("os.system(sys.argv[1])"), 1);
    assert_eq!(n("open(flask.request.args['f'])"), 1);
    // a file in memory is no path, and the contents of a file are none either
    assert_eq!(n("flask.send_file(io.BytesIO(flask.request.data))"), 0);
    assert_eq!(n("flask.send_file(flask.request.args['f'])"), 1);
    assert_eq!(n("shutil.copyfileobj(flask.request.files['f'], out)"), 0);
    assert_eq!(n("shutil.copyfile(flask.request.args['f'], 'x')"), 1);
    // a redirect inside the site
    assert_eq!(n("flask.redirect(flask.request.url)"), 0);
    assert_eq!(
        n("flask.redirect(flask.url_for('a', next=flask.request.args['n']))"),
        0
    );
    assert_eq!(n("flask.redirect(flask.request.args['n'])"), 1);
}
