use bunkai_py::{Source, scan_syntax};

fn rules(text: &str) -> Vec<(&'static str, u32)> {
    let f = scan_syntax(
        &[Source {
            path: "app.py".into(),
            text: text.into(),
        }],
        &[],
    );
    f.iter().map(|x| (x.rule.id, x.span.line)).collect()
}

#[test]
fn a_secret_in_the_source_is_found_in_each_place_it_can_be_written() {
    let r = rules(
        r#"
PASSWORD = "hunter2"
class C:
    def __init__(self):
        self.api_key = "AKIA1234567890"
connect(host="db", password="s3cret")
CONFIG = {"secret_key": "abcdef123"}
auth_token = "ghp_abcdefghijklmnop"
def login(password):
    if password == "letmein":
        return True
"#,
    );
    let lines: Vec<u32> = r.iter().map(|x| x.1).collect();
    assert_eq!(lines, [2, 5, 6, 7, 8, 10], "{r:?}");
    assert!(r.iter().all(|x| x.0 == "hardcoded-credential"));
}

#[test]
fn names_messages_and_placeholders_are_not_secrets() {
    let r = rules(
        r#"
import os
PASSWORD = os.environ["PASSWORD"]
password = ""
password_prompt = "Enter the password: "
token_url = "https://example.com/token"
PASSWORD_ENV = "DB_PASSWORD"
secret = "<your secret here>"
api_key_header = "X-Api-Key"
token = get_token()
tokenizer = "gpt2"
token = "NAME"
pwd = "/home/user"
MODULE_PWD_STATE = "pwd"
"#,
    );
    assert!(r.is_empty(), "{r:?}");
}

#[test]
fn the_random_module_for_a_secret_is_found_and_the_system_generator_is_not() {
    let r = rules(
        r#"
import random, secrets
def make_reset_token():
    return "".join(random.choice("abc") for _ in range(8))
session_token = random.getrandbits(64)
salt = random.SystemRandom().getrandbits(64)
nonce = secrets.token_hex(8)
color = random.choice(["red", "blue"])
"#,
    );
    let lines: Vec<u32> = r.iter().map(|x| x.1).collect();
    assert_eq!(lines, [4, 5], "{r:?}");
    assert!(r.iter().all(|x| x.0 == "weak-random-secret"));
}

#[test]
fn only_the_asked_rules_run() {
    let text = "password = \"hunter2\"\nsession_token = random.getrandbits(8)\n";
    let f = scan_syntax(
        &[Source {
            path: "a.py".into(),
            text: text.into(),
        }],
        &["weak-random-secret"],
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule.id, "weak-random-secret");
}

/// The lines that one rule reports in a file of this path.
fn lines_in(path: &str, rule: &str, text: &str) -> Vec<u32> {
    let file = Source {
        path: path.into(),
        text: text.into(),
    };
    let f = scan_syntax(&[file], &[rule]);
    assert!(f.iter().all(|x| x.rule.id == rule));
    f.iter().map(|x| x.span.line).collect()
}

#[test]
fn an_access_check_that_is_an_assert_is_found() {
    let text = r#"
def f(user, password, token, sig, n):
    assert user.is_admin
    assert user.is_authenticated(), "log in"
    assert user.has_perm("x") and n > 1
    assert password == stored
    assert not is_authorized
    assert verify_signature(sig)
    assert password is not None
    assert user.is_admin is not None
    assert password
    assert isinstance(token, str)
    assert log(user.is_admin)
    assert admin
    assert n == 3, user.is_admin
"#;
    let rule = "assert-security-check";
    assert_eq!(lines_in("app.py", rule, text), [3, 4, 5, 6, 7, 8]);
    for t in [
        "test_app.py",
        "app_test.py",
        "a/tests/x.py",
        "a\\test\\x.py",
    ] {
        assert!(lines_in(t, rule, text).is_empty(), "{t}");
    }
    assert_eq!(lines_in("latest/contest.py", rule, text).len(), 6);
}

#[test]
fn a_secret_compared_with_equals_is_found() {
    let text = r#"
def f(password, request, cfg):
    if password == other:
        pass
    if request.headers["X-Api-Token"] != cfg.api_token:
        pass
    ok = get() == self.csrf
    if password == "":
        pass
    if password == None or len(password) == n:
        pass
    if password == password2 or password != confirm_password:
        pass
    if hmac.compare_digest(password, other):
        pass
    if password_hash == other or token == other or password is other:
        pass
class C:
    def __eq__(self, other):
        return self.password == other.password
"#;
    let rule = "timing-unsafe-comparison";
    assert_eq!(lines_in("app.py", rule, text), [3, 5, 7]);
    assert!(lines_in("tests/app.py", rule, text).is_empty());
}

#[test]
fn a_server_on_every_interface_is_found() {
    let text = r#"
app.run(host="0.0.0.0", port=80)
s.bind(("", 8080))
s.bind(("0.0.0.0", port))
HTTPServer(("::", 80), H)
uvicorn.run("app:app", host="::")
server.add("x", bind="0.0.0.0:8000")
asyncio.start_server(h, "0.0.0.0", 80)
app.run(host="127.0.0.1")
s.bind(("127.0.0.1", 80))
s.bind(("", 0))
s.connect(("0.0.0.0", 80))
log("0.0.0.0")
s.bind("0.0.0.01")
app.run(host=HOST)
"#;
    assert_eq!(
        lines_in("app.py", "bind-all-interfaces", text),
        [2, 3, 4, 5, 6, 7, 8]
    );
    assert!(lines_in("tests/app.py", "bind-all-interfaces", text).is_empty());
}

#[test]
fn a_bare_token_is_a_secret_when_it_is_put_together_from_random_characters() {
    let r = rules(
        r#"
import random
token = "".join(random.choice("abc") for _ in range(32))
token = random.choice(words)
token = " ".join(random.sample(words, 3))
"#,
    );
    assert_eq!(r, [("weak-random-secret", 3)]);
}

#[test]
fn a_password_of_a_test_is_no_secret_but_a_key_is() {
    let text = "login(password=\"hunter2\")\napi_key = \"sk1234567890abcdefXYZ\"\n";
    let lines = |path: &str| -> Vec<u32> {
        let file = Source {
            path: path.into(),
            text: text.into(),
        };
        scan_syntax(&[file], &[])
            .iter()
            .map(|x| x.span.line)
            .collect()
    };
    assert_eq!(lines("app.py"), [1, 2]);
    assert_eq!(lines("tests/test_login.py"), [2]);
    // the name of an action or of a setting
    let r = rules("RESET_PASSWORD = \"reset_password\"\npassword_title = \"Password\"\n");
    assert!(r.is_empty(), "{r:?}");
}
