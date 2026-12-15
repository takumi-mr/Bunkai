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
if password == other:
    pass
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
