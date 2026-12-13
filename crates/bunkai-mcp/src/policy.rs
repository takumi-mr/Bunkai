//! Which operations the agent may run: rules given with `--deny` (ADR-0025).
//!
//! A rule is `TOOL` or `TOOL:COMMAND`. `TOOL` is a tool name, a glob (`debug_*`) or a
//! group: `@hw` (devices and processes), `@destructive` (writes, resets, flashing) or
//! `@write` (anything that is not read-only, annotations included). `COMMAND` is a
//! glob over the text a tool sends to the target: the command of `debug_monitor`
//! and the text of `uart_write` (`debug_monitor:flash*`, `uart_write:*erase*`).
//! Globs ignore case; `*` matches any text.

/// What a rule needs to know about a tool.
pub(crate) struct ToolInfo<'a> {
    pub name: &'a str,
    pub hw: bool,
    pub read_only: bool,
    pub destructive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    tool: String,
    command: Option<String>,
    text: String,
}

/// Rules that refuse operations. The default refuses nothing beyond `--allow-hw`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    deny: Vec<Rule>,
}

/// `*` matches any run of characters; everything else matches itself, ignoring case.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    // the classic two-pointer match with backtracking to the last `*`
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && p[i] == t[j] {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

impl Rule {
    fn matches_tool(&self, t: &ToolInfo) -> bool {
        match self.tool.as_str() {
            "@hw" => t.hw,
            "@destructive" => t.destructive,
            "@write" => !t.read_only,
            g => glob(g, t.name),
        }
    }
}

impl Policy {
    /// Rules as written on the command line (one per `--deny`, or comma separated).
    pub fn deny<S: AsRef<str>>(rules: &[S]) -> Result<Policy, String> {
        let mut deny = vec![];
        for r in rules.iter().flat_map(|r| r.as_ref().split(',')) {
            let r = r.trim();
            if r.is_empty() {
                continue;
            }
            let (tool, command) = match r.split_once(':') {
                Some((t, c)) => (t.trim(), Some(c.trim().to_string())),
                None => (r, None),
            };
            if tool.starts_with('@') && !matches!(tool, "@hw" | "@destructive" | "@write") {
                return Err(format!(
                    "unknown group `{tool}` (groups: @hw, @destructive, @write)"
                ));
            }
            if tool.is_empty() {
                return Err(format!("rule `{r}` names no tool"));
            }
            deny.push(Rule {
                tool: tool.to_string(),
                command,
                text: r.to_string(),
            });
        }
        Ok(Policy { deny })
    }

    pub fn is_empty(&self) -> bool {
        self.deny.is_empty()
    }

    /// The rules, as given.
    pub fn rules(&self) -> Vec<String> {
        self.deny.iter().map(|r| r.text.clone()).collect()
    }

    /// Whether the whole tool is refused (it is then left out of `tools/list`).
    pub(crate) fn hides(&self, t: &ToolInfo) -> bool {
        self.deny
            .iter()
            .any(|r| r.command.is_none() && r.matches_tool(t))
    }

    /// The rule that refuses this call, if any. `command` is the text the call
    /// sends to the target, for the tools that send one.
    pub(crate) fn refuses(&self, t: &ToolInfo, command: Option<&str>) -> Option<String> {
        self.deny
            .iter()
            .find(|r| {
                r.matches_tool(t)
                    && match (&r.command, command) {
                        (None, _) => true,
                        (Some(p), Some(c)) => glob(p, c.trim()),
                        (Some(_), None) => false,
                    }
            })
            .map(|r| r.text.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MONITOR: ToolInfo = ToolInfo {
        name: "debug_monitor",
        hw: true,
        read_only: false,
        destructive: true,
    };
    const DISASM: ToolInfo = ToolInfo {
        name: "disasm",
        hw: false,
        read_only: true,
        destructive: false,
    };
    const RENAME: ToolInfo = ToolInfo {
        name: "rename",
        hw: false,
        read_only: false,
        destructive: false,
    };

    #[test]
    fn globs() {
        assert!(glob("debug_*", "debug_monitor"));
        assert!(glob("*erase*", "flash ERASE_sector 0"));
        assert!(glob("reset", "RESET"));
        assert!(!glob("reset", "reset halt"));
        assert!(glob("reset*", "reset halt"));
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("a*b*c", "axxbyy"));
        assert!(glob("*", ""));
    }

    #[test]
    fn rules_refuse_tools_groups_and_commands() {
        let p = Policy::deny(&["debug_monitor:flash*, debug_monitor:reset*"]).unwrap();
        assert!(!p.hides(&MONITOR));
        assert!(p.refuses(&MONITOR, Some("halt")).is_none());
        assert_eq!(
            p.refuses(&MONITOR, Some(" Flash write_image erase x.bin")),
            Some("debug_monitor:flash*".into())
        );
        assert!(p.refuses(&MONITOR, Some("reset halt")).is_some());

        let p = Policy::deny(&["@write"]).unwrap();
        assert!(p.hides(&RENAME) && p.hides(&MONITOR) && !p.hides(&DISASM));
        let p = Policy::deny(&["@destructive"]).unwrap();
        assert!(!p.hides(&RENAME) && p.hides(&MONITOR));
        let p = Policy::deny(&["debug_*"]).unwrap();
        assert!(p.hides(&MONITOR) && !p.hides(&DISASM));

        assert!(Policy::deny(&["@flash"]).is_err());
        assert!(Policy::deny(&[":reset"]).is_err());
        assert!(Policy::deny(&[" , "]).unwrap().is_empty());
    }
}
