//! The `aws-auth` map of an EKS cluster (docs/compute-roles.md, Decision 5): a config map whose `mapRoles` and
//! `mapUsers` are lists in YAML. Read here is what `yamlencode`, `jsonencode` and people write there: block
//! lists and maps, flow lists and maps, and plain or quoted text on one line. Anything else is an error, and
//! never an empty list.

use std::collections::BTreeMap;

/// One mapping: whom it lets in, by ARN, and the groups it puts them in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mapping {
    pub arn: String,
    pub groups: Vec<String>,
}

/// The mappings of `mapRoles` (`key` is `rolearn`) or `mapUsers` (`userarn`). `None`: the text is not one
/// this reads.
pub(super) fn mappings(text: &str, key: &str) -> Option<Vec<Mapping>> {
    let Yaml::List(items) = read(text)? else {
        return None;
    };
    items
        .into_iter()
        .map(|item| {
            let Yaml::Map(mut fields) = item else {
                return None;
            };
            let arn = match fields.remove(key)? {
                Yaml::Text(arn) if arn.starts_with("arn:") => arn,
                _ => return None,
            };
            let groups = match fields.remove("groups") {
                None | Some(Yaml::Null) => Vec::new(),
                Some(Yaml::List(groups)) => groups
                    .into_iter()
                    .map(|g| match g {
                        Yaml::Text(g) => Some(g),
                        _ => None,
                    })
                    .collect::<Option<_>>()?,
                Some(_) => return None,
            };
            Some(Mapping { arn, groups })
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Yaml {
    Null,
    Text(String),
    List(Vec<Yaml>),
    Map(BTreeMap<String, Yaml>),
}

/// A line with what is on it: its indentation and its text.
type Line = (usize, String);

fn read(text: &str) -> Option<Yaml> {
    let mut lines: Vec<Line> = Vec::new();
    for raw in text.lines() {
        let line = without_comment(raw).trim_end();
        let indent = line.len() - line.trim_start_matches(' ').len();
        let line = &line[indent..];
        if line.is_empty() || (line == "---" && lines.is_empty()) {
            continue;
        }
        if line.starts_with('\t') || line == "---" || line == "..." {
            return None;
        }
        lines.push((indent, line.to_string()));
    }
    let Some(&(indent, ref first)) = lines.first() else {
        // An empty text maps nobody.
        return Some(Yaml::List(Vec::new()));
    };
    // A flow value may be on several lines, as `jsonencode` and a hand may write it.
    if first.starts_with(['[', '{']) {
        let all: Vec<&str> = lines.iter().map(|(_, l)| l.as_str()).collect();
        return inline(&all.join(" "));
    }
    let mut at = 0;
    let value = block(&mut lines, &mut at, indent)?;
    (at == lines.len()).then_some(value)
}

/// The line up to a comment: a `#` at its front or after a space, outside quotes.
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut before = ' ';
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (Some('"'), '\\') if before == '\\' => {
                before = ' ';
                continue;
            }
            (Some(q), _) if c == q && !(q == '"' && before == '\\') => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') if matches!(before, ' ' | '[' | '{' | ',' | ':') => quote = Some(c),
            (None, '#') if before == ' ' => return &line[..i],
            (None, _) => {}
        }
        before = c;
    }
    line
}

/// The list or the map whose items stand at `indent`.
fn block(lines: &mut Vec<Line>, at: &mut usize, indent: usize) -> Option<Yaml> {
    if is_item(&lines.get(*at)?.1) {
        let mut items = Vec::new();
        while let Some((i, line)) = lines.get(*at) {
            if *i != indent || !is_item(line) {
                break;
            }
            let rest = line[1..].trim_start();
            if rest.is_empty() {
                *at += 1;
                items.push(nested(lines, at, indent, false)?);
                continue;
            }
            if is_item(rest) || entry(rest).is_some() {
                // What follows the dash is the first line of a list or a map of its own.
                let inner = indent + (line.len() - rest.len());
                lines[*at] = (inner, rest.to_string());
                items.push(block(lines, at, inner)?);
                continue;
            }
            items.push(inline(rest)?);
            *at += 1;
        }
        return Some(Yaml::List(items));
    }
    let mut fields = BTreeMap::new();
    while let Some((i, line)) = lines.get(*at) {
        if *i != indent || is_item(line) {
            break;
        }
        let (key, rest) = entry(line)?;
        let rest = rest.to_string();
        *at += 1;
        let value = if rest.is_empty() {
            nested(lines, at, indent, true)?
        } else {
            inline(&rest)?
        };
        if fields.insert(key, value).is_some() {
            return None;
        }
    }
    Some(Yaml::Map(fields))
}

/// What stands under a dash or a key at `indent`. The items of a list may stand at the indentation of the
/// key.
fn nested(lines: &mut Vec<Line>, at: &mut usize, indent: usize, of_key: bool) -> Option<Yaml> {
    match lines.get(*at) {
        Some(&(i, _)) if i > indent => block(lines, at, i),
        Some((i, line)) if *i == indent && of_key && is_item(line) => block(lines, at, indent),
        _ => Some(Yaml::Null),
    }
}

fn is_item(line: &str) -> bool {
    line == "-" || line.starts_with("- ")
}

/// The key of a line and what follows its colon.
fn entry(line: &str) -> Option<(String, &str)> {
    if line.starts_with(['[', '{']) {
        return None;
    }
    let (key, rest) = match line.chars().next()? {
        '"' | '\'' => {
            let mut at = 0;
            let key = quoted(line, &mut at)?;
            (key, line[at..].trim_start().strip_prefix(':')?)
        }
        _ => {
            let (key, rest) = match line.split_once(": ") {
                Some(pair) => pair,
                None => (line.strip_suffix(':')?, ""),
            };
            let Yaml::Text(key) = plain(key)? else {
                return None;
            };
            (key, rest)
        }
    };
    Some((key, rest.trim()))
}

/// A value on one line.
fn inline(text: &str) -> Option<Yaml> {
    let mut at = 0;
    let value = flow(text, &mut at, false)?;
    text[at..].trim().is_empty().then_some(value)
}

/// A flow value from `at` on. `within`: it stands in a list or a map, where a comma or a bracket ends it.
fn flow(text: &str, at: &mut usize, within: bool) -> Option<Yaml> {
    let skip = |at: &mut usize| {
        *at += text[*at..].len() - text[*at..].trim_start().len();
    };
    skip(at);
    match text[*at..].chars().next()? {
        '[' => {
            *at += 1;
            let mut items = Vec::new();
            loop {
                skip(at);
                if text[*at..].starts_with(']') {
                    *at += 1;
                    return Some(Yaml::List(items));
                }
                items.push(flow(text, at, true)?);
                skip(at);
                match text[*at..].chars().next()? {
                    ',' => *at += 1,
                    ']' => {}
                    _ => return None,
                }
            }
        }
        '{' => {
            *at += 1;
            let mut fields = BTreeMap::new();
            loop {
                skip(at);
                if text[*at..].starts_with('}') {
                    *at += 1;
                    return Some(Yaml::Map(fields));
                }
                let key = match text[*at..].chars().next()? {
                    '"' | '\'' => quoted(text, at)?,
                    _ => {
                        let end = *at + text[*at..].find(':')?;
                        let Yaml::Text(key) = plain(text[*at..end].trim())? else {
                            return None;
                        };
                        *at = end;
                        key
                    }
                };
                skip(at);
                text[*at..].strip_prefix(':')?;
                *at += 1;
                if fields.insert(key, flow(text, at, true)?).is_some() {
                    return None;
                }
                skip(at);
                match text[*at..].chars().next()? {
                    ',' => *at += 1,
                    '}' => {}
                    _ => return None,
                }
            }
        }
        '"' | '\'' => Some(Yaml::Text(quoted(text, at)?)),
        _ => {
            let rest = &text[*at..];
            let end = if within {
                rest.find([',', ']', '}'])?
            } else {
                rest.len()
            };
            *at += end;
            plain(rest[..end].trim())
        }
    }
}

/// Text without quotes. An anchor, an alias, a tag, a block of text and a reserved mark are not read.
fn plain(text: &str) -> Option<Yaml> {
    if text.is_empty() || text == "~" || text == "null" {
        return Some(Yaml::Null);
    }
    let odd = text.starts_with([
        '&', '*', '!', '|', '>', '%', '@', '`', '"', '\'', '[', ']', '{', '}', ',', '#', '?',
    ]);
    (!odd && !text.contains(": ") && !text.ends_with(':')).then(|| Yaml::Text(text.to_string()))
}

/// The quoted text at `at`, which it moves past the closing quote.
fn quoted(text: &str, at: &mut usize) -> Option<String> {
    let quote = text[*at..].chars().next()?;
    let mut out = String::new();
    let mut chars = text[*at + 1..].char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == quote {
            if quote == '\'' && chars.peek().is_some_and(|(_, n)| *n == '\'') {
                chars.next();
                out.push('\'');
                continue;
            }
            *at += 1 + i + 1;
            return Some(out);
        }
        if quote == '"' && c == '\\' {
            out.push(match chars.next()?.1 {
                'n' => '\n',
                't' => '\t',
                c @ ('"' | '\\' | '/') => c,
                'u' => {
                    let hex: String = (0..4).filter_map(|_| chars.next()).map(|x| x.1).collect();
                    char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
                }
                _ => return None,
            });
            continue;
        }
        out.push(c);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(text: &str) -> Option<Vec<(String, Vec<String>)>> {
        let all = mappings(text, "rolearn")?;
        Some(all.into_iter().map(|m| (m.arn, m.groups)).collect())
    }

    fn one(groups: &[&str]) -> Option<Vec<(String, Vec<String>)>> {
        let groups = groups.iter().map(|g| g.to_string()).collect();
        Some(vec![("arn:aws:iam::1:role/a".to_string(), groups)])
    }

    #[test]
    fn the_forms_people_write_are_read() {
        for text in [
            "- rolearn: arn:aws:iam::1:role/a\n  username: system:node:{{EC2PrivateDNSName}}\n  groups:\n    - system:masters\n    - x\n",
            // `yamlencode`.
            "- \"groups\":\n  - \"system:masters\"\n  - \"x\"\n  \"rolearn\": \"arn:aws:iam::1:role/a\"\n  \"username\": \"a:{{SessionName}}\"\n",
            // `jsonencode`.
            r#"[{"groups":["system:masters","x"],"rolearn":"arn:aws:iam::1:role/a","username":"a"}]"#,
            "# who gets in\n---\n- rolearn: 'arn:aws:iam::1:role/a' # the pipeline\n  groups: [system:masters, 'x']\n",
            "-\n  groups:\n  - system:masters\n  - x\n  rolearn: arn:aws:iam::1:role/a\n",
            "- {rolearn: \"arn:aws:iam::1:role/a\", groups: [\"system:masters\", x]}\n",
        ] {
            assert_eq!(roles(text), one(&["system:masters", "x"]), "{text}");
        }
        assert_eq!(roles("- rolearn: arn:aws:iam::1:role/a\n"), one(&[]));
        assert_eq!(
            roles("- rolearn: arn:aws:iam::1:role/a\n  groups: []"),
            one(&[])
        );
        for empty in ["", "\n", "[]", "[]\n", "# nobody\n"] {
            assert_eq!(roles(empty), Some(Vec::new()), "{empty}");
        }
        let two = "- rolearn: arn:aws:iam::1:role/a\n  groups:\n  - x\n- rolearn: arn:aws:iam::1:role/b\n";
        assert_eq!(roles(two).map(|r| r.len()), Some(2));
    }

    #[test]
    fn what_is_not_read_is_an_error_and_not_nobody() {
        for text in [
            "null",
            "(known after apply)",
            "rolearn: arn:aws:iam::1:role/a",
            "- arn:aws:iam::1:role/a",
            "- userarn: arn:aws:iam::1:user/a",
            "- rolearn: *admin",
            "- rolearn: ${role}",
            "- rolearn: arn:aws:iam::1:role/a\n  groups: system:masters",
            "- rolearn: arn:aws:iam::1:role/a\n  groups: |\n    system:masters",
            "- rolearn: arn:aws:iam::1:role/a\n rolearn: arn:aws:iam::1:role/b",
            "- rolearn: arn:aws:iam::1:role/a\n  rolearn: arn:aws:iam::1:role/b",
            "- rolearn: arn:aws:iam::1:role/a\n  groups: [system:masters",
            "- rolearn: \"arn:aws:iam::1:role/a",
            "\t- rolearn: arn:aws:iam::1:role/a",
            "- rolearn: arn:aws:iam::1:role/a\n...\n- rolearn: arn:aws:iam::1:role/b",
        ] {
            assert_eq!(roles(text), None, "{text}");
        }
    }
}
