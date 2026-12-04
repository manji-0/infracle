use crate::parser::ParseError;
use crate::span::{FileId, Span};

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Str(String),
    Num(String),
    /// A number directly followed by `s`, `m`, `h` or `d`, such as `45m` or `1.5h`.
    Dur(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Colon,
    Eq,
    Pipe,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub span: Span,
    /// The first token on its line. The parser resynchronises on these after an error.
    pub first_on_line: bool,
}

pub fn lex(file: FileId, text: &str) -> (Vec<Token>, Vec<ParseError>) {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut errors = Vec::new();
    let mut i = 0;
    let mut line_has_token = false;
    let span = |start: usize, end: usize| Span {
        file,
        start: start as u32,
        end: end as u32,
    };
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\n' => {
                line_has_token = false;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut body = String::new();
                let mut run = i;
                while i < bytes.len() && bytes[i] != b'"' && bytes[i] != b'\n' {
                    // Only `\"` and `\\` are escapes; any other backslash is itself.
                    if bytes[i] == b'\\' && matches!(bytes.get(i + 1), Some(b'"' | b'\\')) {
                        body.push_str(&text[run..i]);
                        body.push(char::from(bytes[i + 1]));
                        i += 2;
                        run = i;
                    } else {
                        i += 1;
                    }
                }
                if bytes.get(i) == Some(&b'"') {
                    body.push_str(&text[run..i]);
                    i += 1;
                    push(
                        &mut tokens,
                        &mut line_has_token,
                        Tok::Str(body),
                        span(start, i),
                    );
                } else {
                    errors.push(ParseError::new(span(start, i), "unterminated string"));
                }
            }
            b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b'.' | b':' | b'=' | b'|' => {
                let tok = match b {
                    b'(' => Tok::LParen,
                    b')' => Tok::RParen,
                    b'{' => Tok::LBrace,
                    b'}' => Tok::RBrace,
                    b'[' => Tok::LBracket,
                    b']' => Tok::RBracket,
                    b',' => Tok::Comma,
                    b'.' => Tok::Dot,
                    b':' => Tok::Colon,
                    b'=' => Tok::Eq,
                    _ => Tok::Pipe,
                };
                push(&mut tokens, &mut line_has_token, tok, span(i, i + 1));
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let number_end = i;
                let tok = if is_duration_unit(bytes, i) {
                    i += 1;
                    Tok::Dur(text[start..i].to_string())
                } else {
                    Tok::Num(text[start..number_end].to_string())
                };
                push(&mut tokens, &mut line_has_token, tok, span(start, i));
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let tok = Tok::Ident(text[start..i].to_string());
                push(&mut tokens, &mut line_has_token, tok, span(start, i));
            }
            _ => {
                let ch = text[i..]
                    .chars()
                    .next()
                    .expect("index is on a char boundary");
                errors.push(ParseError::new(
                    span(i, i + ch.len_utf8()),
                    format!("unexpected character `{ch}`"),
                ));
                i += ch.len_utf8();
            }
        }
    }
    (tokens, errors)
}

/// A string as it is written between the quotes: `"` and `\` get their escape.
pub fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Whether a unit letter at `at` ends a duration: `s`, `m`, `h` or `d` with no identifier
/// character after it, so `45m` is one token and `45min` is not.
fn is_duration_unit(bytes: &[u8], at: usize) -> bool {
    matches!(bytes.get(at), Some(b's' | b'm' | b'h' | b'd'))
        && !bytes
            .get(at + 1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn push(tokens: &mut Vec<Token>, line_has_token: &mut bool, tok: Tok, span: Span) {
    tokens.push(Token {
        tok,
        span,
        first_on_line: !*line_has_token,
    });
    *line_has_token = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<Tok> {
        lex(FileId(0), text).0.into_iter().map(|t| t.tok).collect()
    }

    #[test]
    fn a_number_with_a_unit_right_after_it_is_a_duration() {
        for text in ["45m", "60s", "8760h", "30d", "1.5h", "0s"] {
            assert_eq!(kinds(text), [Tok::Dur(text.into())], "{text}");
        }
    }

    #[test]
    fn a_unit_followed_by_an_identifier_character_is_not_a_duration() {
        assert_eq!(
            kinds("45min"),
            [Tok::Num("45".into()), Tok::Ident("min".into())]
        );
        assert_eq!(
            kinds("45m_x"),
            [Tok::Num("45".into()), Tok::Ident("m_x".into())]
        );
        assert_eq!(
            kinds("45 m"),
            [Tok::Num("45".into()), Tok::Ident("m".into())]
        );
        assert_eq!(kinds("45"), [Tok::Num("45".into())]);
    }

    #[test]
    fn the_punctuation_of_declarations_is_one_token_each() {
        assert_eq!(
            kinds("{ a: 1 | 2, b = [C] }"),
            [
                Tok::LBrace,
                Tok::Ident("a".into()),
                Tok::Colon,
                Tok::Num("1".into()),
                Tok::Pipe,
                Tok::Num("2".into()),
                Tok::Comma,
                Tok::Ident("b".into()),
                Tok::Eq,
                Tok::LBracket,
                Tok::Ident("C".into()),
                Tok::RBracket,
                Tok::RBrace,
            ]
        );
    }

    #[test]
    fn a_string_escapes_the_quote_and_the_backslash() {
        assert_eq!(kinds(r#""a\"b""#), [Tok::Str("a\"b".into())]);
        assert_eq!(kinds(r#""a\\""#), [Tok::Str("a\\".into())]);
        assert_eq!(kinds(r#""\\\"""#), [Tok::Str("\\\"".into())]);
        assert_eq!(
            kinds(r#""aws_subnet.private[\"a\"]""#),
            [Tok::Str("aws_subnet.private[\"a\"]".into())]
        );
    }

    #[test]
    fn any_other_backslash_stays_in_the_string() {
        assert_eq!(kinds(r#""C:\dir\n""#), [Tok::Str("C:\\dir\\n".into())]);
        assert_eq!(kinds(r#""注\文""#), [Tok::Str("注\\文".into())]);
    }

    #[test]
    fn escape_is_the_inverse_of_the_lexer() {
        for text in ["plain", "a\"b", "a\\b", "\\\"", "C:\\dir\\n", "注文 \"x\""] {
            let source = format!("\"{}\"", escape(text));
            assert_eq!(kinds(&source), [Tok::Str(text.into())], "{text}");
        }
    }

    #[test]
    fn an_escaped_quote_does_not_end_the_string() {
        let (tokens, errors) = lex(FileId(0), r#""a\""#);
        assert!(tokens.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn a_duration_ends_at_punctuation() {
        assert_eq!(
            kinds("(5m)"),
            [Tok::LParen, Tok::Dur("5m".into()), Tok::RParen]
        );
    }
}
