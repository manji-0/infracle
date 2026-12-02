use crate::parser::ParseError;
use crate::span::{FileId, Span};

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Str(String),
    Num(String),
    LParen,
    RParen,
    Comma,
    Dot,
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
                while i < bytes.len() && bytes[i] != b'"' && bytes[i] != b'\n' {
                    i += 1;
                }
                if bytes.get(i) == Some(&b'"') {
                    let body = text[start + 1..i].to_string();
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
            b'(' | b')' | b',' | b'.' => {
                let tok = match b {
                    b'(' => Tok::LParen,
                    b')' => Tok::RParen,
                    b',' => Tok::Comma,
                    _ => Tok::Dot,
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
                let tok = Tok::Num(text[start..i].to_string());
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

fn push(tokens: &mut Vec<Token>, line_has_token: &mut bool, tok: Tok, span: Span) {
    tokens.push(Token {
        tok,
        span,
        first_on_line: !*line_has_token,
    });
    *line_has_token = true;
}
