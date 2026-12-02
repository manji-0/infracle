use crate::ast::*;
use crate::lexer::{lex, Tok, Token};
use crate::span::{FileId, Span};

#[derive(Clone, Debug)]
pub struct ParseError {
    pub span: Span,
    pub message: String,
}

impl ParseError {
    pub fn new(span: Span, message: impl Into<String>) -> Self {
        ParseError {
            span,
            message: message.into(),
        }
    }
}

/// Words that end a clause list because they start the next statement.
const STATEMENT_WORDS: [&str; 2] = ["module", "import"];

/// Parses one file. Errors do not stop the parse: the parser skips to the next line that
/// starts a statement and goes on, so one run reports every syntax error.
pub fn parse(file: FileId, text: &str) -> (File, Vec<ParseError>) {
    let (tokens, mut errors) = lex(file, text);
    let mut p = Parser {
        tokens,
        pos: 0,
        file,
    };
    let mut out = File {
        id: file,
        module: None,
        imports: Vec::new(),
        items: Vec::new(),
    };
    while p.pos < p.tokens.len() {
        let start = p.pos;
        if let Err(e) = p.statement(&mut out) {
            errors.push(e);
            p.recover(start);
        }
    }
    (out, errors)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    file: FileId,
}

type Result<T> = std::result::Result<T, ParseError>;

impl Parser {
    fn peek(&self, n: usize) -> Option<&Tok> {
        self.tokens.get(self.pos + n).map(|t| &t.tok)
    }

    fn here(&self) -> Span {
        match self.tokens.get(self.pos) {
            Some(t) => t.span,
            None => {
                let end = self.tokens.last().map_or(0, |t| t.span.end);
                Span {
                    file: self.file,
                    start: end,
                    end,
                }
            }
        }
    }

    fn bump(&mut self) -> Token {
        let t = self.tokens[self.pos].clone();
        self.pos += 1;
        t
    }

    fn recover(&mut self, start: usize) {
        if self.pos <= start {
            self.pos = start + 1;
        }
        while self.pos < self.tokens.len() && !self.tokens[self.pos].first_on_line {
            self.pos += 1;
        }
    }

    fn expect(&mut self, want: &Tok, what: &str) -> Result<Token> {
        if self.peek(0) == Some(want) {
            Ok(self.bump())
        } else {
            Err(ParseError::new(self.here(), format!("expected {what}")))
        }
    }

    fn ident(&mut self, what: &str) -> Result<Ident> {
        match self.peek(0) {
            Some(Tok::Ident(_)) => {
                let t = self.bump();
                let Tok::Ident(name) = t.tok else {
                    unreachable!()
                };
                Ok(Ident { name, span: t.span })
            }
            _ => Err(ParseError::new(self.here(), format!("expected {what}"))),
        }
    }

    fn dotted(&mut self, what: &str) -> Result<(String, Span)> {
        let first = self.ident(what)?;
        let (mut path, mut span) = (first.name, first.span);
        while self.peek(0) == Some(&Tok::Dot) && matches!(self.peek(1), Some(Tok::Ident(_))) {
            self.bump();
            let next = self.ident(what)?;
            path.push('.');
            path.push_str(&next.name);
            span = span.to(next.span);
        }
        Ok((path, span))
    }

    fn statement(&mut self, out: &mut File) -> Result<()> {
        let Some(Tok::Ident(word)) = self.peek(0) else {
            return Err(ParseError::new(
                self.here(),
                "expected a declaration or a predicate",
            ));
        };
        match (word.as_str(), self.peek(1)) {
            ("module", Some(Tok::Ident(_))) => {
                let kw = self.bump();
                let (path, span) = self.dotted("a module path")?;
                if out.module.is_some() {
                    return Err(ParseError::new(kw.span, "a file declares one module"));
                }
                out.module = Some(ModuleDecl {
                    path,
                    span: kw.span.to(span),
                });
            }
            ("import", Some(Tok::Ident(_))) => {
                let kw = self.bump();
                let (path, span) = self.dotted("a module path")?;
                out.imports.push(Import {
                    path,
                    span: kw.span.to(span),
                });
            }
            (_, Some(Tok::LParen)) => {
                let predicate = self.predicate()?;
                out.items.push(Item::Predicate(predicate));
            }
            (_, Some(Tok::Ident(_))) => {
                let decl = self.decl()?;
                out.items.push(Item::Decl(decl));
            }
            _ => {
                return Err(ParseError::new(
                    self.here(),
                    "expected a declaration or a predicate",
                ))
            }
        }
        Ok(())
    }

    fn decl(&mut self) -> Result<Decl> {
        let kind = self.ident("a declaration kind")?;
        let id = self.ident("an identifier")?;
        let label_tok = match self.peek(0) {
            Some(Tok::Str(_)) => self.bump(),
            _ => return Err(ParseError::new(self.here(), "expected a quoted label")),
        };
        let Tok::Str(label) = label_tok.tok else {
            unreachable!()
        };
        let mut span = kind.span.to(label_tok.span);
        let mut clauses = Vec::new();
        while self.starts_clause() {
            let name = self.ident("a clause name")?;
            let (value, value_span) = match self.peek(0) {
                Some(Tok::Str(_) | Tok::Num(_) | Tok::Ident(_)) => {
                    let t = self.bump();
                    let v = match t.tok {
                        Tok::Str(s) => Value::Str(s),
                        Tok::Num(s) => Value::Num(s),
                        Tok::Ident(s) => Value::Ident(s),
                        _ => unreachable!(),
                    };
                    (v, t.span)
                }
                _ => {
                    return Err(ParseError::new(
                        self.here(),
                        format!("clause `{}` needs a value", name.name),
                    ))
                }
            };
            span = span.to(value_span);
            clauses.push(Clause {
                name,
                value,
                value_span,
            });
        }
        Ok(Decl {
            kind,
            id,
            label,
            clauses,
            span,
        })
    }

    /// A clause starts at an identifier that does not begin the next statement: not a
    /// predicate call, not `module` or `import`, and not `<kind> <Id> "Label"`.
    fn starts_clause(&self) -> bool {
        let Some(Tok::Ident(name)) = self.peek(0) else {
            return false;
        };
        if STATEMENT_WORDS.contains(&name.as_str()) {
            return false;
        }
        match (self.peek(1), self.peek(2)) {
            (Some(Tok::LParen), _) => false,
            (Some(Tok::Ident(_)), Some(Tok::Str(_))) => false,
            _ => true,
        }
    }

    fn predicate(&mut self) -> Result<Predicate> {
        let call = self.call()?;
        let mut span = call.span;
        let mut chain = Vec::new();
        while self.peek(0) == Some(&Tok::Dot) {
            self.bump();
            let c = self.call()?;
            span = span.to(c.span);
            chain.push(c);
        }
        Ok(Predicate { call, chain, span })
    }

    fn call(&mut self) -> Result<Call> {
        let name = self.ident("a predicate or method name")?;
        self.expect(&Tok::LParen, "`(`")?;
        let mut args = Vec::new();
        if self.peek(0) != Some(&Tok::RParen) {
            loop {
                args.push(match self.peek(0) {
                    Some(Tok::Ident(_)) => Arg::Ident(self.ident("an argument")?),
                    Some(Tok::Num(_)) => {
                        let t = self.bump();
                        let Tok::Num(text) = t.tok else {
                            unreachable!()
                        };
                        Arg::Num { text, span: t.span }
                    }
                    _ => return Err(ParseError::new(self.here(), "expected an argument")),
                });
                if self.peek(0) == Some(&Tok::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        let close = self.expect(&Tok::RParen, "`)` or `,`")?;
        Ok(Call {
            span: name.span.to(close.span),
            name,
            args,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(text: &str) -> (File, Vec<ParseError>) {
        parse(FileId(0), text)
    }

    #[test]
    fn parses_decl_predicate_and_chain() {
        let (f, errs) = parse_str(
            "module a.b\nrole R \"r\" needs 1 mode failover rto \"60s\"\nfulfils(C, R).primary()\ntolerates(S, 2).over(zone)\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.module.unwrap().path, "a.b");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(d.clauses.len(), 3);
        assert_eq!(d.clauses[2].value, Value::Str("60s".into()));
        let Item::Predicate(p) = &f.items[1] else {
            panic!()
        };
        assert_eq!(p.chain[0].name.name, "primary");
        let Item::Predicate(p) = &f.items[2] else {
            panic!()
        };
        assert!(matches!(&p.call.args[1], Arg::Num { text, .. } if text == "2"));
    }

    #[test]
    fn clauses_may_continue_on_the_next_line_and_stop_at_the_next_decl() {
        let (f, errs) = parse_str("component A \"a\" type vm\n  sla 99.5\ncomponent B \"b\"\n");
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.items.len(), 2);
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(d.clauses.len(), 2);
    }

    #[test]
    fn reports_every_error_and_recovers_at_line_starts() {
        let (f, errs) = parse_str("component A\nrole R \"r\"\n@\nplaced(A,\n)\nrole S \"s\"\n");
        assert_eq!(errs.len(), 4, "{errs:?}");
        assert_eq!(f.items.len(), 2);
    }
}
