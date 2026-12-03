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

/// The clauses whose value is a comma-separated list of names, each with the word that may
/// follow a name (`fulfils Database primary`, `requires Session soft`).
pub const RELATION_CLAUSES: [(&str, Option<&str>); 7] = [
    ("in", None),
    ("fulfils", Some("primary")),
    ("requires", Some("soft")),
    ("backs_up", None),
    ("fails", None),
    ("destroys", None),
    ("corrupts", None),
];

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
        errors: Vec::new(),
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
    errors.append(&mut p.errors);
    (out, errors)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    file: FileId,
    /// Errors the parser reports and goes on from, without losing the declaration.
    errors: Vec<ParseError>,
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
            ("property", Some(Tok::Ident(_))) => {
                self.bump();
                let id = self.ident("a property name")?;
                let label = self.label()?;
                let at_form = matches!(self.peek(0), Some(Tok::Ident(_)))
                    && self.peek(1) == Some(&Tok::LParen);
                if !at_form {
                    return Err(ParseError::new(
                        self.here(),
                        "expected a property form such as `single_active(Role)`",
                    ));
                }
                let form = self.predicate()?;
                out.items
                    .push(Item::Property(PropertyDecl { id, label, form }));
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
        let (label, label_span) = self.label_with_span()?;
        let mut span = kind.span.to(label_span);
        let mut clauses = Vec::new();
        while self.starts_clause() {
            let name = self.ident("a clause name")?;
            let relation = RELATION_CLAUSES.iter().find(|(n, _)| *n == name.name);
            let (value, value_span) = if let Some((_, word)) = relation {
                self.names(&name, *word)?
            } else {
                let parsed = self.value(&name)?;
                self.stray_commas(&name);
                parsed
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

    /// The value of a clause that is not a relation: a word, a dotted path, a string or a number.
    fn value(&mut self, name: &Ident) -> Result<(Value, Span)> {
        Ok(match self.peek(0) {
            Some(Tok::Ident(_)) => {
                let (path, span) = self.dotted("a clause value")?;
                let v = if path.contains('.') {
                    Value::Path(path)
                } else {
                    Value::Ident(path)
                };
                (v, span)
            }
            Some(Tok::Str(_) | Tok::Num(_) | Tok::Dur(_)) => {
                let t = self.bump();
                let v = match t.tok {
                    Tok::Str(s) => Value::Str(s),
                    Tok::Num(s) => Value::Num(s),
                    Tok::Dur(s) => Value::Dur(s),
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
        })
    }

    /// The names of a relation clause: `A`, `A, B`, or `A primary, B` where the clause has a
    /// word. Any other identifier after a name starts the next clause.
    fn names(&mut self, clause: &Ident, word: Option<&str>) -> Result<(Value, Span)> {
        let mut items: Vec<ListItem> = Vec::new();
        loop {
            let what = if items.is_empty() {
                format!("clause `{}` needs a name", clause.name)
            } else {
                "expected a name after `,`".to_string()
            };
            let name = match self.peek(0) {
                Some(Tok::Ident(_)) => self.ident("a name")?,
                _ => return Err(ParseError::new(self.here(), what)),
            };
            let word = match (self.peek(0), word) {
                (Some(Tok::Ident(w)), Some(m)) if w == m => Some(self.ident("a word")?),
                _ => None,
            };
            items.push(ListItem { name, word });
            if self.peek(0) == Some(&Tok::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        let span = items[0].name.span.to(items[items.len() - 1].span());
        Ok((Value::List(items), span))
    }

    /// A `,` after the value of a clause that takes one value is an error, but the
    /// declaration is kept: the parser reports it, skips the extra values and goes on.
    fn stray_commas(&mut self, clause: &Ident) {
        if self.peek(0) != Some(&Tok::Comma) {
            return;
        }
        self.errors.push(ParseError::new(
            self.here(),
            format!(
                "clause `{}` takes one value; only `in`, `fulfils`, `requires`, `backs_up`, `fails`, `destroys` and `corrupts` take a list",
                clause.name
            ),
        ));
        while self.peek(0) == Some(&Tok::Comma) {
            self.bump();
            if matches!(
                self.peek(0),
                Some(Tok::Ident(_) | Tok::Str(_) | Tok::Num(_) | Tok::Dur(_))
            ) {
                self.bump();
            }
        }
    }

    fn label(&mut self) -> Result<String> {
        Ok(self.label_with_span()?.0)
    }

    fn label_with_span(&mut self) -> Result<(String, Span)> {
        match self.peek(0) {
            Some(Tok::Str(_)) => {
                let t = self.bump();
                let Tok::Str(label) = t.tok else {
                    unreachable!()
                };
                Ok((label, t.span))
            }
            _ => Err(ParseError::new(self.here(), "expected a quoted label")),
        }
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
        !matches!(
            (self.peek(1), self.peek(2)),
            (Some(Tok::LParen), _) | (Some(Tok::Ident(_)), Some(Tok::Str(_)))
        )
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
        let takes_condition = name.name == "always";
        let mut args = Vec::new();
        if self.peek(0) != Some(&Tok::RParen) {
            loop {
                args.push(match self.peek(0) {
                    Some(Tok::Ident(_) | Tok::LParen) if takes_condition => {
                        Arg::Expr(self.or_expr()?)
                    }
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

/// The condition grammar of `always`: `or` binds loosest, then `and`, then `not`.
impl Parser {
    fn or_expr(&mut self) -> Result<Expr> {
        let mut lhs = self.and_expr()?;
        while self.at_word("or") {
            self.bump();
            let rhs = self.and_expr()?;
            lhs = Expr {
                span: lhs.span.to(rhs.span),
                kind: ExprKind::Or(Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok(lhs)
    }

    fn and_expr(&mut self) -> Result<Expr> {
        let mut lhs = self.not_expr()?;
        while self.at_word("and") {
            self.bump();
            let rhs = self.not_expr()?;
            lhs = Expr {
                span: lhs.span.to(rhs.span),
                kind: ExprKind::And(Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok(lhs)
    }

    fn not_expr(&mut self) -> Result<Expr> {
        if self.at_word("not") {
            let kw = self.bump();
            let inner = self.not_expr()?;
            return Ok(Expr {
                span: kw.span.to(inner.span),
                kind: ExprKind::Not(Box::new(inner)),
            });
        }
        if self.peek(0) == Some(&Tok::LParen) {
            self.bump();
            let inner = self.or_expr()?;
            self.expect(&Tok::RParen, "`)`")?;
            return Ok(inner);
        }
        let up = self.at_word("up");
        if !up && !self.at_word("down") {
            return Err(ParseError::new(
                self.here(),
                "expected `up(Node)`, `down(Node)`, `not` or `(`",
            ));
        }
        let kw = self.bump();
        self.expect(&Tok::LParen, "`(`")?;
        let node = self.ident("a node name")?;
        let close = self.expect(&Tok::RParen, "`)`")?;
        Ok(Expr {
            span: kw.span.to(close.span),
            kind: if up {
                ExprKind::Up(node)
            } else {
                ExprKind::Down(node)
            },
        })
    }

    fn at_word(&self, word: &str) -> bool {
        matches!(self.peek(0), Some(Tok::Ident(w)) if w == word)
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
            "module a.b\nrole R \"r\" needs 1 mode failover switchover 60s\nsurvives(S, C).over(zone)\ntolerates(S, 2).over(zone)\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.module.unwrap().path, "a.b");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(d.clauses.len(), 3);
        assert_eq!(d.clauses[2].value, Value::Dur("60s".into()));
        let Item::Predicate(p) = &f.items[1] else {
            panic!()
        };
        assert_eq!(p.chain[0].name.name, "over");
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
    fn a_clause_value_may_be_a_dotted_path() {
        let (f, errs) =
            parse_str("role R \"r\" from aws.RdsMultiAz needs 1\ncomponent C \"c\" from P\n");
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(d.clauses[0].value, Value::Path("aws.RdsMultiAz".into()));
        assert_eq!(d.clauses.len(), 2);
        let Item::Decl(d) = &f.items[1] else { panic!() };
        assert_eq!(d.clauses[0].value, Value::Ident("P".into()));
    }

    /// The names of a list clause, each with its word.
    fn list(v: &Value) -> Vec<(String, Option<String>)> {
        let Value::List(items) = v else {
            panic!("not a list: {v:?}")
        };
        items
            .iter()
            .map(|i| (i.name.name.clone(), i.word.as_ref().map(|w| w.name.clone())))
            .collect()
    }

    #[test]
    fn relation_clauses_take_comma_lists_with_the_words_primary_and_soft() {
        let (f, errs) = parse_str(
            "component C \"c\" type vm in Az1, Az2 fulfils Db primary, Web requires Net soft, Dns\nrole R \"r\"\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        let clauses: Vec<_> = d.clauses.iter().map(|c| c.name.name.as_str()).collect();
        assert_eq!(clauses, ["type", "in", "fulfils", "requires"]);
        assert_eq!(list(&d.clauses[1].value).len(), 2);
        assert_eq!(
            list(&d.clauses[2].value),
            [("Db".into(), Some("primary".into())), ("Web".into(), None)]
        );
        assert_eq!(
            list(&d.clauses[3].value),
            [("Net".into(), Some("soft".into())), ("Dns".into(), None)]
        );
        assert_eq!(f.items.len(), 2);
    }

    #[test]
    fn a_word_belongs_to_one_clause_only() {
        // `soft` after a `fulfils` name is not a word: it starts a clause, which has no value.
        let (_, errs) = parse_str("component C \"c\" fulfils Db soft\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        let (f, errs) = parse_str("component C \"c\" in Az1 fulfils Db primary\n");
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(list(&d.clauses[0].value), [("Az1".into(), None)]);
    }

    #[test]
    fn a_list_ends_where_the_next_statement_starts() {
        let (f, errs) = parse_str(
            "service S \"s\" requires A, B\nsurvives(S, X)\nscenario X \"x\" fails A\nmodule m\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.items.len(), 3);
        assert!(f.module.is_some());
    }

    #[test]
    fn a_comma_after_a_value_clause_is_one_error_and_the_declaration_is_kept() {
        let (f, errs) = parse_str("component C \"c\" sla 99.9, 99.5 type vm\nrole R \"r\"\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("takes one value"), "{errs:?}");
        let Item::Decl(d) = &f.items[0] else { panic!() };
        assert_eq!(d.clauses.len(), 2);
        assert_eq!(f.items.len(), 2);
    }

    #[test]
    fn a_list_needs_a_name_after_each_comma() {
        for text in [
            "component C \"c\" in\n",
            "component C \"c\" in Az1,\n",
            "component C \"c\" in , Az1\n",
        ] {
            let (_, errs) = parse_str(text);
            assert_eq!(errs.len(), 1, "{text}: {errs:?}");
        }
    }

    #[test]
    fn a_property_pairs_a_label_with_the_form_after_it() {
        let (f, errs) =
            parse_str("property P \"p\"\n  recovers(S)\n    .faults(1)\nrole R \"r\"\n");
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.items.len(), 2);
        let Item::Property(p) = &f.items[0] else {
            panic!()
        };
        assert_eq!((p.id.name.as_str(), p.label.as_str()), ("P", "p"));
        assert_eq!(p.form.call.name.name, "recovers");
        assert_eq!(p.form.chain.len(), 1);
    }

    #[test]
    fn a_property_without_a_form_is_a_syntax_error() {
        let (_, errs) = parse_str("property P \"p\"\nrole R \"r\"\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("property form"));
    }

    fn condition(text: &str) -> String {
        fn show(e: &Expr) -> String {
            match &e.kind {
                ExprKind::Up(i) => format!("up({})", i.name),
                ExprKind::Down(i) => format!("down({})", i.name),
                ExprKind::Not(x) => format!("not {}", show(x)),
                ExprKind::And(a, b) => format!("({} and {})", show(a), show(b)),
                ExprKind::Or(a, b) => format!("({} or {})", show(a), show(b)),
            }
        }
        let (f, errs) = parse_str(&format!("property P \"p\" always({text})\n"));
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Property(p) = &f.items[0] else {
            panic!()
        };
        let Arg::Expr(e) = &p.form.call.args[0] else {
            panic!()
        };
        show(e)
    }

    #[test]
    fn conditions_bind_not_then_and_then_or() {
        assert_eq!(
            condition("up(A) or not down(B) and up(C)"),
            "(up(A) or (not down(B) and up(C)))"
        );
        assert_eq!(
            condition("not (up(A) or up(B)) and up(C)"),
            "(not (up(A) or up(B)) and up(C))"
        );
        assert_eq!(
            condition("(up(A) or up(B)) and up(C)"),
            "((up(A) or up(B)) and up(C))"
        );
        assert_eq!(
            condition("up(A) and up(B) and up(C)"),
            "((up(A) and up(B)) and up(C))"
        );
    }

    #[test]
    fn a_malformed_condition_is_a_syntax_error() {
        let (_, errs) = parse_str("property P \"p\" always(up(A) and)\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        let (_, errs) = parse_str("property P \"p\" always(A)\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
    }

    #[test]
    fn reports_every_error_and_recovers_at_line_starts() {
        let (f, errs) = parse_str("component A\nrole R \"r\"\n@\nsurvives(A,\n)\nrole S \"s\"\n");
        assert_eq!(errs.len(), 4, "{errs:?}");
        assert_eq!(f.items.len(), 2);
    }
}
