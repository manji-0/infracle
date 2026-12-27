use crate::ast::*;
use crate::lexer::{lex, Tok, Token};
use crate::span::{FileId, Span};

#[derive(Clone, Debug)]
pub struct ParseError {
    pub span: Span,
    pub message: String,
    /// The text is a form of the earlier grammar. The message shows the new form.
    pub old_form: bool,
}

impl ParseError {
    pub fn new(span: Span, message: impl Into<String>) -> Self {
        ParseError {
            span,
            message: message.into(),
            old_form: false,
        }
    }

    fn old_form(span: Span, message: impl Into<String>) -> Self {
        ParseError {
            old_form: true,
            ..ParseError::new(span, message)
        }
    }
}

/// The words that began a declaration before the TypeScript-like notation. A line that starts
/// with one is reported as one error that shows the new form.
pub const OLD_DECLARATION_WORDS: [&str; 7] = [
    "domain",
    "component",
    "role",
    "service",
    "scenario",
    "profile",
    "property",
];

/// Words that begin a statement, so that error recovery can resume at one.
const STATEMENT_WORDS: [&str; 5] = ["module", "import", "export", "interface", "const"];

fn old_declaration(word: &str, id: &str) -> String {
    let new = match word {
        "domain" => format!(
            "const {id}: Domain = {{ label: \"...\", ... }}, with Region or Zone as the type for a level"
        ),
        "profile" => format!(
            "interface {id} extends Component {{ ... }}, with Role or Domain for the other kinds"
        ),
        "property" => format!("const {id}: Property = {{ label: \"...\", holds: <form> }}"),
        _ => {
            let mut ty = word.to_string();
            ty[..1].make_ascii_uppercase();
            format!("const {id}: {ty} = {{ label: \"...\", ... }}")
        }
    };
    format!("`{word} {id}` is the earlier declaration form; write `{new}`")
}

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
        extends: None,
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

    fn err_here<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(ParseError::new(self.here(), message))
    }

    /// Skips to the next line that starts a statement.
    fn recover(&mut self, start: usize) {
        if self.pos <= start {
            self.pos = start + 1;
        }
        while self.pos < self.tokens.len() && !self.starts_statement(self.pos) {
            self.pos += 1;
        }
    }

    fn starts_statement(&self, at: usize) -> bool {
        let t = &self.tokens[at];
        let Tok::Ident(word) = &t.tok else {
            return false;
        };
        if !t.first_on_line {
            return false;
        }
        let next = self.tokens.get(at + 1).map(|t| &t.tok);
        STATEMENT_WORDS.contains(&word.as_str())
            || matches!(next, Some(Tok::LParen))
            // `override`, `delete` and `extends` are words only where a statement begins, so a
            // field of any of those names (`delete: true`) is not one.
            || (matches!(word.as_str(), "override" | "delete") && matches!(next, Some(Tok::Ident(_))))
            || (word == "extends" && matches!(next, Some(Tok::Str(_))))
            || (OLD_DECLARATION_WORDS.contains(&word.as_str())
                && matches!(next, Some(Tok::Ident(_))))
    }

    /// Inside `{ }` after an error: skips to the `,` that ends the field, or to the `}`.
    fn skip_field(&mut self) {
        let mut depth = 0usize;
        while let Some(t) = self.tokens.get(self.pos) {
            if depth == 0 && self.starts_statement(self.pos) {
                return;
            }
            match t.tok {
                Tok::LBrace | Tok::LBracket | Tok::LParen => depth += 1,
                Tok::RBracket | Tok::RParen => depth = depth.saturating_sub(1),
                Tok::RBrace if depth == 0 => return,
                Tok::RBrace => depth -= 1,
                Tok::Comma if depth == 0 => {
                    self.pos += 1;
                    return;
                }
                _ => {}
            }
            self.pos += 1;
        }
    }

    fn expect(&mut self, want: &Tok, what: &str) -> Result<Token> {
        if self.peek(0) == Some(want) {
            Ok(self.bump())
        } else {
            self.err_here(format!("expected {what}"))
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
            _ => self.err_here(format!("expected {what}")),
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
            return self.err_here("expected a declaration or a check");
        };
        let word = word.clone();
        match (word.as_str(), self.peek(1)) {
            ("module", Some(Tok::Ident(_))) => {
                if let Some(extends) = &out.extends {
                    return self.err_here(format!(
                        "`module` goes before `extends \"{}\"`: `extends` follows `module` and `import`",
                        extends.path
                    ));
                }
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
            ("import", Some(Tok::LBrace)) if out.extends.is_some() => {
                return self.err_here(
                    "`import` goes before `extends`: `extends` follows `module` and `import`",
                );
            }
            ("extends", Some(Tok::Str(_))) => {
                let kw = self.bump();
                let t = self.bump();
                let Tok::Str(path) = t.tok else {
                    unreachable!()
                };
                if out.extends.is_some() {
                    return Err(ParseError::new(kw.span, "a file extends one model"));
                }
                if !out.items.is_empty() {
                    return Err(ParseError::new(
                        kw.span,
                        "`extends` goes before the first declaration, after `module` and `import`",
                    ));
                }
                out.extends = Some(Extends { path, span: t.span });
            }
            ("extends", next) if next != Some(&Tok::LParen) => {
                return self.err_here(
                    "`extends` names the model this file varies; write `extends \"./base.infra\"`",
                );
            }
            ("override", Some(Tok::Ident(w))) if w == "const" => {
                let kw = self.bump();
                let mut item = self.constant()?;
                item.overrides = true;
                item.span = kw.span.to(item.span);
                out.items.push(Item::Const(item));
            }
            ("override", Some(Tok::Ident(_))) if self.peek(2) == Some(&Tok::LBrace) => {
                let kw = self.bump();
                let id = self.ident("a name")?;
                let (fields, close) = self.body("field override")?;
                out.items.push(Item::Patch(Patch {
                    id,
                    fields,
                    span: kw.span.to(close),
                }));
            }
            ("override", Some(Tok::Ident(_))) => {
                // The name is read, and the error is where the `{` or `const` was due.
                self.pos += 2;
                return self.err_here("`override` is followed by a declaration or a name and its fields; write `override const Name: Type = { ... }` or `override Name { field: value }`");
            }
            ("delete", Some(Tok::Ident(_))) => {
                let kw = self.bump();
                let target = if self.peek(1) == Some(&Tok::LParen) {
                    DeleteTarget::Check(self.predicate()?)
                } else {
                    DeleteTarget::Name(self.ident("a name")?)
                };
                let end = match &target {
                    DeleteTarget::Name(id) => id.span,
                    DeleteTarget::Check(p) => p.span,
                };
                out.items.push(Item::Delete(Delete {
                    target,
                    span: kw.span.to(end),
                }));
            }
            ("import", Some(Tok::LBrace)) => {
                let import = self.import()?;
                out.imports.push(import);
            }
            ("import", Some(Tok::Ident(module))) => {
                return Err(ParseError::old_form(
                    self.here(),
                    format!(
                        "`import {module}` is the earlier form; write `import {{ Type, ... }} from \"{module}\"`"
                    ),
                ));
            }
            ("export", Some(Tok::Ident(w))) if w == "interface" => {
                self.bump();
                let item = self.interface(true)?;
                out.items.push(Item::Interface(item));
            }
            ("interface", Some(Tok::Ident(_))) => {
                let item = self.interface(false)?;
                out.items.push(Item::Interface(item));
            }
            ("const", Some(Tok::Ident(_))) => {
                let item = self.constant()?;
                out.items.push(Item::Const(item));
            }
            (w, Some(Tok::Ident(id))) if OLD_DECLARATION_WORDS.contains(&w) => {
                let error = ParseError::old_form(self.here(), old_declaration(w, id));
                if w == "property" {
                    // The form on the lines after it belongs to the same old declaration.
                    self.pos += 2;
                    if matches!(self.peek(0), Some(Tok::Str(_))) {
                        self.pos += 1;
                    }
                    if matches!(self.peek(0), Some(Tok::Ident(_)))
                        && self.peek(1) == Some(&Tok::LParen)
                    {
                        let _ = self.predicate();
                    }
                }
                return Err(error);
            }
            (_, Some(Tok::LParen)) => {
                let predicate = self.predicate()?;
                out.items.push(Item::Predicate(predicate));
            }
            _ => return self.err_here("expected a declaration or a check"),
        }
        Ok(())
    }

    /// `import { A, B } from "module"`
    fn import(&mut self) -> Result<Import> {
        let kw = self.bump();
        self.expect(&Tok::LBrace, "`{`")?;
        let mut names = Vec::new();
        while self.peek(0) != Some(&Tok::RBrace) {
            names.push(self.ident("a type name")?);
            if self.peek(0) == Some(&Tok::Comma) {
                self.bump();
            } else if self.peek(0) != Some(&Tok::RBrace) {
                return self.err_here("expected `,` or `}`");
            }
        }
        self.bump();
        if !self.at_word("from") {
            return self.err_here("expected `from`");
        }
        self.bump();
        let (module, module_span) = match self.peek(0) {
            Some(Tok::Str(_)) => {
                let t = self.bump();
                let Tok::Str(m) = t.tok else { unreachable!() };
                (m, t.span)
            }
            _ => return self.err_here("expected a quoted module name such as \"aws\""),
        };
        Ok(Import {
            names,
            module,
            module_span,
            span: kw.span.to(module_span),
        })
    }

    /// `interface Id extends Parent { name = value  name: type ... }`. Fields may be separated
    /// by `,`, and need not be.
    fn interface(&mut self, exported: bool) -> Result<Interface> {
        let kw = self.bump();
        let id = self.ident("an interface name")?;
        if !self.at_word("extends") {
            return self.err_here(format!(
                "an interface extends a type; write `interface {} extends Component {{ ... }}`",
                id.name
            ));
        }
        self.bump();
        let extends = self.ident("a type name")?;
        self.expect(&Tok::LBrace, "`{`")?;
        let mut fields = Vec::new();
        let close = loop {
            match self.peek(0) {
                Some(Tok::RBrace) => break self.bump(),
                None => return self.err_here("expected `}` to close the interface"),
                Some(_) if self.starts_statement(self.pos) => {
                    return self.err_here("expected `}` to close the interface")
                }
                _ => {}
            }
            match self.interface_field() {
                Ok(f) => fields.push(f),
                Err(e) => {
                    self.errors.push(e);
                    self.skip_field();
                }
            }
            if self.peek(0) == Some(&Tok::Comma) {
                self.bump();
            }
        };
        Ok(Interface {
            span: kw.span.to(close.span),
            id,
            extends,
            exported,
            fields,
        })
    }

    fn interface_field(&mut self) -> Result<Field> {
        let name = self.ident("a field name")?;
        match self.peek(0) {
            Some(Tok::Eq) => {
                self.bump();
                Ok(Field::Default(name, self.value()?))
            }
            Some(Tok::Colon) => {
                self.bump();
                Ok(Field::Constraint(name, self.type_expr()?))
            }
            _ => self.err_here(format!(
                "expected `=` for a default or `:` for a constraint after `{}`",
                name.name
            )),
        }
    }

    /// `"vm"`, `"a" | "b"`, `Zone`, or `Duration`, `number`, `string`, `boolean`.
    fn type_expr(&mut self) -> Result<TypeExpr> {
        if let Some(Tok::Ident(w)) = self.peek(0) {
            if w != "true" && w != "false" {
                let id = self.ident("a type")?;
                if self.peek(0) == Some(&Tok::Pipe) {
                    return self.err_here("a union holds literals only, such as `\"a\" | \"b\"`");
                }
                return Ok(match Kind::parse(&id.name) {
                    Some(k) => TypeExpr::Kind(k, id.span),
                    None => TypeExpr::Named(id),
                });
            }
        }
        let mut literals = vec![self.literal()?];
        while self.peek(0) == Some(&Tok::Pipe) {
            self.bump();
            literals.push(self.literal()?);
        }
        Ok(if literals.len() == 1 {
            TypeExpr::Literal(literals.remove(0))
        } else {
            TypeExpr::Union(literals)
        })
    }

    fn literal(&mut self) -> Result<Value> {
        match self.peek(0) {
            Some(Tok::Str(_) | Tok::Num(_) | Tok::Dur(_)) => {
                let t = self.bump();
                let kind = match t.tok {
                    Tok::Str(s) => ValueKind::Str(s),
                    Tok::Num(s) => ValueKind::Num(s),
                    Tok::Dur(s) => ValueKind::Dur(s),
                    _ => unreachable!(),
                };
                Ok(Value { kind, span: t.span })
            }
            Some(Tok::Ident(w)) if w == "true" || w == "false" => {
                let t = self.bump();
                Ok(Value {
                    kind: ValueKind::Bool(matches!(&t.tok, Tok::Ident(w) if w == "true")),
                    span: t.span,
                })
            }
            _ => self.err_here(
                "expected a type: a literal such as `\"vm\"`, a union of literals, a type name, or Duration, number, string or boolean",
            ),
        }
    }

    /// `const Id: Type = { name: value, ... }`
    fn constant(&mut self) -> Result<Const> {
        let kw = self.bump();
        let id = self.ident("a name")?;
        if self.peek(0) != Some(&Tok::Colon) {
            return self.err_here(format!(
                "a declaration names its type; write `const {}: Type = {{ ... }}`",
                id.name
            ));
        }
        self.bump();
        let ty = self.ident("a type name")?;
        self.expect(&Tok::Eq, "`=`")?;
        let (fields, close) = self.body("declaration")?;
        Ok(Const {
            overrides: false,
            span: kw.span.to(close),
            id,
            ty,
            fields,
        })
    }

    /// `{ name: value, ... }`, the body of a declaration or an object value, up to and
    /// including the `}`, whose span is returned. A bad field is reported and skipped, so the
    /// braces stay balanced and the rest of the body is read.
    fn body(&mut self, what: &str) -> Result<(Vec<(Ident, Value)>, Span)> {
        self.expect(&Tok::LBrace, "`{`")?;
        let mut fields = Vec::new();
        let close = loop {
            match self.peek(0) {
                Some(Tok::RBrace) => break self.bump(),
                None => return self.err_here(format!("expected `}}` to close the {what}")),
                Some(_) if self.starts_statement(self.pos) => {
                    return self.err_here(format!("expected `}}` to close the {what}"))
                }
                _ => {}
            }
            match self.const_field() {
                Ok(f) => {
                    fields.push(f);
                    match self.peek(0) {
                        Some(Tok::Comma) => {
                            self.bump();
                        }
                        // The body ends unclosed: the loop says so, once.
                        Some(Tok::RBrace) | None => {}
                        Some(_) if self.starts_statement(self.pos) => {}
                        _ => {
                            self.errors
                                .push(ParseError::new(self.here(), "expected `,` or `}`"));
                            self.skip_field();
                        }
                    }
                }
                Err(e) => {
                    self.errors.push(e);
                    self.skip_field();
                }
            }
        };
        Ok((fields, close.span))
    }

    fn const_field(&mut self) -> Result<(Ident, Value)> {
        let name = self.ident("a field name")?;
        if self.peek(0) != Some(&Tok::Colon) {
            return self.err_here(format!(
                "expected `:` after `{}`; a field is written `{}: value`",
                name.name, name.name
            ));
        }
        self.bump();
        Ok((name, self.value()?))
    }

    /// A string, number, duration, `true`, `false`, name, `[list]`, `{ object }` or `call(...)`.
    fn value(&mut self) -> Result<Value> {
        match self.peek(0) {
            Some(Tok::Str(_) | Tok::Num(_) | Tok::Dur(_)) => self.literal(),
            Some(Tok::Ident(w))
                if (w == "true" || w == "false") && self.peek(1) != Some(&Tok::LParen) =>
            {
                self.literal()
            }
            Some(Tok::Ident(_)) if self.peek(1) == Some(&Tok::LParen) => {
                let p = self.predicate()?;
                Ok(Value {
                    span: p.span,
                    kind: ValueKind::Call(p),
                })
            }
            Some(Tok::Ident(_)) => {
                let id = self.ident("a value")?;
                Ok(Value {
                    kind: ValueKind::Name(id.name),
                    span: id.span,
                })
            }
            Some(Tok::LBrace) => {
                let open = self.here();
                let (fields, close) = self.body("object")?;
                Ok(Value {
                    kind: ValueKind::Object(fields),
                    span: open.to(close),
                })
            }
            Some(Tok::LBracket) => {
                let open = self.bump();
                let mut items = Vec::new();
                while self.peek(0) != Some(&Tok::RBracket) {
                    items.push(self.value()?);
                    if self.peek(0) == Some(&Tok::Comma) {
                        self.bump();
                    } else if self.peek(0) != Some(&Tok::RBracket) {
                        return self.err_here("expected `,` or `]`");
                    }
                }
                let close = self.bump();
                Ok(Value {
                    kind: ValueKind::List(items),
                    span: open.span.to(close.span),
                })
            }
            _ => self.err_here("expected a value"),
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
        let name = self.ident("a check or method name")?;
        self.expect(&Tok::LParen, "`(`")?;
        let takes_condition = name.name == "always";
        // `both(read(X), ...)`, `uncertain(caller(K))`.
        let takes_calls = matches!(name.name.as_str(), "cannot" | "can" | "both" | "uncertain");
        let mut args = Vec::new();
        if self.peek(0) != Some(&Tok::RParen) {
            loop {
                args.push(match self.peek(0) {
                    Some(Tok::Ident(_) | Tok::LParen) if takes_condition => {
                        Arg::Expr(self.or_expr()?)
                    }
                    // The mark is read wherever it is written, so that the resolver says what it marks.
                    Some(Tok::Ident(w))
                        if (takes_calls || w == "uncertain")
                            && self.peek(1) == Some(&Tok::LParen) =>
                    {
                        Arg::Call(self.predicate()?)
                    }
                    Some(Tok::Ident(_)) => Arg::Ident(self.ident("an argument")?),
                    Some(Tok::Num(_)) => {
                        let t = self.bump();
                        let Tok::Num(text) = t.tok else {
                            unreachable!()
                        };
                        Arg::Num { text, span: t.span }
                    }
                    Some(Tok::Dur(_)) => {
                        let t = self.bump();
                        let Tok::Dur(text) = t.tok else {
                            unreachable!()
                        };
                        Arg::Dur { text, span: t.span }
                    }
                    Some(Tok::Str(_)) => {
                        let t = self.bump();
                        let Tok::Str(text) = t.tok else {
                            unreachable!()
                        };
                        Arg::Str { text, span: t.span }
                    }
                    _ => return self.err_here("expected an argument"),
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

    fn only_const(f: &File) -> &Const {
        let Item::Const(c) = &f.items[0] else {
            panic!("not a const: {:?}", f.items[0])
        };
        c
    }

    fn kind(v: &Value) -> &ValueKind {
        &v.kind
    }

    #[test]
    fn parses_a_const_with_every_value_form() {
        let (f, errs) = parse_str(
            "const App1: Ec2Instance = { label: \"app\", mtbf: 720h, sla: 99.5, fencing: true,\n  in: Az1, requires: [EgressA, soft(Session)], fulfils: primary(Db), }\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        let c = only_const(&f);
        assert_eq!(
            (c.id.name.as_str(), c.ty.name.as_str()),
            ("App1", "Ec2Instance")
        );
        let fields: Vec<_> = c.fields.iter().map(|(n, _)| n.name.as_str()).collect();
        assert_eq!(
            fields,
            ["label", "mtbf", "sla", "fencing", "in", "requires", "fulfils"]
        );
        assert_eq!(kind(&c.fields[0].1), &ValueKind::Str("app".into()));
        assert_eq!(kind(&c.fields[1].1), &ValueKind::Dur("720h".into()));
        assert_eq!(kind(&c.fields[2].1), &ValueKind::Num("99.5".into()));
        assert_eq!(kind(&c.fields[3].1), &ValueKind::Bool(true));
        assert_eq!(kind(&c.fields[4].1), &ValueKind::Name("Az1".into()));
        let ValueKind::List(items) = kind(&c.fields[5].1) else {
            panic!()
        };
        assert_eq!(items.len(), 2);
        assert!(matches!(&items[1].kind, ValueKind::Call(p) if p.call.name.name == "soft"));
        assert!(
            matches!(kind(&c.fields[6].1), ValueKind::Call(p) if p.call.name.name == "primary")
        );
    }

    #[test]
    fn a_route_table_is_an_object_of_names_and_lists() {
        let (f, errs) = parse_str(
            "const Pa: Network = { label: \"p\", routes: { default: NatA, OnPrem: [Dx1, Dx2], } }\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        let c = only_const(&f);
        assert_eq!(c.fields.len(), 2);
        let ValueKind::Object(routes) = kind(&c.fields[1].1) else {
            panic!("not an object: {:?}", c.fields[1].1)
        };
        let keys: Vec<_> = routes.iter().map(|(k, _)| k.name.as_str()).collect();
        assert_eq!(keys, ["default", "OnPrem"]);
        assert_eq!(kind(&routes[0].1), &ValueKind::Name("NatA".into()));
        assert!(matches!(kind(&routes[1].1), ValueKind::List(hops) if hops.len() == 2));
    }

    #[test]
    fn an_empty_object_and_a_nested_one_parse() {
        let (f, errs) =
            parse_str("const A: Network = { label: \"a\", routes: {}, x: { y: { z: 1 } } }\n");
        assert!(errs.is_empty(), "{errs:?}");
        let c = only_const(&f);
        assert_eq!(kind(&c.fields[1].1), &ValueKind::Object(Vec::new()));
        assert!(matches!(kind(&c.fields[2].1), ValueKind::Object(o) if o.len() == 1));
    }

    #[test]
    fn a_bad_route_entry_is_one_error_and_the_declaration_and_the_next_entry_are_kept() {
        let (f, errs) = parse_str(
            "const A: Network = { label: \"a\", routes: { default = X, OnPrem: Dx1 } }\nconst B: Role = { label: \"b\" }\n",
        );
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(f.items.len(), 2);
        let Item::Const(a) = &f.items[0] else {
            panic!()
        };
        let ValueKind::Object(routes) = kind(&a.fields[1].1) else {
            panic!()
        };
        let keys: Vec<_> = routes.iter().map(|(k, _)| k.name.as_str()).collect();
        assert_eq!(keys, ["OnPrem"]);
    }

    #[test]
    fn an_unclosed_object_is_one_error_and_the_next_statement_is_kept() {
        let (f, errs) = parse_str(
            "const A: Network = { label: \"a\", routes: { default: X\nconst B: Role = { label: \"b\" }\n",
        );
        assert!(!errs.is_empty(), "{errs:?}");
        assert!(f
            .items
            .iter()
            .any(|i| matches!(i, Item::Const(c) if c.id.name == "B")));
    }

    #[test]
    fn an_interface_has_defaults_and_constraints() {
        let (f, errs) = parse_str(
            "export interface Rdbms extends Component {\n  label = \"r\"\n  sla = 99.5,\n  type: \"rdbms\"\n  mode: \"failover\" | \"quorum\"\n  in: Zone\n  mtbf: Duration\n  needs: number\n}\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Interface(i) = &f.items[0] else {
            panic!()
        };
        assert!(i.exported);
        assert_eq!(
            (i.id.name.as_str(), i.extends.name.as_str()),
            ("Rdbms", "Component")
        );
        assert_eq!(i.fields.len(), 7);
        assert!(matches!(&i.fields[0], Field::Default(n, _) if n.name == "label"));
        assert!(matches!(
            &i.fields[2],
            Field::Constraint(_, TypeExpr::Literal(_))
        ));
        assert!(matches!(&i.fields[3], Field::Constraint(_, TypeExpr::Union(u)) if u.len() == 2));
        assert!(
            matches!(&i.fields[4], Field::Constraint(_, TypeExpr::Named(n)) if n.name == "Zone")
        );
        assert!(matches!(
            &i.fields[5],
            Field::Constraint(_, TypeExpr::Kind(Kind::Duration, _))
        ));
        assert!(matches!(
            &i.fields[6],
            Field::Constraint(_, TypeExpr::Kind(Kind::Number, _))
        ));
    }

    #[test]
    fn module_import_and_checks_parse_in_any_order_without_newlines_meaning_anything() {
        let (f, errs) = parse_str(
            "module a.b\nimport { A, B } from \"aws\"\nsurvives(S, C)\ntolerates(S, 2).over(\"zone\") meetsRto(S, C)\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(f.module.unwrap().path, "a.b");
        let names: Vec<_> = f.imports[0].names.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            (names, f.imports[0].module.as_str()),
            (vec!["A", "B"], "aws")
        );
        assert_eq!(f.items.len(), 3);
        let Item::Predicate(p) = &f.items[1] else {
            panic!()
        };
        assert_eq!(p.chain[0].name.name, "over");
        assert!(matches!(&p.chain[0].args[0], Arg::Str { text, .. } if text == "zone"));
        assert!(matches!(&p.call.args[1], Arg::Num { text, .. } if text == "2"));
    }

    #[test]
    fn a_declaration_without_a_type_is_one_error() {
        let (f, errs) =
            parse_str("const A = { label: \"a\", in: Az1 }\nconst B: Role = { label: \"b\" }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("const A: Type"), "{errs:?}");
        assert_eq!(f.items.len(), 1);
    }

    #[test]
    fn fields_of_a_declaration_are_separated_by_commas() {
        let (f, errs) = parse_str("const A: Role = { label: \"a\" needs: 1 }\nconst B: Role = { label: \"b\", needs: 2, }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("`,` or `}`"), "{errs:?}");
        assert_eq!(f.items.len(), 2);
        assert!(!errs[0].old_form);
    }

    #[test]
    fn a_bad_field_is_one_error_and_the_declaration_and_the_next_field_are_kept() {
        let (f, errs) = parse_str("const A: Role = { label = \"a\", needs: 1, sla: , mode: \"failover\" }\nconst B: Role = { label: \"b\" }\n");
        assert_eq!(errs.len(), 2, "{errs:?}");
        assert_eq!(f.items.len(), 2);
        let c = only_const(&f);
        let fields: Vec<_> = c.fields.iter().map(|(n, _)| n.name.as_str()).collect();
        assert_eq!(fields, ["needs", "mode"]);
    }

    #[test]
    fn a_union_holds_literals_and_a_constraint_needs_a_type() {
        for text in [
            "interface A extends Role { mode: Zone | Region }\n",
            "interface A extends Role { mode: \"a\" | }\n",
            "interface A extends Role { mode: }\n",
            "interface A extends Role { mode }\n",
        ] {
            let (_, errs) = parse_str(text);
            assert_eq!(errs.len(), 1, "{text}: {errs:?}");
        }
    }

    #[test]
    fn an_unclosed_body_is_one_error() {
        for text in [
            "const Y: Role = { label: \"y\"\nconst X: Role = { needs: 1 }\n",
            "const Y: Role = { label: \"y\"",
        ] {
            let (_, errs) = parse_str(text);
            assert_eq!(errs.len(), 1, "{text}: {errs:?}");
            assert!(errs[0].message.contains("to close"), "{errs:?}");
        }
        // Two fields without a comma between them still say so.
        let (_, errs) = parse_str("const Y: Role = { label: \"y\" needs: 1 }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("`,` or `}`"), "{errs:?}");
    }

    #[test]
    fn a_field_override_is_a_name_and_a_body() {
        let text = "extends \"./b.infra\"\noverride A { monthlyCost: 140, estimate: 99.9 }\n";
        let (f, errs) = parse_str(text);
        assert!(errs.is_empty(), "{errs:?}");
        let Item::Patch(p) = &f.items[0] else {
            panic!("not a patch: {:?}", f.items[0])
        };
        assert_eq!(p.id.name, "A");
        let names: Vec<_> = p.fields.iter().map(|(k, _)| k.name.as_str()).collect();
        assert_eq!(names, ["monthlyCost", "estimate"]);
        assert_eq!(p.span.start as usize, text.find("override").unwrap());
        assert_eq!(p.span.end as usize, text.rfind('}').unwrap() + 1);
    }

    #[test]
    fn override_without_a_body_or_const_is_an_error_after_the_name() {
        let text = "override A label: 1\nconst B: Role = { needs: 1 }\n";
        let (f, errs) = parse_str(text);
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].span.start as usize, text.find("label").unwrap());
        assert!(errs[0].message.contains("override const Name"), "{errs:?}");
        assert!(errs[0].message.contains("override Name {"), "{errs:?}");
        assert_eq!(f.items.len(), 1, "the next declaration is read");
    }

    #[test]
    fn an_interface_extends_one_type() {
        let (_, errs) = parse_str("interface A { sla = 1 }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].message.contains("extends"));
    }

    #[test]
    fn an_old_declaration_is_one_error_that_shows_the_new_form() {
        let cases = [
            ("domain Az1 \"a\" level zone", "const Az1: Domain"),
            (
                "component C \"c\" type vm in Az1 fulfils R",
                "const C: Component",
            ),
            ("role R \"r\" needs 1", "const R: Role"),
            ("service S \"s\" requires R", "const S: Service"),
            ("scenario X \"x\" fails Az1", "const X: Scenario"),
            (
                "profile P \"p\" of component type vm",
                "interface P extends Component",
            ),
            (
                "property Q \"q\"\n  single_active(R)\n    .over(zone)",
                "const Q: Property",
            ),
            ("import aws", "import { Type, ... } from \"aws\""),
        ];
        for (text, new) in cases {
            let (f, errs) = parse_str(&format!("{text}\nconst Ok: Role = {{ label: \"k\" }}\n"));
            assert_eq!(errs.len(), 1, "{text}: {errs:?}");
            assert!(errs[0].old_form, "{text}");
            assert!(errs[0].message.contains(new), "{text}: {}", errs[0].message);
            assert_eq!(f.items.len(), 1, "{text}");
        }
    }

    #[test]
    fn a_property_is_a_const_with_a_form() {
        let (f, errs) = parse_str(
            "const P: Property = { label: \"p\", holds: recovers(S).over(\"zone\").faults(2) }\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
        let c = only_const(&f);
        let ValueKind::Call(form) = kind(&c.fields[1].1) else {
            panic!()
        };
        assert_eq!(form.call.name.name, "recovers");
        assert_eq!(form.chain.len(), 2);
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
        let (f, errs) = parse_str(&format!(
            "const P: Property = {{ label: \"p\", holds: always({text}) }}\n"
        ));
        assert!(errs.is_empty(), "{errs:?}");
        let ValueKind::Call(form) = kind(&only_const(&f).fields[1].1) else {
            panic!()
        };
        let Arg::Expr(e) = &form.call.args[0] else {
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
        let (_, errs) =
            parse_str("const P: Property = { label: \"p\", holds: always(up(A) and) }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
        let (_, errs) = parse_str("const P: Property = { label: \"p\", holds: always(A) }\n");
        assert_eq!(errs.len(), 1, "{errs:?}");
    }

    #[test]
    fn reports_every_error_and_recovers_at_statement_starts() {
        let (f, errs) = parse_str(
            "const A\nconst R: Role = { label: \"r\" }\n@\nsurvives(A,\n)\nconst S: Role = { label: \"s\" }\n",
        );
        assert_eq!(errs.len(), 3, "{errs:?}");
        assert_eq!(f.items.len(), 2);
    }

    #[test]
    fn an_unclosed_body_is_one_error_and_the_next_statement_is_kept() {
        let (f, errs) =
            parse_str("const A: Role = { label: \"a\"\nconst B: Role = { label: \"b\" }\n");
        assert!(!errs.is_empty(), "{errs:?}");
        assert!(f
            .items
            .iter()
            .any(|i| matches!(i, Item::Const(c) if c.id.name == "B")));
    }
}
