use std::fmt;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::cn_cidr::{canonicalize_ip, canonicalize_net};

/// Maximum allowed expression nesting depth (parentheses / unary `not`).
pub const MAX_EXPR_DEPTH: usize = 16;

/// Maximum allowed AST nodes in a single expression.
pub const MAX_EXPR_NODES: usize = 128;

/// Read-only view of exit node liveness and latency for expression evaluation.
pub trait ExitHealthView {
    /// Returns `true` if the named exit node is currently healthy/reachable.
    fn is_up(&self, name: &str) -> bool;

    /// Returns the measured round-trip time in milliseconds, if available.
    fn rtt_ms(&self, name: &str) -> Option<u32>;
}

/// Packet / flow context passed to [`Expr::eval`] and [`crate::SplitPolicy::evaluate`].
pub struct EvalContext<'a> {
    pub host: Option<&'a str>,
    pub device: IpAddr,
    pub dst_ip: IpAddr,
    pub port: u16,
    pub proto: u8,
    pub hour: u8,
    pub is_cn: bool,
    pub exit_health: &'a dyn ExitHealthView,
}

/// Parse or type error produced by [`Expr::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprError {
    Empty,
    UnexpectedChar {
        pos: usize,
        ch: char,
    },
    UnterminatedString {
        pos: usize,
    },
    UnexpectedToken {
        pos: usize,
        expected: &'static str,
        found: String,
    },
    TrailingTokens {
        pos: usize,
        found: String,
    },
    MaxDepthExceeded {
        max: usize,
    },
    MaxNodesExceeded {
        max: usize,
    },
    UnknownIdent {
        name: String,
    },
    UnknownFunction {
        name: String,
    },
    WrongArgCount {
        func: String,
        expected: usize,
        found: usize,
    },
    InvalidArg {
        func: String,
        details: String,
    },
    TypeError {
        op: &'static str,
        details: String,
    },
    InvalidLiteral {
        details: String,
    },
}

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "expression is empty"),
            Self::UnexpectedChar { pos, ch } => {
                write!(f, "unexpected character '{ch}' at byte {pos}")
            }
            Self::UnterminatedString { pos } => {
                write!(f, "unterminated string literal starting at byte {pos}")
            }
            Self::UnexpectedToken {
                pos,
                expected,
                found,
            } => write!(f, "at byte {pos}: expected {expected}, found {found}"),
            Self::TrailingTokens { pos, found } => {
                write!(f, "unexpected trailing token {found} at byte {pos}")
            }
            Self::MaxDepthExceeded { max } => {
                write!(f, "expression nesting depth exceeds maximum of {max}")
            }
            Self::MaxNodesExceeded { max } => {
                write!(f, "expression node count exceeds maximum of {max}")
            }
            Self::UnknownIdent { name } => write!(f, "unknown identifier '{name}'"),
            Self::UnknownFunction { name } => write!(f, "unknown function '{name}'"),
            Self::WrongArgCount {
                func,
                expected,
                found,
            } => write!(
                f,
                "function '{func}' expects {expected} argument(s), got {found}"
            ),
            Self::InvalidArg { func, details } => {
                write!(f, "invalid argument for '{func}': {details}")
            }
            Self::TypeError { op, details } => write!(f, "type error in {op}: {details}"),
            Self::InvalidLiteral { details } => write!(f, "invalid literal: {details}"),
        }
    }
}

impl std::error::Error for ExprError {}

/// Compiled pure-Rust split-routing boolean expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    root: Node,
}

impl Expr {
    /// Parse and type-check a boolean routing expression.
    pub fn parse(src: &str) -> Result<Self, ExprError> {
        let tokens = tokenize(src)?;
        if tokens.is_empty() {
            return Err(ExprError::Empty);
        }
        let mut parser = Parser {
            tokens,
            pos: 0,
            depth: 0,
            nodes: 0,
        };
        let root = parser.parse_or()?;
        if let Some(tok) = parser.peek() {
            return Err(ExprError::TrailingTokens {
                pos: tok.pos,
                found: tok.kind.describe(),
            });
        }
        if root.expr_type() != ExprType::Bool {
            return Err(ExprError::TypeError {
                op: "expression",
                details: format!("top-level expression must evaluate to bool, got {:?}", root.expr_type()),
            });
        }
        Ok(Self { root })
    }

    /// Evaluate the compiled expression against `ctx` with zero heap allocations.
    pub fn eval(&self, ctx: &EvalContext<'_>) -> bool {
        match eval_node(&self.root, ctx) {
            Value::Bool(b) => b,
            _ => false,
        }
    }
}

/// Non-backtracking two-pointer ASCII case-insensitive glob matcher (`*` and `?`).
///
/// Runs in strictly bounded $O(|P| \cdot |T|)$ time with zero recursion and zero
/// heap allocations, preventing catastrophic backtracking on patterns like
/// `*a*a*a*a*a*b`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

pub(crate) fn parse_proto_name(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("tcp") {
        Some(6)
    } else if name.eq_ignore_ascii_case("udp") {
        Some(17)
    } else if name.eq_ignore_ascii_case("icmp") {
        Some(1)
    } else if name.eq_ignore_ascii_case("icmpv6") {
        Some(58)
    } else {
        name.parse::<u8>().ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExprType {
    Bool,
    Int,
    OptInt,
    Str,
    OptStr,
    Ip,
    Proto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    fn is_ordering(self) -> bool {
        matches!(self, Self::Lt | Self::Le | Self::Gt | Self::Ge)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    BoolLit(bool),
    IntLit(i64),
    StrLit(String),
    IpLit(IpAddr),
    Host,
    Device,
    DstIp,
    Port,
    Proto,
    Hour,
    Cn,
    Suffix(String),
    Prefix(String),
    Contains(String),
    Glob(String),
    DstCidr(IpNet),
    DeviceCidr(IpNet),
    Up(String),
    Rtt(String),
    Not(Box<Node>),
    And(Vec<Node>),
    Or(Vec<Node>),
    Cmp {
        op: CmpOp,
        lhs: Box<Node>,
        rhs: Box<Node>,
    },
}

impl Node {
    fn expr_type(&self) -> ExprType {
        match self {
            Self::BoolLit(_)
            | Self::Cn
            | Self::Suffix(_)
            | Self::Prefix(_)
            | Self::Contains(_)
            | Self::Glob(_)
            | Self::DstCidr(_)
            | Self::DeviceCidr(_)
            | Self::Up(_)
            | Self::Not(_)
            | Self::And(_)
            | Self::Or(_)
            | Self::Cmp { .. } => ExprType::Bool,
            Self::IntLit(_) | Self::Port | Self::Hour => ExprType::Int,
            Self::Rtt(_) => ExprType::OptInt,
            Self::StrLit(_) => ExprType::Str,
            Self::Host => ExprType::OptStr,
            Self::IpLit(_) | Self::Device | Self::DstIp => ExprType::Ip,
            Self::Proto => ExprType::Proto,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Bool(bool),
    Int(i64),
    OptInt(Option<i64>),
    Str(&'a str),
    OptStr(Option<&'a str>),
    Ip(IpAddr),
}

fn eval_node<'a>(node: &'a Node, ctx: &'a EvalContext<'a>) -> Value<'a> {
    match node {
        Node::BoolLit(b) => Value::Bool(*b),
        Node::IntLit(v) => Value::Int(*v),
        Node::StrLit(s) => Value::Str(s.as_str()),
        Node::IpLit(ip) => Value::Ip(canonicalize_ip(*ip)),
        Node::Host => Value::OptStr(ctx.host.map(strip_trailing_dot)),
        Node::Device => Value::Ip(canonicalize_ip(ctx.device)),
        Node::DstIp => Value::Ip(canonicalize_ip(ctx.dst_ip)),
        Node::Port => Value::Int(i64::from(ctx.port)),
        Node::Proto => Value::Int(i64::from(ctx.proto)),
        Node::Hour => Value::Int(i64::from(ctx.hour)),
        Node::Cn => Value::Bool(ctx.is_cn),
        Node::Suffix(sfx) => Value::Bool(
            ctx.host
                .map(|h| suffix_match(strip_trailing_dot(h), sfx))
                .unwrap_or(false),
        ),
        Node::Prefix(pfx) => Value::Bool(
            ctx.host
                .map(|h| prefix_match(strip_trailing_dot(h), pfx))
                .unwrap_or(false),
        ),
        Node::Contains(sub) => Value::Bool(
            ctx.host
                .map(|h| contains_ascii_ci(strip_trailing_dot(h), sub))
                .unwrap_or(false),
        ),
        Node::Glob(pat) => Value::Bool(
            ctx.host
                .map(|h| glob_match(pat, strip_trailing_dot(h)))
                .unwrap_or(false),
        ),
        Node::DstCidr(net) => Value::Bool(net.contains(&canonicalize_ip(ctx.dst_ip))),
        Node::DeviceCidr(net) => Value::Bool(net.contains(&canonicalize_ip(ctx.device))),
        Node::Up(name) => Value::Bool(ctx.exit_health.is_up(name)),
        Node::Rtt(name) => Value::OptInt(ctx.exit_health.rtt_ms(name).map(i64::from)),
        Node::Not(inner) => match eval_node(inner, ctx) {
            Value::Bool(b) => Value::Bool(!b),
            _ => Value::Bool(false),
        },
        Node::And(items) => {
            for item in items {
                if !matches!(eval_node(item, ctx), Value::Bool(true)) {
                    return Value::Bool(false);
                }
            }
            Value::Bool(true)
        }
        Node::Or(items) => {
            for item in items {
                if matches!(eval_node(item, ctx), Value::Bool(true)) {
                    return Value::Bool(true);
                }
            }
            Value::Bool(false)
        }
        Node::Cmp { op, lhs, rhs } => {
            let lv = eval_node(lhs, ctx);
            let rv = eval_node(rhs, ctx);
            Value::Bool(eval_cmp(*op, lv, rv))
        }
    }
}

fn eval_cmp(op: CmpOp, lhs: Value<'_>, rhs: Value<'_>) -> bool {
    match (lhs, rhs) {
        (Value::Int(a), Value::Int(b)) => cmp_ord(op, a, b),
        (Value::OptInt(a), Value::Int(b)) => cmp_opt_int(op, a, Some(b)),
        (Value::Int(a), Value::OptInt(b)) => cmp_opt_int(op, Some(a), b),
        (Value::OptInt(a), Value::OptInt(b)) => cmp_opt_int(op, a, b),
        (Value::Bool(a), Value::Bool(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            _ => false,
        },
        (Value::Ip(a), Value::Ip(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            _ => false,
        },
        (Value::Str(a), Value::Str(b)) => cmp_str_ci(op, Some(a), Some(b)),
        (Value::OptStr(a), Value::Str(b)) => cmp_str_ci(op, a, Some(b)),
        (Value::Str(a), Value::OptStr(b)) => cmp_str_ci(op, Some(a), b),
        (Value::OptStr(a), Value::OptStr(b)) => cmp_str_ci(op, a, b),
        _ => false,
    }
}

fn cmp_ord(op: CmpOp, a: i64, b: i64) -> bool {
    match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
    }
}

fn cmp_opt_int(op: CmpOp, a: Option<i64>, b: Option<i64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => cmp_ord(op, x, y),
        (None, None) => matches!(op, CmpOp::Eq),
        (None, Some(_)) | (Some(_), None) => matches!(op, CmpOp::Ne),
    }
}

fn cmp_str_ci(op: CmpOp, a: Option<&str>, b: Option<&str>) -> bool {
    let eq = match (a, b) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        (None, None) => true,
        _ => false,
    };
    match op {
        CmpOp::Eq => eq,
        CmpOp::Ne => !eq,
        _ => false,
    }
}

fn strip_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn suffix_match(host: &str, suffix: &str) -> bool {
    if suffix.is_empty() || host.len() < suffix.len() {
        return false;
    }
    if host.len() == suffix.len() {
        return host.eq_ignore_ascii_case(suffix);
    }
    let split = host.len() - suffix.len();
    host.as_bytes()[split - 1] == b'.' && host[split..].eq_ignore_ascii_case(suffix)
}

fn prefix_match(host: &str, prefix: &str) -> bool {
    host.len() >= prefix.len() && host.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let nb = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    pos: usize,
    kind: TokenKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Comma,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Bool(bool),
    Int(i64),
    Str(String),
    Ident(String),
}

impl TokenKind {
    fn describe(&self) -> String {
        match self {
            Self::And => "'and'".to_string(),
            Self::Or => "'or'".to_string(),
            Self::Not => "'not'".to_string(),
            Self::LParen => "'('".to_string(),
            Self::RParen => "')'".to_string(),
            Self::Comma => "','".to_string(),
            Self::Eq => "'=='".to_string(),
            Self::Ne => "'!='".to_string(),
            Self::Lt => "'<'".to_string(),
            Self::Le => "'<='".to_string(),
            Self::Gt => "'>'".to_string(),
            Self::Ge => "'>='".to_string(),
            Self::Bool(b) => format!("'{b}'"),
            Self::Int(n) => format!("integer '{n}'"),
            Self::Str(s) => format!("string '{s}'"),
            Self::Ident(s) => format!("identifier '{s}'"),
        }
    }

    fn as_cmp_op(&self) -> Option<CmpOp> {
        match self {
            Self::Eq => Some(CmpOp::Eq),
            Self::Ne => Some(CmpOp::Ne),
            Self::Lt => Some(CmpOp::Lt),
            Self::Le => Some(CmpOp::Le),
            Self::Gt => Some(CmpOp::Gt),
            Self::Ge => Some(CmpOp::Ge),
            _ => None,
        }
    }
}

fn tokenize(src: &str) -> Result<Vec<Token>, ExprError> {
    let mut tokens = Vec::new();
    let mut iter = src.char_indices().peekable();

    while let Some(&(pos, ch)) = iter.peek() {
        if ch.is_ascii_whitespace() {
            iter.next();
            continue;
        }

        match ch {
            '(' => {
                iter.next();
                tokens.push(Token {
                    pos,
                    kind: TokenKind::LParen,
                });
            }
            ')' => {
                iter.next();
                tokens.push(Token {
                    pos,
                    kind: TokenKind::RParen,
                });
            }
            ',' => {
                iter.next();
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Comma,
                });
            }
            '=' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '='))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Eq,
                    });
                } else {
                    return Err(ExprError::UnexpectedChar { pos, ch });
                }
            }
            '!' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '='))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Ne,
                    });
                } else {
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Not,
                    });
                }
            }
            '<' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '='))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Le,
                    });
                } else {
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Lt,
                    });
                }
            }
            '>' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '='))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Ge,
                    });
                } else {
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Gt,
                    });
                }
            }
            '&' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '&'))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::And,
                    });
                } else {
                    return Err(ExprError::UnexpectedChar { pos, ch });
                }
            }
            '|' => {
                iter.next();
                if matches!(iter.peek(), Some(&(_, '|'))) {
                    iter.next();
                    tokens.push(Token {
                        pos,
                        kind: TokenKind::Or,
                    });
                } else {
                    return Err(ExprError::UnexpectedChar { pos, ch });
                }
            }
            '\'' | '"' => {
                let quote = ch;
                iter.next();
                let mut val = String::new();
                let mut closed = false;
                while let Some((_, c)) = iter.next() {
                    if c == '\\' {
                        match iter.next() {
                            Some((_, 'n')) => val.push('\n'),
                            Some((_, 'r')) => val.push('\r'),
                            Some((_, 't')) => val.push('\t'),
                            Some((_, escaped)) => val.push(escaped),
                            None => return Err(ExprError::UnterminatedString { pos }),
                        }
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        val.push(c);
                    }
                }
                if !closed {
                    return Err(ExprError::UnterminatedString { pos });
                }
                tokens.push(Token {
                    pos,
                    kind: TokenKind::Str(val),
                });
            }
            c if c.is_ascii_digit() => {
                let start = pos;
                let mut end = pos;
                while let Some(&(i, d)) = iter.peek() {
                    if d.is_ascii_digit() {
                        end = i + d.len_utf8();
                        iter.next();
                    } else {
                        break;
                    }
                }
                let raw = &src[start..end];
                let num = raw.parse::<i64>().map_err(|_| ExprError::InvalidLiteral {
                    details: format!("integer literal '{raw}' out of range"),
                })?;
                tokens.push(Token {
                    pos: start,
                    kind: TokenKind::Int(num),
                });
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = pos;
                let mut end = pos;
                while let Some(&(i, idc)) = iter.peek() {
                    if idc.is_ascii_alphanumeric() || idc == '_' {
                        end = i + idc.len_utf8();
                        iter.next();
                    } else {
                        break;
                    }
                }
                let word = &src[start..end];
                let kind = match word {
                    "and" => TokenKind::And,
                    "or" => TokenKind::Or,
                    "not" => TokenKind::Not,
                    "true" => TokenKind::Bool(true),
                    "false" => TokenKind::Bool(false),
                    _ => TokenKind::Ident(word.to_string()),
                };
                tokens.push(Token { pos: start, kind });
            }
            _ => return Err(ExprError::UnexpectedChar { pos, ch }),
        }
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next_tok(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn bump_nodes(&mut self) -> Result<(), ExprError> {
        self.nodes += 1;
        if self.nodes > MAX_EXPR_NODES {
            return Err(ExprError::MaxNodesExceeded {
                max: MAX_EXPR_NODES,
            });
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), ExprError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(ExprError::MaxDepthExceeded {
                max: MAX_EXPR_DEPTH,
            });
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_or(&mut self) -> Result<Node, ExprError> {
        let first = self.parse_and()?;
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Or)) {
            return Ok(first);
        }
        ensure_bool(&first, "or")?;
        let mut items = vec![first];
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Or)) {
            self.next_tok();
            self.bump_nodes()?;
            let rhs = self.parse_and()?;
            ensure_bool(&rhs, "or")?;
            items.push(rhs);
        }
        Ok(Node::Or(items))
    }

    fn parse_and(&mut self) -> Result<Node, ExprError> {
        let first = self.parse_not()?;
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::And)) {
            return Ok(first);
        }
        ensure_bool(&first, "and")?;
        let mut items = vec![first];
        while matches!(self.peek().map(|t| &t.kind), Some(TokenKind::And)) {
            self.next_tok();
            self.bump_nodes()?;
            let rhs = self.parse_not()?;
            ensure_bool(&rhs, "and")?;
            items.push(rhs);
        }
        Ok(Node::And(items))
    }

    fn parse_not(&mut self) -> Result<Node, ExprError> {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Not)) {
            self.next_tok();
            self.enter_depth()?;
            self.bump_nodes()?;
            let inner = self.parse_not()?;
            self.leave_depth();
            ensure_bool(&inner, "not")?;
            return Ok(Node::Not(Box::new(inner)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<Node, ExprError> {
        let lhs = self.parse_primary()?;
        let Some(op) = self.peek().and_then(|t| t.kind.as_cmp_op()) else {
            return Ok(lhs);
        };
        self.next_tok();
        self.bump_nodes()?;
        let rhs = self.parse_primary()?;
        let (lhs, rhs) = coerce_and_check_cmp(op, lhs, rhs)?;
        Ok(Node::Cmp {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        })
    }

    fn parse_primary(&mut self) -> Result<Node, ExprError> {
        let Some(tok) = self.next_tok() else {
            return Err(ExprError::UnexpectedToken {
                pos: self.tokens.last().map(|t| t.pos).unwrap_or(0),
                expected: "expression",
                found: "end of input".to_string(),
            });
        };

        match tok.kind {
            TokenKind::LParen => {
                self.enter_depth()?;
                let inner = self.parse_or()?;
                self.leave_depth();
                match self.next_tok() {
                    Some(Token {
                        kind: TokenKind::RParen,
                        ..
                    }) => Ok(inner),
                    Some(other) => Err(ExprError::UnexpectedToken {
                        pos: other.pos,
                        expected: "')'",
                        found: other.kind.describe(),
                    }),
                    None => Err(ExprError::UnexpectedToken {
                        pos: tok.pos,
                        expected: "')'",
                        found: "end of input".to_string(),
                    }),
                }
            }
            TokenKind::Bool(b) => {
                self.bump_nodes()?;
                Ok(Node::BoolLit(b))
            }
            TokenKind::Int(v) => {
                self.bump_nodes()?;
                Ok(Node::IntLit(v))
            }
            TokenKind::Str(s) => {
                self.bump_nodes()?;
                Ok(Node::StrLit(s))
            }
            TokenKind::Ident(name) => {
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LParen)) {
                    self.parse_call(name)
                } else {
                    self.bump_nodes()?;
                    match name.as_str() {
                        "host" => Ok(Node::Host),
                        "device" => Ok(Node::Device),
                        "dst_ip" => Ok(Node::DstIp),
                        "port" => Ok(Node::Port),
                        "proto" => Ok(Node::Proto),
                        "hour" => Ok(Node::Hour),
                        "cn" => Ok(Node::Cn),
                        _ => Err(ExprError::UnknownIdent { name }),
                    }
                }
            }
            other => Err(ExprError::UnexpectedToken {
                pos: tok.pos,
                expected: "primary expression",
                found: other.describe(),
            }),
        }
    }

    fn parse_call(&mut self, name: String) -> Result<Node, ExprError> {
        // Consume '('
        let lparen = self.next_tok();
        let call_pos = lparen.as_ref().map(|t| t.pos).unwrap_or(0);
        self.bump_nodes()?;

        let mut args = Vec::new();
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
            loop {
                let Some(arg_tok) = self.next_tok() else {
                    return Err(ExprError::UnexpectedToken {
                        pos: call_pos,
                        expected: "argument or ')'",
                        found: "end of input".to_string(),
                    });
                };
                match arg_tok.kind {
                    TokenKind::Str(s) => args.push(s),
                    other => {
                        return Err(ExprError::InvalidArg {
                            func: name,
                            details: format!("expected string literal, found {}", other.describe()),
                        });
                    }
                }
                match self.peek().map(|t| &t.kind) {
                    Some(TokenKind::Comma) => {
                        self.next_tok();
                    }
                    Some(TokenKind::RParen) => break,
                    Some(other) => {
                        let pos = self.peek().map(|t| t.pos).unwrap_or(call_pos);
                        return Err(ExprError::UnexpectedToken {
                            pos,
                            expected: "',' or ')'",
                            found: other.describe(),
                        });
                    }
                    None => {
                        return Err(ExprError::UnexpectedToken {
                            pos: call_pos,
                            expected: "')'",
                            found: "end of input".to_string(),
                        });
                    }
                }
            }
        }
        // Consume ')'
        self.next_tok();

        let take_single_arg = |func: &str, mut a: Vec<String>| -> Result<String, ExprError> {
            if a.len() != 1 {
                return Err(ExprError::WrongArgCount {
                    func: func.to_string(),
                    expected: 1,
                    found: a.len(),
                });
            }
            Ok(a.remove(0))
        };

        match name.as_str() {
            "suffix" => {
                let arg = take_single_arg("suffix", args)?;
                let cleaned = arg.trim_matches('.').to_ascii_lowercase();
                if cleaned.is_empty() {
                    return Err(ExprError::InvalidArg {
                        func: name,
                        details: "suffix must not be empty".to_string(),
                    });
                }
                Ok(Node::Suffix(cleaned))
            }
            "prefix" => {
                let arg = take_single_arg("prefix", args)?;
                Ok(Node::Prefix(arg.to_ascii_lowercase()))
            }
            "contains" => {
                let arg = take_single_arg("contains", args)?;
                Ok(Node::Contains(arg.to_ascii_lowercase()))
            }
            "glob" | "match" => {
                let arg = take_single_arg(&name, args)?;
                Ok(Node::Glob(arg))
            }
            "cidr" | "dst_cidr" => {
                let arg = take_single_arg(&name, args)?;
                let net = arg.parse::<IpNet>().map_err(|e| ExprError::InvalidArg {
                    func: name,
                    details: format!("invalid CIDR '{arg}': {e}"),
                })?;
                Ok(Node::DstCidr(canonicalize_net(net)))
            }
            "device_cidr" => {
                let arg = take_single_arg(&name, args)?;
                let net = arg.parse::<IpNet>().map_err(|e| ExprError::InvalidArg {
                    func: name,
                    details: format!("invalid CIDR '{arg}': {e}"),
                })?;
                Ok(Node::DeviceCidr(canonicalize_net(net)))
            }
            "up" => {
                let arg = take_single_arg("up", args)?;
                if arg.is_empty() {
                    return Err(ExprError::InvalidArg {
                        func: name,
                        details: "exit name must not be empty".to_string(),
                    });
                }
                Ok(Node::Up(arg))
            }
            "rtt" => {
                let arg = take_single_arg("rtt", args)?;
                if arg.is_empty() {
                    return Err(ExprError::InvalidArg {
                        func: name,
                        details: "exit name must not be empty".to_string(),
                    });
                }
                Ok(Node::Rtt(arg))
            }
            _ => Err(ExprError::UnknownFunction { name }),
        }
    }
}

fn ensure_bool(node: &Node, op: &'static str) -> Result<(), ExprError> {
    if node.expr_type() == ExprType::Bool {
        Ok(())
    } else {
        Err(ExprError::TypeError {
            op,
            details: format!("expected bool operand, got {:?}", node.expr_type()),
        })
    }
}

fn coerce_and_check_cmp(op: CmpOp, lhs: Node, rhs: Node) -> Result<(Node, Node), ExprError> {
    let lt = lhs.expr_type();
    let rt = rhs.expr_type();

    // Coerce IP string literal when compared against an IP field (`device` / `dst_ip`).
    if lt == ExprType::Ip && rt == ExprType::Str {
        if op.is_ordering() {
            return Err(ExprError::TypeError {
                op: op.as_str(),
                details: "IP addresses only support '==' and '!='".to_string(),
            });
        }
        if let Node::StrLit(s) = rhs {
            let ip = s.parse::<IpAddr>().map_err(|e| ExprError::InvalidLiteral {
                details: format!("invalid IP address '{s}': {e}"),
            })?;
            return Ok((lhs, Node::IpLit(ip)));
        }
    }
    if lt == ExprType::Str && rt == ExprType::Ip {
        if op.is_ordering() {
            return Err(ExprError::TypeError {
                op: op.as_str(),
                details: "IP addresses only support '==' and '!='".to_string(),
            });
        }
        if let Node::StrLit(s) = lhs {
            let ip = s.parse::<IpAddr>().map_err(|e| ExprError::InvalidLiteral {
                details: format!("invalid IP address '{s}': {e}"),
            })?;
            return Ok((Node::IpLit(ip), rhs));
        }
    }

    // Coerce protocol string literal (e.g., `proto == 'tcp'`) to protocol number.
    if lt == ExprType::Proto && rt == ExprType::Str {
        if op.is_ordering() {
            return Err(ExprError::TypeError {
                op: op.as_str(),
                details: "protocol name comparisons only support '==' and '!='".to_string(),
            });
        }
        if let Node::StrLit(s) = rhs {
            let num = parse_proto_name(&s).ok_or_else(|| ExprError::InvalidLiteral {
                details: format!("unknown protocol '{s}'"),
            })?;
            return Ok((lhs, Node::IntLit(i64::from(num))));
        }
    }
    if lt == ExprType::Str && rt == ExprType::Proto {
        if op.is_ordering() {
            return Err(ExprError::TypeError {
                op: op.as_str(),
                details: "protocol name comparisons only support '==' and '!='".to_string(),
            });
        }
        if let Node::StrLit(s) = lhs {
            let num = parse_proto_name(&s).ok_or_else(|| ExprError::InvalidLiteral {
                details: format!("unknown protocol '{s}'"),
            })?;
            return Ok((Node::IntLit(i64::from(num)), rhs));
        }
    }

    let is_numeric = |t: ExprType| matches!(t, ExprType::Int | ExprType::OptInt | ExprType::Proto);
    let is_string = |t: ExprType| matches!(t, ExprType::Str | ExprType::OptStr);

    if is_numeric(lt) && is_numeric(rt) {
        return Ok((lhs, rhs));
    }

    if !op.is_ordering()
        && ((is_string(lt) && is_string(rt))
            || (lt == ExprType::Bool && rt == ExprType::Bool)
            || (lt == ExprType::Ip && rt == ExprType::Ip))
    {
        return Ok((lhs, rhs));
    }

    Err(ExprError::TypeError {
        op: op.as_str(),
        details: format!("incompatible operand types {lt:?} and {rt:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    struct MockHealth {
        up: HashMap<String, bool>,
        rtt: HashMap<String, u32>,
    }

    impl MockHealth {
        fn new() -> Self {
            let mut up = HashMap::new();
            up.insert("home-isp".to_string(), true);
            up.insert("tokyo".to_string(), true);
            up.insert("osaka".to_string(), false);

            let mut rtt = HashMap::new();
            rtt.insert("home-isp".to_string(), 15);
            rtt.insert("tokyo".to_string(), 42);
            Self { up, rtt }
        }
    }

    impl ExitHealthView for MockHealth {
        fn is_up(&self, name: &str) -> bool {
            self.up.get(name).copied().unwrap_or(false)
        }

        fn rtt_ms(&self, name: &str) -> Option<u32> {
            self.rtt.get(name).copied()
        }
    }

    fn base_ctx<'a>(health: &'a dyn ExitHealthView) -> EvalContext<'a> {
        EvalContext {
            host: Some("api.openai.com"),
            device: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192)),
            port: 443,
            proto: 6,
            hour: 21,
            is_cn: false,
            exit_health: health,
        }
    }

    #[test]
    fn expr_evaluates_boolean_comparisons_helpers_and_health_probes() {
        let health = MockHealth::new();
        let ctx = base_ctx(&health);

        let e1 = Expr::parse("suffix('openai.com') and hour >= 19").unwrap();
        assert!(e1.eval(&ctx));

        // Suffix must not match partial label ("notopenai.com")
        let mut fake_suffix = base_ctx(&health);
        fake_suffix.host = Some("notopenai.com");
        assert!(!e1.eval(&fake_suffix));

        let mut morning = base_ctx(&health);
        morning.hour = 10;
        assert!(!e1.eval(&morning));

        let e2 = Expr::parse("device == '192.168.1.60' and not cn").unwrap();
        assert!(e2.eval(&ctx));

        let mut cn_ctx = base_ctx(&health);
        cn_ctx.is_cn = true;
        assert!(!e2.eval(&cn_ctx));

        let e3 = Expr::parse("up('home-isp') and rtt('tokyo') < 80").unwrap();
        assert!(e3.eval(&ctx));

        let e3_down = Expr::parse("up('osaka') or rtt('osaka') < 80").unwrap();
        assert!(!e3_down.eval(&ctx));

        let e4 = Expr::parse("glob('ads*.example.com')").unwrap();
        assert!(!e4.eval(&ctx));
        let mut ads_ctx = base_ctx(&health);
        ads_ctx.host = Some("ads-tracker.example.com");
        assert!(e4.eval(&ads_ctx));

        let e5 = Expr::parse(
            "prefix('api.') and contains('openai') and proto == 'tcp' and port == 443",
        )
        .unwrap();
        assert!(e5.eval(&ctx));

        let e6 = Expr::parse("device_cidr('192.168.1.0/24') and cidr('104.18.0.0/16')").unwrap();
        assert!(e6.eval(&ctx));
    }

    #[test]
    fn expr_rejects_excessive_depth_node_count_and_catastrophic_glob_is_linear() {
        // Depth 17 > MAX_EXPR_DEPTH (16) must fail cleanly.
        let deep = format!(
            "{}true{}",
            "(".repeat(MAX_EXPR_DEPTH + 1),
            ")".repeat(MAX_EXPR_DEPTH + 1)
        );
        assert!(matches!(
            Expr::parse(&deep),
            Err(ExprError::MaxDepthExceeded {
                max: MAX_EXPR_DEPTH
            })
        ));

        // Chained `not` exceeding MAX_EXPR_DEPTH must also fail cleanly.
        let deep_not = format!("{}true", "not ".repeat(MAX_EXPR_DEPTH + 1));
        assert!(matches!(
            Expr::parse(&deep_not),
            Err(ExprError::MaxDepthExceeded {
                max: MAX_EXPR_DEPTH
            })
        ));

        // Depth 16 == MAX_EXPR_DEPTH must succeed.
        let exact = format!(
            "{}true{}",
            "(".repeat(MAX_EXPR_DEPTH),
            ")".repeat(MAX_EXPR_DEPTH)
        );
        assert!(Expr::parse(&exact).is_ok());

        // > MAX_EXPR_NODES (128) must fail cleanly.
        let many_terms = std::iter::repeat_n("cn", MAX_EXPR_NODES + 5)
            .collect::<Vec<_>>()
            .join(" or ");
        assert!(matches!(
            Expr::parse(&many_terms),
            Err(ExprError::MaxNodesExceeded {
                max: MAX_EXPR_NODES
            })
        ));

        // Catastrophic-backtracking pattern must finish instantaneously.
        let pattern = "*a*a*a*a*a*a*a*a*a*a*b";
        let input = format!("{}c", "a".repeat(2000));
        let start = Instant::now();
        assert!(!glob_match(pattern, &input));
        assert!(
            start.elapsed().as_millis() < 100,
            "glob_match took {:?}, expected linear-time execution",
            start.elapsed()
        );
    }

    #[test]
    fn expr_rejects_non_bool_root_and_invalid_literals() {
        assert!(matches!(Expr::parse("port"), Err(ExprError::TypeError { .. })));
        assert!(matches!(
            Expr::parse("device == 'not-an-ip'"),
            Err(ExprError::InvalidLiteral { .. })
        ));
        assert!(matches!(
            Expr::parse("host < 'b'"),
            Err(ExprError::TypeError { .. })
        ));
        assert!(matches!(Expr::parse(""), Err(ExprError::Empty)));
    }
}
