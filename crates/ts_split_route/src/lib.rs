#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Clean-room multi-exit split-routing policy schema, pure-Rust expression
//! evaluator, and inline `@assert` verifier.

pub mod expr;
pub mod policy;

pub use expr::{
    EvalContext, ExitHealthView, Expr, ExprError, MAX_EXPR_DEPTH, MAX_EXPR_NODES, glob_match,
};
pub use policy::{
    AssertFailure, GroupConfig, GroupMember, GroupStrategy, MatchOutcome, PolicyAssert,
    PolicyError, PolicyRule, SplitPolicy, TargetAction, strip_jsonc_comments,
};
