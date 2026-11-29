//! Shared types for the legacy request-middleware runtimes (VBScript, CFML, ABAP, Perl).

/// The request a middleware script sees.
#[derive(Debug, Clone, Copy)]
pub struct MiddlewareRequest<'a> {
    pub verb: &'a str,
    pub path: &'a str,
    pub user_agent: &'a str,
    pub body: &'a str,
}

/// Successful run. A policy rejection is still a successful run: `rejected` is set.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MiddlewareOutcome {
    pub headers: Vec<(String, String)>,
    pub trace: Vec<String>,
    /// (catalog code, message), e.g. ("E-4710", "...")
    pub rejected: Option<(&'static str, String)>,
    pub rewritten_path: Option<String>,
    pub steps: u32,
}

/// Script fault: syntax error, undeclared variable, step budget, refused header, ...
#[derive(Debug, Clone, PartialEq)]
pub struct MiddlewareError {
    pub code: &'static str,
    pub message: String,
    pub line: Option<usize>,
}

pub type MiddlewareResult = Result<MiddlewareOutcome, MiddlewareError>;
