//! Operation types and typed GraphQL traits.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{GraphqlError, GraphqlLimitExceeded};

/// Default maximum GraphQL query text size in bytes.
pub const DEFAULT_MAX_QUERY_BYTES: usize = 64 * 1024;
/// Default maximum GraphQL selection-set depth.
pub const DEFAULT_MAX_QUERY_DEPTH: usize = 10;
/// Default maximum alias count in a single GraphQL request.
pub const DEFAULT_MAX_QUERY_ALIASES: usize = 50;
/// Default maximum root field count in a single GraphQL operation.
pub const DEFAULT_MAX_QUERY_ROOT_FIELDS: usize = 50;

/// Default GraphQL query limits used by clients and subscriptions.
pub const DEFAULT_GRAPHQL_QUERY_LIMITS: GraphqlQueryLimits = GraphqlQueryLimits {
    max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
    max_depth: DEFAULT_MAX_QUERY_DEPTH,
    max_aliases: DEFAULT_MAX_QUERY_ALIASES,
    max_root_fields: DEFAULT_MAX_QUERY_ROOT_FIELDS,
    introspection: GraphqlIntrospectionPolicy::Allow,
};

/// Schema introspection handling for GraphQL query validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphqlIntrospectionPolicy {
    /// Permit `__schema` and `__type` fields.
    Allow,
    /// Reject `__schema` and `__type` fields before dispatch.
    Deny,
}

/// Resource guardrails applied before GraphQL requests reach transport or resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphqlQueryLimits {
    /// Maximum query text size in bytes.
    pub max_query_bytes: usize,
    /// Maximum selection-set nesting depth.
    pub max_depth: usize,
    /// Maximum number of aliases in a request.
    pub max_aliases: usize,
    /// Maximum number of root fields in a request.
    pub max_root_fields: usize,
    /// Schema introspection policy enforced before request dispatch.
    pub introspection: GraphqlIntrospectionPolicy,
}

impl GraphqlQueryLimits {
    /// Construct explicit query limits.
    #[must_use]
    pub const fn new(
        max_query_bytes: usize,
        max_depth: usize,
        max_aliases: usize,
        max_root_fields: usize,
    ) -> Self {
        Self {
            max_query_bytes,
            max_depth,
            max_aliases,
            max_root_fields,
            introspection: GraphqlIntrospectionPolicy::Allow,
        }
    }

    /// Override schema introspection handling.
    #[must_use]
    pub const fn with_introspection_policy(
        mut self,
        introspection: GraphqlIntrospectionPolicy,
    ) -> Self {
        self.introspection = introspection;
        self
    }

    /// Validate a query against this limit set.
    pub fn validate(self, query: &str) -> Result<(), GraphqlLimitExceeded> {
        validate_query_limits(query, self)
    }
}

impl Default for GraphqlQueryLimits {
    fn default() -> Self {
        DEFAULT_GRAPHQL_QUERY_LIMITS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GraphqlToken<'a> {
    Name(&'a str),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    At,
    Ellipsis,
}

fn validate_query_limits(
    query: &str,
    limits: GraphqlQueryLimits,
) -> Result<(), GraphqlLimitExceeded> {
    if query.len() > limits.max_query_bytes {
        return Err(GraphqlLimitExceeded::QueryTooLarge {
            actual_bytes: query.len(),
            max_bytes: limits.max_query_bytes,
        });
    }

    let selections = QuerySelections::parse(tokenize_query(query), limits.introspection)?;
    selections.validate(limits)
}

#[derive(Clone, Copy)]
enum QuerySelection<'a> {
    Field { aliased: bool, child: Option<usize> },
    Inline(usize),
    Fragment(&'a str),
}

/// Selection sets live in an arena so parsing, validation and destruction use
/// no call-stack recursion, even for a hostile deeply nested document.
struct QuerySelections<'a> {
    sets: Vec<Vec<QuerySelection<'a>>>,
    operations: Vec<usize>,
    fragments: BTreeMap<&'a str, usize>,
}

/// Parse only the executable structure needed for resource bounds. Schema,
/// argument and directive semantics remain the GraphQL server's responsibility.
struct SelectionParser<'a> {
    tokens: Vec<GraphqlToken<'a>>,
    position: usize,
    document: QuerySelections<'a>,
    introspection: GraphqlIntrospectionPolicy,
}

fn invalid_query_structure(reason: &str) -> GraphqlLimitExceeded {
    GraphqlLimitExceeded::InvalidDocument {
        reason: reason.to_owned(),
    }
}

impl<'a> SelectionParser<'a> {
    fn peek(&self) -> Option<GraphqlToken<'a>> {
        self.tokens.get(self.position).copied()
    }

    fn name(&mut self) -> Result<&'a str, GraphqlLimitExceeded> {
        if let Some(GraphqlToken::Name(name)) = self.peek() {
            self.position += 1;
            Ok(name)
        } else {
            Err(invalid_query_structure("expected a GraphQL name"))
        }
    }

    fn arguments(&mut self) -> Result<(), GraphqlLimitExceeded> {
        if self.peek() != Some(GraphqlToken::LParen) {
            return Ok(());
        }
        let mut delimiters = vec![GraphqlToken::RParen];
        self.position += 1;
        while let Some(token) = self.peek() {
            self.position += 1;
            match token {
                GraphqlToken::LParen => delimiters.push(GraphqlToken::RParen),
                GraphqlToken::LBracket => delimiters.push(GraphqlToken::RBracket),
                GraphqlToken::LBrace => delimiters.push(GraphqlToken::RBrace),
                GraphqlToken::RParen | GraphqlToken::RBracket | GraphqlToken::RBrace => {
                    if delimiters.pop() != Some(token) {
                        return Err(invalid_query_structure("unbalanced argument delimiters"));
                    }
                    if delimiters.is_empty() {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err(invalid_query_structure("unterminated argument region"))
    }

    fn directives(&mut self) -> Result<(), GraphqlLimitExceeded> {
        while self.peek() == Some(GraphqlToken::At) {
            self.position += 1;
            self.name()?;
            self.arguments()?;
        }
        Ok(())
    }

    fn start_set(&mut self) -> Result<usize, GraphqlLimitExceeded> {
        if self.peek() != Some(GraphqlToken::LBrace) {
            return Err(invalid_query_structure("expected a selection set"));
        }
        self.position += 1;
        let id = self.document.sets.len();
        self.document.sets.push(Vec::new());
        Ok(id)
    }

    fn selection_set(&mut self) -> Result<usize, GraphqlLimitExceeded> {
        let root = self.start_set()?;
        let mut stack = vec![root];
        while let Some(&current) = stack.last() {
            match self.peek() {
                Some(GraphqlToken::RBrace) => {
                    if self.document.sets[current].is_empty() {
                        return Err(invalid_query_structure("empty selection set"));
                    }
                    self.position += 1;
                    stack.pop();
                }
                Some(GraphqlToken::Name(_)) => {
                    let first = self.name()?;
                    let aliased = self.peek() == Some(GraphqlToken::Colon);
                    let field = if aliased {
                        self.position += 1;
                        self.name()?
                    } else {
                        first
                    };
                    validate_introspection_field(field, self.introspection)?;
                    self.arguments()?;
                    self.directives()?;
                    let child = if self.peek() == Some(GraphqlToken::LBrace) {
                        let id = self.start_set()?;
                        stack.push(id);
                        Some(id)
                    } else {
                        None
                    };
                    self.document.sets[current].push(QuerySelection::Field { aliased, child });
                }
                Some(GraphqlToken::Ellipsis) => {
                    self.position += 1;
                    match self.peek() {
                        Some(GraphqlToken::Name("on")) => {
                            self.position += 1;
                            self.name()?;
                        }
                        Some(GraphqlToken::Name(_)) => {
                            let fragment = self.name()?;
                            self.directives()?;
                            self.document.sets[current].push(QuerySelection::Fragment(fragment));
                            continue;
                        }
                        _ => {}
                    }
                    self.directives()?;
                    let child = self.start_set()?;
                    self.document.sets[current].push(QuerySelection::Inline(child));
                    stack.push(child);
                }
                _ => {
                    return Err(invalid_query_structure(
                        "incomplete or invalid selection set",
                    ));
                }
            }
        }
        Ok(root)
    }
}

#[derive(Clone, Copy, Default)]
struct SelectionCost {
    depth: u128,
    aliases: u128,
    roots: u128,
}

impl<'a> QuerySelections<'a> {
    fn parse(
        tokens: Vec<GraphqlToken<'a>>,
        introspection: GraphqlIntrospectionPolicy,
    ) -> Result<Self, GraphqlLimitExceeded> {
        let mut parser = SelectionParser {
            tokens,
            position: 0,
            document: Self {
                sets: Vec::new(),
                operations: Vec::new(),
                fragments: BTreeMap::new(),
            },
            introspection,
        };
        while let Some(token) = parser.peek() {
            let fragment = match token {
                GraphqlToken::Name("fragment") => {
                    parser.position += 1;
                    let name = parser.name()?;
                    if name == "on" || parser.name()? != "on" {
                        return Err(invalid_query_structure("invalid fragment definition"));
                    }
                    parser.name()?;
                    Some(name)
                }
                GraphqlToken::Name("query" | "mutation" | "subscription") => {
                    parser.position += 1;
                    if matches!(parser.peek(), Some(GraphqlToken::Name(_))) {
                        parser.name()?;
                    }
                    parser.arguments()?;
                    None
                }
                GraphqlToken::LBrace => None,
                _ => return Err(invalid_query_structure("invalid operation definition")),
            };
            parser.directives()?;
            let root = parser.selection_set()?;
            if let Some(name) = fragment {
                if parser.document.fragments.insert(name, root).is_some() {
                    return Err(invalid_query_structure("duplicate fragment definition"));
                }
            } else {
                parser.document.operations.push(root);
            }
        }
        if parser.document.operations.is_empty() {
            return Err(invalid_query_structure("missing operation definition"));
        }
        Ok(parser.document)
    }

    fn dependency(
        &self,
        selection: QuerySelection<'a>,
    ) -> Result<Option<usize>, GraphqlLimitExceeded> {
        match selection {
            QuerySelection::Field { child, .. } => Ok(child),
            QuerySelection::Inline(id) => Ok(Some(id)),
            QuerySelection::Fragment(name) => self
                .fragments
                .get(name)
                .copied()
                .map(Some)
                .ok_or_else(|| invalid_query_structure("undefined fragment spread")),
        }
    }

    fn validate(&self, limits: GraphqlQueryLimits) -> Result<(), GraphqlLimitExceeded> {
        let mut colors = vec![0_u8; self.sets.len()];
        let mut costs = vec![SelectionCost::default(); self.sets.len()];
        // One beyond the configured usize limit must remain representable, even
        // when the configured limit is usize::MAX. No fragment is expanded.
        let depth_cap = limits.max_depth as u128 + 1;
        let alias_cap = limits.max_aliases as u128 + 1;
        let root_cap = limits.max_root_fields as u128 + 1;
        // Visit every definition, including unused fragments, so unresolved or
        // cyclic spreads cannot hide outside the selected operation.
        for start in 0..self.sets.len() {
            if colors[start] != 0 {
                continue;
            }
            colors[start] = 1;
            let mut stack = vec![(start, 0_usize)];
            while let Some((id, next)) = stack.last_mut() {
                if let Some(&selection) = self.sets[*id].get(*next) {
                    *next += 1;
                    if let Some(child) = self.dependency(selection)? {
                        match colors[child] {
                            0 => {
                                colors[child] = 1;
                                stack.push((child, 0));
                            }
                            1 => return Err(invalid_query_structure("cyclic fragment spread")),
                            _ => {}
                        }
                    }
                    continue;
                }
                let mut cost = SelectionCost::default();
                for &selection in &self.sets[*id] {
                    let inherited = self
                        .dependency(selection)?
                        .map_or_else(SelectionCost::default, |child| costs[child]);
                    let item = match selection {
                        QuerySelection::Field { aliased, .. } => SelectionCost {
                            depth: (inherited.depth + 1).min(depth_cap),
                            aliases: (inherited.aliases + u128::from(aliased)).min(alias_cap),
                            roots: 1,
                        },
                        QuerySelection::Inline(_) | QuerySelection::Fragment(_) => inherited,
                    };
                    cost.depth = cost.depth.max(item.depth);
                    cost.aliases = (cost.aliases + item.aliases).min(alias_cap);
                    cost.roots = (cost.roots + item.roots).min(root_cap);
                }
                costs[*id] = cost;
                colors[*id] = 2;
                stack.pop();
            }
        }
        // Alternative operations are never summed together, but each must fit.
        // Repeated spreads are charged at each use as a conservative upper bound.
        for &operation in &self.operations {
            let cost = costs[operation];
            if cost.depth > limits.max_depth as u128 {
                return Err(GraphqlLimitExceeded::DepthExceeded {
                    actual_depth: usize::try_from(cost.depth).unwrap_or(usize::MAX),
                    max_depth: limits.max_depth,
                });
            }
            if cost.aliases > limits.max_aliases as u128 {
                return Err(GraphqlLimitExceeded::AliasLimitExceeded {
                    actual_aliases: usize::try_from(cost.aliases).unwrap_or(usize::MAX),
                    max_aliases: limits.max_aliases,
                });
            }
            if cost.roots > limits.max_root_fields as u128 {
                return Err(GraphqlLimitExceeded::RootFieldLimitExceeded {
                    actual_root_fields: usize::try_from(cost.roots).unwrap_or(usize::MAX),
                    max_root_fields: limits.max_root_fields,
                });
            }
        }
        Ok(())
    }
}

fn validate_introspection_field(
    name: &str,
    introspection: GraphqlIntrospectionPolicy,
) -> Result<(), GraphqlLimitExceeded> {
    if introspection == GraphqlIntrospectionPolicy::Deny && matches!(name, "__schema" | "__type") {
        return Err(GraphqlLimitExceeded::IntrospectionDisabled {
            field_name: name.to_string(),
        });
    }
    Ok(())
}

fn tokenize_query(query: &str) -> Vec<GraphqlToken<'_>> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;

    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                tokens.push(GraphqlToken::LBrace);
                index += 1;
            }
            b'}' => {
                tokens.push(GraphqlToken::RBrace);
                index += 1;
            }
            b'(' => {
                tokens.push(GraphqlToken::LParen);
                index += 1;
            }
            b')' => {
                tokens.push(GraphqlToken::RParen);
                index += 1;
            }
            b'[' => {
                tokens.push(GraphqlToken::LBracket);
                index += 1;
            }
            b']' => {
                tokens.push(GraphqlToken::RBracket);
                index += 1;
            }
            b':' => {
                tokens.push(GraphqlToken::Colon);
                index += 1;
            }
            b'@' => {
                tokens.push(GraphqlToken::At);
                index += 1;
            }
            b'.' if bytes.get(index..index + 3) == Some(b"...") => {
                tokens.push(GraphqlToken::Ellipsis);
                index += 3;
            }
            b'#' => {
                index = skip_comment(bytes, index);
            }
            b'"' if bytes.get(index..index + 3) == Some(b"\"\"\"") => {
                index = skip_block_string(bytes, index + 3);
            }
            b'"' => {
                index = skip_string(bytes, index + 1);
            }
            byte if is_name_start(byte) => {
                let start = index;
                index += 1;
                while index < bytes.len() && is_name_continue(bytes[index]) {
                    index += 1;
                }
                tokens.push(GraphqlToken::Name(&query[start..index]));
            }
            _ => {
                index += 1;
            }
        }
    }

    tokens
}

const fn skip_comment(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index] != b'\n' && bytes[index] != b'\r' {
        index += 1;
    }
    index
}

/// Skip to the end of a block string, honouring the one escape the GraphQL
/// spec defines inside one: `\"""` is an escaped triple-quote, not a
/// terminator.
///
/// Treating `\"""` as a terminator desynchronised the tokenizer from the
/// document a real GraphQL server parses: the string closed early, the *real*
/// closing `"""` then opened a second block string with no terminator, and
/// this function swallowed the entire remainder of the query. Every guard
/// downstream — `max_depth`, `max_aliases`, `max_root_fields`, and the
/// `GraphqlIntrospectionPolicy::Deny` security policy — then saw an empty
/// token stream and passed a query the server would happily execute. A single
/// argument value of `"""a\"""b"""` was enough to disable all of them.
fn skip_block_string(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        if bytes.get(index..index + 4) == Some(br#"\""""#) {
            index += 4;
            continue;
        }
        if bytes.get(index..index + 3) == Some(b"\"\"\"") {
            return index + 3;
        }
        index += 1;
    }
    bytes.len()
}

const fn skip_string(bytes: &[u8], mut index: usize) -> usize {
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return index + 1;
        }
        index += 1;
    }
    index
}

const fn is_name_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

const fn is_name_continue(byte: u8) -> bool {
    is_name_start(byte) || byte.is_ascii_digit()
}

/// Infer replay safety from the selected definition. Names inside fields,
/// fragments, directives and variable defaults are not operations.
fn selected_operation_is_replay_safe(document: &str, operation_name: &str) -> bool {
    let mut tokens = tokenize_query(document).into_iter().peekable();
    let mut selected = None;
    let mut definition_start = true;
    let mut braces = 0_usize;
    let mut parens = 0_usize;
    while let Some(token) = tokens.next() {
        if definition_start {
            let safe = match token {
                GraphqlToken::Name("query" | "subscription") | GraphqlToken::LBrace => Some(true),
                GraphqlToken::Name("mutation") => Some(false),
                GraphqlToken::Name("fragment") => None,
                _ => return false,
            };
            let name = match (token, tokens.peek()) {
                (GraphqlToken::Name(_), Some(GraphqlToken::Name(name))) => *name,
                _ => "",
            };
            if safe.is_some() && name == operation_name {
                if selected.is_some() {
                    return false;
                }
                selected = safe;
            }
            definition_start = false;
        }
        match token {
            GraphqlToken::LParen => parens += 1,
            GraphqlToken::RParen if parens > 0 => parens -= 1,
            GraphqlToken::RParen => return false,
            GraphqlToken::LBrace if parens == 0 => braces += 1,
            GraphqlToken::RBrace if parens == 0 => {
                let Some(depth) = braces.checked_sub(1) else {
                    return false;
                };
                braces = depth;
                definition_start = braces == 0;
            }
            _ => {}
        }
    }
    definition_start && selected == Some(true)
}

/// GraphQL query wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GraphqlQuery {
    query: String,
}

impl GraphqlQuery {
    /// Create a new query from a string.
    #[must_use]
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
        }
    }

    /// Create a new query from a static string.
    #[must_use]
    pub fn from_static(query: &'static str) -> Self {
        Self::new(query)
    }

    /// Return the query text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.query
    }
}

/// Typed GraphQL operation definition.
///
/// Implement this trait for each query/mutation/subscription.
pub trait GraphqlOperation {
    /// Variables type.
    type Variables: Serialize + Send + Sync;
    /// Response data type.
    type ResponseData: Serialize + for<'de> Deserialize<'de> + Send + Sync;

    /// GraphQL query text.
    const QUERY: &'static str;
    /// Operation name (used for observability and routing).
    const OPERATION_NAME: &'static str;

    /// Optional JSON Schema for variables.
    fn variables_schema() -> Option<&'static str> {
        None
    }

    /// Optional JSON Schema for response data.
    fn response_schema() -> Option<&'static str> {
        None
    }

    /// Whether an identical dispatch may be coalesced or replayed. Queries and
    /// subscriptions default to replay-safe. A mutation must explicitly opt in
    /// when its provider contract guarantees idempotency.
    fn is_idempotent() -> bool {
        selected_operation_is_replay_safe(Self::QUERY, Self::OPERATION_NAME)
    }
}

/// GraphQL request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphqlRequest<V> {
    /// Query text.
    pub query: GraphqlQuery,
    /// Variables.
    pub variables: V,
    /// Optional operation name.
    #[serde(rename = "operationName", skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
}

impl<V> GraphqlRequest<V> {
    /// Create a new request.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(query: GraphqlQuery, variables: V) -> Self {
        Self {
            query,
            variables,
            operation_name: None,
        }
    }

    /// Attach an operation name.
    #[must_use]
    pub fn with_operation_name(mut self, name: impl Into<String>) -> Self {
        self.operation_name = Some(name.into());
        self
    }
}

/// GraphQL batch item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphqlBatchItem<V> {
    /// Query text.
    pub query: GraphqlQuery,
    /// Variables payload.
    pub variables: V,
    /// Optional operation name.
    #[serde(rename = "operationName", skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
}

impl<V> GraphqlBatchItem<V> {
    /// Create a batch item.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(query: GraphqlQuery, variables: V) -> Self {
        Self {
            query,
            variables,
            operation_name: None,
        }
    }

    /// Attach an operation name.
    #[must_use]
    pub fn with_operation_name(mut self, name: impl Into<String>) -> Self {
        self.operation_name = Some(name.into());
        self
    }
}

/// GraphQL response container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct GraphqlResponse<T> {
    /// Response data.
    #[serde(default)]
    pub data: Option<T>,
    /// GraphQL errors.
    #[serde(default)]
    pub errors: Vec<GraphqlError>,
    /// Extensions payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<serde_json::Value>,
}

impl<T> GraphqlResponse<T> {
    /// Returns `true` if no GraphQL errors were returned.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- GraphqlQuery ----

    #[test]
    fn query_new_and_as_str() {
        let q = GraphqlQuery::new("{ users { id } }");
        assert_eq!(q.as_str(), "{ users { id } }");
    }

    #[test]
    fn query_from_static() {
        let q = GraphqlQuery::from_static("query Foo { bar }");
        assert_eq!(q.as_str(), "query Foo { bar }");
    }

    #[test]
    fn query_serde_roundtrip() {
        let q = GraphqlQuery::new("{ ping }");
        let json = serde_json::to_string(&q).unwrap();
        assert_eq!(json, "\"{ ping }\"");
        let back: GraphqlQuery = serde_json::from_str(&json).unwrap();
        assert_eq!(q, back);
    }

    #[test]
    fn query_clone_eq() {
        let q = GraphqlQuery::new("{ x }");
        let q2 = q.clone();
        assert_eq!(q, q2);
    }

    #[test]
    fn query_limits_accept_default_query() {
        GraphqlQueryLimits::default()
            .validate("query Viewer { viewer { id } }")
            .unwrap();
    }

    #[test]
    fn query_limits_allow_introspection_by_default() {
        assert!(
            GraphqlQueryLimits::default()
                .validate("query Introspection { __schema { types { name } } }")
                .is_ok()
        );
    }

    #[test]
    fn query_limits_reject_disabled_direct_introspection() {
        let result = GraphqlQueryLimits::default()
            .with_introspection_policy(GraphqlIntrospectionPolicy::Deny)
            .validate("query Introspection { __schema { types { name } } }");
        assert_eq!(
            result,
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__schema".to_string(),
            })
        );
    }

    /// An escaped triple-quote inside a block string used to desynchronise the
    /// tokenizer from the document a real GraphQL server parses: the string
    /// closed early, the real closing `"""` opened an unterminated one, and
    /// `skip_block_string` swallowed the whole remainder of the query. Every
    /// guard then ran against an empty token stream and passed.
    #[test]
    fn query_limits_see_through_escaped_triple_quote_in_block_string() {
        let limits = GraphqlQueryLimits::default()
            .with_introspection_policy(GraphqlIntrospectionPolicy::Deny);

        // Control: an ordinary block string does not hide the introspection.
        assert_eq!(
            limits.validate(r#"query { f(note: """ab""") { __schema { types { name } } } }"#),
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__schema".to_string(),
            })
        );

        // The escaped `\"""` must be consumed as string content, not as the
        // terminator, so the introspection after it is still seen.
        assert_eq!(
            limits.validate(r#"query { f(note: """a\"""b""") { __schema { types { name } } } }"#),
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__schema".to_string(),
            })
        );

        // The depth guard must survive the same trick.
        let depth_limits = GraphqlQueryLimits::new(4096, 2, 64, 64);
        assert!(matches!(
            depth_limits
                .validate(r#"query { f(note: """a\"""b""") { p { q { r { s { t } } } } } }"#),
            Err(GraphqlLimitExceeded::DepthExceeded { .. })
        ));

        // A trailing backslash must not run the scan past the end of input;
        // an incomplete selection document cannot be safely bounded.
        assert!(matches!(
            GraphqlQueryLimits::default().validate(r#"query { f(note: """unterminated\"#),
            Err(GraphqlLimitExceeded::InvalidDocument { .. })
        ));
    }

    #[test]
    fn query_limits_reject_disabled_aliased_introspection() {
        let result = GraphqlQueryLimits::default()
            .with_introspection_policy(GraphqlIntrospectionPolicy::Deny)
            .validate("query Introspection { schemaAlias: __schema { types { name } } }");
        assert_eq!(
            result,
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__schema".to_string(),
            })
        );
    }

    #[test]
    fn query_limits_reject_disabled_nested_type_introspection() {
        let result = GraphqlQueryLimits::default()
            .with_introspection_policy(GraphqlIntrospectionPolicy::Deny)
            .validate("query Introspection { viewer { __type(name: \"User\") { name } } }");
        assert_eq!(
            result,
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__type".to_string(),
            })
        );
    }

    #[test]
    fn query_limits_reject_depth_over_limit() {
        let err = GraphqlQueryLimits::new(1024, 2, 50, 50)
            .validate("query Deep { a { b { c } } }")
            .unwrap_err();
        assert_eq!(
            err,
            GraphqlLimitExceeded::DepthExceeded {
                actual_depth: 3,
                max_depth: 2,
            }
        );
    }

    #[test]
    fn query_limits_reject_alias_bomb() {
        let err = GraphqlQueryLimits::new(1024, 10, 1, 50)
            .validate("query AliasBomb { a1: viewer { id } a2: viewer { id } }")
            .unwrap_err();
        assert_eq!(
            err,
            GraphqlLimitExceeded::AliasLimitExceeded {
                actual_aliases: 2,
                max_aliases: 1,
            }
        );
    }

    #[test]
    fn query_limits_reject_root_field_bomb() {
        let err = GraphqlQueryLimits::new(1024, 10, 50, 1)
            .validate("query RootBomb { viewer { id } node { id } }")
            .unwrap_err();
        assert_eq!(
            err,
            GraphqlLimitExceeded::RootFieldLimitExceeded {
                actual_root_fields: 2,
                max_root_fields: 1,
            }
        );
    }

    #[test]
    fn query_limits_ignore_strings_comments_arguments_and_fragments() {
        GraphqlQueryLimits::new(2048, 3, 1, 2)
            .validate(
                r#"
                query Safe($filter: Filter = { nested: { ignored: true } }) {
                    viewer(arg: "{ braces { inside } string }") {
                        id
                    }
                    ... on Query {
                        node
                    }
                    # aliasLike: ignored { too { deep } }
                }
                "#,
            )
            .unwrap();
    }

    #[test]
    fn query_limits_expand_named_fragment_depth_before_dispatch() {
        let query = "query Viewer { viewer { ...User } } \
                     fragment User on User { friend { ...Profile } } \
                     fragment Profile on User { profile { id } }";
        assert_eq!(
            GraphqlQueryLimits::new(4096, 3, 50, 50).validate(query),
            Err(GraphqlLimitExceeded::DepthExceeded {
                actual_depth: 4,
                max_depth: 3,
            })
        );
        GraphqlQueryLimits::new(4096, 4, 50, 50)
            .validate(query)
            .unwrap();
    }

    #[test]
    fn query_limits_inline_fragments_preserve_field_depth_and_root_counts() {
        let query = "query { ... on Query { ... @include(if: true) { first: ping } } \
                     ... on Query { second } }";
        GraphqlQueryLimits::new(4096, 1, 1, 2)
            .validate(query)
            .unwrap();
        assert_eq!(
            GraphqlQueryLimits::new(4096, 1, 1, 1).validate(query),
            Err(GraphqlLimitExceeded::RootFieldLimitExceeded {
                actual_root_fields: 2,
                max_root_fields: 1,
            })
        );
    }

    #[test]
    fn query_limits_count_aliases_at_each_fragment_use() {
        let aliases = "query { left { ...User } right { ...User } } \
                       fragment User on User { label: name }";
        assert_eq!(
            GraphqlQueryLimits::new(4096, 2, 1, 50).validate(aliases),
            Err(GraphqlLimitExceeded::AliasLimitExceeded {
                actual_aliases: 2,
                max_aliases: 1,
            })
        );
        let roots = "query { ...Roots ...Roots } \
                     fragment Roots on Query { first: viewer second: node }";
        assert_eq!(
            GraphqlQueryLimits::new(4096, 1, 50, 3).validate(roots),
            Err(GraphqlLimitExceeded::RootFieldLimitExceeded {
                actual_root_fields: 4,
                max_root_fields: 3,
            })
        );
    }

    #[test]
    fn query_limits_validate_operation_alternatives_without_charging_definitions() {
        let query = "query First { ...Root } query Second { ...Root } \
                     fragment Root on Query { alias: ping } \
                     fragment Unused on Query { a b c d e }";
        GraphqlQueryLimits::new(4096, 1, 1, 1)
            .validate(query)
            .unwrap();
        let query = "query Small { ping } query TooWide { ping pong }";
        assert_eq!(
            GraphqlQueryLimits::new(4096, 1, 1, 1).validate(query),
            Err(GraphqlLimitExceeded::RootFieldLimitExceeded {
                actual_root_fields: 2,
                max_root_fields: 1,
            })
        );
    }

    #[test]
    fn query_limits_reject_unbounded_or_ambiguous_fragment_graphs() {
        for query in [
            "",
            "query { }",
            "query { ...Missing }",
            "query { ...A } fragment A on Query { ...A }",
            "query { ...A } fragment A on Query { child { ...B } } fragment B on Query { ...A }",
            "query { ping } fragment Unused on Query { ...Unused }",
            "query { ping } fragment Unused on Query { ...Missing }",
            "query { ...A } fragment A on Query { a } fragment A on Query { b }",
            "fragment A on Query { ping }",
            "query { viewer { id }",
            "query { viewer(input: { value: true]) { id } }",
            "query { ... on { ping } }",
            "query { alias: }",
        ] {
            assert!(
                matches!(
                    GraphqlQueryLimits::default().validate(query),
                    Err(GraphqlLimitExceeded::InvalidDocument { .. })
                ),
                "unbounded document must be rejected: {query}"
            );
        }
    }

    #[test]
    fn query_limits_bound_exponential_fragment_fanout_without_expanding_it() {
        let mut query = "query { ...F0 } ".to_owned();
        for index in 0..128 {
            use std::fmt::Write;
            write!(
                query,
                "fragment F{index} on Query {{ ...F{} ...F{} }} ",
                index + 1,
                index + 1,
            )
            .unwrap();
        }
        query.push_str("fragment F128 on Query { alias: ping }");
        assert!(matches!(
            GraphqlQueryLimits::new(query.len(), 1, usize::MAX, usize::MAX).validate(&query),
            Err(GraphqlLimitExceeded::AliasLimitExceeded { .. })
                | Err(GraphqlLimitExceeded::RootFieldLimitExceeded { .. })
        ));
    }

    #[test]
    fn query_limits_deep_documents_do_not_use_recursive_parser_or_drop() {
        let depth = 8_000;
        let query = format!("{}id{}", "{ field ".repeat(depth), " }".repeat(depth));
        assert!(matches!(
            GraphqlQueryLimits::new(query.len(), 10, 50, 50).validate(&query),
            Err(GraphqlLimitExceeded::DepthExceeded { .. })
        ));
        GraphqlQueryLimits::new(query.len(), depth, 50, 50)
            .validate(&query)
            .unwrap();
    }

    #[test]
    fn query_limits_preserve_fragment_directives_values_and_introspection_policy() {
        let query = r#"
            query Safe($input: [Filter!] = [{ fields: { ignored: true } }]) @cache(ttl: 10) {
                ...Root @include(if: true)
            }
            fragment Root on Query @defer {
                viewer(input: $input, note: "...Missing { alias: __schema }") {
                    ... @skip(if: false) { id }
                }
            }
        "#;
        GraphqlQueryLimits::new(query.len(), 2, 0, 1)
            .with_introspection_policy(GraphqlIntrospectionPolicy::Deny)
            .validate(query)
            .unwrap();
        let query =
            "query { ...Fields } fragment Fields on Query { schema: __schema { types { name } } }";
        assert_eq!(
            GraphqlQueryLimits::default()
                .with_introspection_policy(GraphqlIntrospectionPolicy::Deny)
                .validate(query),
            Err(GraphqlLimitExceeded::IntrospectionDisabled {
                field_name: "__schema".to_owned(),
            })
        );
    }

    // ---- GraphqlRequest ----

    #[test]
    fn request_new_no_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        assert!(req.operation_name.is_none());
    }

    #[test]
    fn request_with_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("GetUsers");
        assert_eq!(req.operation_name.as_deref(), Some("GetUsers"));
    }

    #[test]
    fn request_serde_roundtrip() {
        let req = GraphqlRequest::new(
            GraphqlQuery::new("query Q($id: ID!) { user(id: $id) { name } }"),
            serde_json::json!({"id": "123"}),
        )
        .with_operation_name("Q");
        let json = serde_json::to_string(&req).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "query": "query Q($id: ID!) { user(id: $id) { name } }",
                "variables": {"id": "123"},
                "operationName": "Q"
            })
        );
        let back: GraphqlRequest<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.operation_name.as_deref(), Some("Q"));
        assert_eq!(back.variables["id"], "123");
    }

    #[test]
    fn request_serde_skips_none_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        let json = serde_json::to_string(&req).unwrap();
        assert!(!json.contains("operation_name"));
        assert!(!json.contains("operationName"));
    }

    // ---- GraphqlBatchItem ----

    #[test]
    fn batch_item_new() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        assert!(item.operation_name.is_none());
    }

    #[test]
    fn batch_item_with_operation_name() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("Op");
        assert_eq!(item.operation_name.as_deref(), Some("Op"));
    }

    // ---- GraphqlResponse ----

    #[test]
    fn response_is_ok_when_no_errors() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: Some(serde_json::json!({"user": "alice"})),
            errors: vec![],
            extensions: None,
        };
        assert!(resp.is_ok());
    }

    #[test]
    fn response_is_not_ok_when_errors() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: None,
            errors: vec![GraphqlError {
                message: "not found".into(),
                locations: vec![],
                path: vec![],
                extensions: None,
            }],
            extensions: None,
        };
        assert!(!resp.is_ok());
    }

    #[test]
    fn response_serde_roundtrip() {
        let resp = GraphqlResponse {
            data: Some(serde_json::json!({"count": 42})),
            errors: vec![],
            extensions: Some(serde_json::json!({"trace_id": "abc"})),
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: GraphqlResponse<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.data.unwrap()["count"], 42);
        assert!(back.errors.is_empty());
        assert!(back.extensions.is_some());
    }

    #[test]
    fn response_minimal_json() {
        let json = "{}";
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.data.is_none());
        assert!(resp.errors.is_empty());
        assert!(resp.extensions.is_none());
        assert!(resp.is_ok());
    }

    #[test]
    fn response_with_partial_data_and_errors() {
        let json = r#"{"data":{"user":null},"errors":[{"message":"Not authorized"}]}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.data.is_some());
        assert!(!resp.is_ok());
        assert_eq!(resp.errors.len(), 1);
    }

    #[test]
    fn request_and_response_shape_snapshot() {
        let request = GraphqlRequest::new(
            GraphqlQuery::new(
                "query ViewerById($id: ID!, $includeTeams: Boolean!) {\n  viewer(id: $id) {\n    id\n    teams @include(if: $includeTeams) {\n      id\n      slug\n    }\n  }\n}",
            ),
            serde_json::json!({
                "id": "[id]",
                "includeTeams": true,
            }),
        )
        .with_operation_name("ViewerById");
        let response = GraphqlResponse::<serde_json::Value> {
            data: Some(serde_json::json!({
                "viewer": {
                    "id": "[id]",
                    "teams": [
                        {
                            "id": "[id]",
                            "slug": "platform"
                        }
                    ]
                }
            })),
            errors: vec![GraphqlError {
                message: "viewer team edge is stale".into(),
                locations: vec![crate::error::GraphqlErrorLocation { line: 4, column: 7 }],
                path: vec![
                    crate::error::GraphqlPathSegment::Key("viewer".into()),
                    crate::error::GraphqlPathSegment::Key("teams".into()),
                    crate::error::GraphqlPathSegment::Index(0),
                ],
                extensions: Some(serde_json::json!({
                    "code": "STALE_EDGE",
                    "trace_id": "[trace-id]",
                })),
            }],
            extensions: Some(serde_json::json!({
                "cost": 7,
                "request_id": "[request-id]",
            })),
        };

        insta::assert_json_snapshot!(
            "request_and_response_shape_snapshot",
            serde_json::json!({
                "request": serde_json::to_value(&request).unwrap(),
                "response": serde_json::to_value(&response).unwrap(),
            })
        );
    }

    // ---- GraphqlQuery additional tests ----

    #[test]
    fn query_debug() {
        let q = GraphqlQuery::new("{ users { id } }");
        let dbg = format!("{q:?}");
        assert!(dbg.contains("GraphqlQuery"));
        assert!(dbg.contains("users"));
    }

    #[test]
    fn query_empty_string() {
        let q = GraphqlQuery::new("");
        assert_eq!(q.as_str(), "");
    }

    #[test]
    fn query_unicode_content() {
        let q = GraphqlQuery::new("{ benutzer { name } }");
        assert_eq!(q.as_str(), "{ benutzer { name } }");
    }

    #[test]
    fn query_multiline() {
        let q = GraphqlQuery::new("{\n  users {\n    id\n    name\n  }\n}");
        assert!(q.as_str().contains('\n'));
        let json = serde_json::to_string(&q).unwrap();
        let back: GraphqlQuery = serde_json::from_str(&json).unwrap();
        assert_eq!(q, back);
    }

    #[test]
    fn query_with_variables_placeholder() {
        let q = GraphqlQuery::new("query GetUser($id: ID!) { user(id: $id) { name } }");
        assert!(q.as_str().contains("$id"));
    }

    #[test]
    fn query_inequality() {
        let a = GraphqlQuery::new("{ a }");
        let b = GraphqlQuery::new("{ b }");
        assert_ne!(a, b);
    }

    // ---- GraphqlRequest additional tests ----

    #[test]
    fn request_debug() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        let dbg = format!("{req:?}");
        assert!(dbg.contains("GraphqlRequest"));
    }

    #[test]
    fn request_clone() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({"a": 1}))
            .with_operation_name("Op");
        let cloned = req.clone();
        assert_eq!(req.query, cloned.query);
        assert_eq!(req.operation_name, cloned.operation_name);
    }

    #[test]
    fn request_with_complex_variables() {
        let vars = serde_json::json!({
            "input": {
                "name": "Alice",
                "tags": ["admin", "user"],
                "nested": {"deep": true}
            }
        });
        let req = GraphqlRequest::new(
            GraphqlQuery::new("mutation Create($input: Input!) { create(input: $input) { id } }"),
            vars,
        );
        let json = serde_json::to_string(&req).unwrap();
        let back: GraphqlRequest<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.variables["input"]["name"], "Alice");
        assert!(back.variables["input"]["tags"].is_array());
    }

    #[test]
    fn request_with_null_variables() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ ping }"), serde_json::Value::Null);
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("null"));
    }

    // ---- GraphqlBatchItem additional tests ----

    #[test]
    fn batch_item_debug() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        let dbg = format!("{item:?}");
        assert!(dbg.contains("GraphqlBatchItem"));
    }

    #[test]
    fn batch_item_clone() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({"k": "v"}))
            .with_operation_name("BatchOp");
        let cloned = item.clone();
        assert_eq!(item.operation_name, cloned.operation_name);
        assert_eq!(item.query, cloned.query);
    }

    #[test]
    fn batch_item_serde_roundtrip() {
        let item = GraphqlBatchItem::new(
            GraphqlQuery::new("{ users { id } }"),
            serde_json::json!({"limit": 10}),
        )
        .with_operation_name("GetUsers");
        let json = serde_json::to_string(&item).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "query": "{ users { id } }",
                "variables": {"limit": 10},
                "operationName": "GetUsers"
            })
        );
        let back: GraphqlBatchItem<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.operation_name.as_deref(), Some("GetUsers"));
        assert_eq!(back.variables["limit"], 10);
    }

    #[test]
    fn batch_item_skips_none_operation_name() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}));
        let json = serde_json::to_string(&item).unwrap();
        assert!(!json.contains("operation_name"));
        assert!(!json.contains("operationName"));
    }

    // ---- GraphqlResponse additional tests ----

    #[test]
    fn response_debug() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: Some(serde_json::json!({})),
            errors: vec![],
            extensions: None,
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("GraphqlResponse"));
    }

    #[test]
    fn response_clone() {
        let resp = GraphqlResponse {
            data: Some(serde_json::json!({"x": 1})),
            errors: vec![],
            extensions: Some(serde_json::json!({"trace": "abc"})),
        };
        let cloned = resp.clone();
        assert_eq!(cloned.data.unwrap()["x"], 1);
        assert!(resp.data.is_some());
    }

    #[test]
    fn response_with_multiple_errors() {
        let json = r#"{"errors":[{"message":"a"},{"message":"b"},{"message":"c"}]}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert_eq!(resp.errors.len(), 3);
        assert!(!resp.is_ok());
        assert!(resp.data.is_none());
    }

    #[test]
    fn response_extensions_only() {
        let json = r#"{"extensions":{"requestId":"xyz-123"}}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.data.is_none());
        assert!(resp.is_ok());
        assert_eq!(resp.extensions.unwrap()["requestId"], "xyz-123");
    }

    #[test]
    fn response_skips_none_extensions_in_serialization() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: Some(serde_json::json!({})),
            errors: vec![],
            extensions: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("extensions"));
    }

    // ---- GraphqlQuery from String (not &str) ----

    #[test]
    fn query_from_owned_string() {
        let owned = String::from("mutation { createUser { id } }");
        let q = GraphqlQuery::new(owned);
        assert!(q.as_str().contains("createUser"));
    }

    #[test]
    fn query_from_static_long_query() {
        let q = GraphqlQuery::from_static(
            "query GetUsersWithFilters($filter: FilterInput!, $limit: Int, $offset: Int) { users(filter: $filter, limit: $limit, offset: $offset) { id name email } }",
        );
        assert!(q.as_str().contains("FilterInput"));
        assert!(q.as_str().contains("$limit"));
    }

    #[test]
    fn query_with_fragment() {
        let q = GraphqlQuery::new(
            "fragment UserFields on User { id name } query { users { ...UserFields } }",
        );
        assert!(q.as_str().contains("fragment"));
        assert!(q.as_str().contains("UserFields"));
    }

    #[test]
    fn query_eq_same_content_different_construction() {
        let a = GraphqlQuery::new("{ x }");
        let b = GraphqlQuery::from_static("{ x }");
        assert_eq!(a, b);
    }

    #[test]
    fn query_serde_preserves_whitespace() {
        let q = GraphqlQuery::new("{\n  users  {\n    id\n  }\n}");
        let json = serde_json::to_string(&q).unwrap();
        let back: GraphqlQuery = serde_json::from_str(&json).unwrap();
        assert!(back.as_str().contains('\n'));
        assert_eq!(q, back);
    }

    // ---- GraphqlRequest edge cases ----

    #[test]
    fn request_with_empty_variables() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ ping }"), serde_json::json!({}));
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("{}"));
    }

    #[test]
    fn request_with_array_variables() {
        let vars = serde_json::json!({"ids": [1, 2, 3]});
        let req = GraphqlRequest::new(
            GraphqlQuery::new("query($ids: [Int!]!) { byIds(ids: $ids) { id } }"),
            vars,
        );
        let json = serde_json::to_string(&req).unwrap();
        let back: GraphqlRequest<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert!(back.variables["ids"].is_array());
        assert_eq!(back.variables["ids"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn request_operation_name_overwrite() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("First")
            .with_operation_name("Second");
        assert_eq!(req.operation_name.as_deref(), Some("Second"));
    }

    #[test]
    fn request_serde_includes_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("MyOp");
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("MyOp"));
        assert!(json.contains("operationName"));
        assert!(!json.contains("operation_name"));
    }

    // ---- GraphqlBatchItem edge cases ----

    #[test]
    fn batch_item_serde_with_complex_vars() {
        let vars = serde_json::json!({
            "input": {"name": "test", "tags": ["a", "b"]},
            "limit": 50
        });
        let item = GraphqlBatchItem::new(GraphqlQuery::new("mutation M { m }"), vars)
            .with_operation_name("M");
        let json = serde_json::to_string(&item).unwrap();
        let back: GraphqlBatchItem<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.variables["limit"], 50);
        assert_eq!(back.operation_name.as_deref(), Some("M"));
    }

    #[test]
    fn batch_item_operation_name_overwrite() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("A")
            .with_operation_name("B");
        assert_eq!(item.operation_name.as_deref(), Some("B"));
    }

    #[test]
    fn batch_item_with_null_variables() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::Value::Null);
        let json = serde_json::to_string(&item).unwrap();
        assert!(json.contains("null"));
    }

    // ---- GraphqlResponse edge cases ----

    #[test]
    fn response_data_none_no_errors_is_ok() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: None,
            errors: vec![],
            extensions: None,
        };
        assert!(resp.is_ok());
    }

    #[test]
    fn response_data_some_with_errors_is_not_ok() {
        let resp = GraphqlResponse {
            data: Some(serde_json::json!({"partial": true})),
            errors: vec![GraphqlError {
                message: "partial error".into(),
                locations: vec![],
                path: vec![],
                extensions: None,
            }],
            extensions: None,
        };
        assert!(!resp.is_ok());
    }

    #[test]
    fn response_serde_with_typed_data() {
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
        struct User {
            id: String,
            name: String,
        }
        let resp = GraphqlResponse {
            data: Some(User {
                id: "1".into(),
                name: "Alice".into(),
            }),
            errors: vec![],
            extensions: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: GraphqlResponse<User> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.data.unwrap().name, "Alice");
    }

    #[test]
    fn response_deserialized_from_server_format() {
        let json = r#"{
            "data": {"viewer": {"login": "test-user"}},
            "errors": [],
            "extensions": {"cost": {"requestedQueryCost": 1}}
        }"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.is_ok());
        assert_eq!(resp.data.unwrap()["viewer"]["login"], "test-user");
        assert!(resp.extensions.is_some());
    }

    #[test]
    fn response_data_null_deserialized_as_none() {
        let json = r#"{"data": null}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.data.is_none());
        assert!(resp.is_ok());
    }

    #[test]
    fn response_with_only_errors() {
        let json = r#"{"errors":[{"message":"forbidden"}]}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.data.is_none());
        assert!(!resp.is_ok());
        assert_eq!(resp.errors[0].message, "forbidden");
    }

    #[test]
    fn response_clone_preserves_errors() {
        let resp = GraphqlResponse::<serde_json::Value> {
            data: None,
            errors: vec![
                GraphqlError {
                    message: "err1".into(),
                    locations: vec![],
                    path: vec![],
                    extensions: None,
                },
                GraphqlError {
                    message: "err2".into(),
                    locations: vec![],
                    path: vec![],
                    extensions: None,
                },
            ],
            extensions: None,
        };
        let cloned = resp.clone();
        assert_eq!(resp.errors.len(), cloned.errors.len());
        assert_eq!(resp.errors.len(), 2);
    }

    // ---- GraphqlOperation trait tests ----

    #[derive(Debug)]
    struct TestOp;

    #[derive(Debug, Serialize, Deserialize)]
    struct TestVars {
        id: String,
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestData {
        name: String,
    }

    impl GraphqlOperation for TestOp {
        type Variables = TestVars;
        type ResponseData = TestData;

        const QUERY: &'static str = "query GetUser($id: ID!) { user(id: $id) { name } }";
        const OPERATION_NAME: &'static str = "GetUser";
    }

    #[test]
    fn trait_defaults_variables_schema_none() {
        assert!(TestOp::variables_schema().is_none());
    }

    #[test]
    fn trait_defaults_response_schema_none() {
        assert!(TestOp::response_schema().is_none());
    }

    #[test]
    fn trait_defaults_is_idempotent_true() {
        assert!(TestOp::is_idempotent());
    }

    #[test]
    fn trait_query_constant() {
        assert!(TestOp::QUERY.contains("GetUser"));
        assert!(TestOp::QUERY.contains("$id"));
    }

    #[test]
    fn trait_operation_name_constant() {
        assert_eq!(TestOp::OPERATION_NAME, "GetUser");
    }

    // ---- Non-idempotent operation test ----

    struct MutationOp;

    impl GraphqlOperation for MutationOp {
        type Variables = serde_json::Value;
        type ResponseData = serde_json::Value;

        const QUERY: &'static str = "mutation CreateUser { createUser { id } }";
        const OPERATION_NAME: &'static str = "CreateUser";

        fn variables_schema() -> Option<&'static str> {
            Some(r#"{"type":"object"}"#)
        }

        fn response_schema() -> Option<&'static str> {
            Some(r#"{"type":"object"}"#)
        }
    }

    #[test]
    fn mutation_op_not_idempotent() {
        assert!(!MutationOp::is_idempotent());
    }

    #[test]
    fn replay_safety_follows_the_selected_top_level_definition() {
        let document = r#"
            fragment Fields on Item { mutation query }
            query Read($input: Input = {text: """literal \\""" text"""}) {
                item(input: $input) { ...Fields }
            }
            # query Write { misleading }
            mutation Write { create { id } }
            subscription Watch { updates { id } }
        "#;
        assert!(selected_operation_is_replay_safe(document, "Read"));
        assert!(selected_operation_is_replay_safe(document, "Watch"));
        assert!(!selected_operation_is_replay_safe(document, "Write"));
        assert!(!selected_operation_is_replay_safe(document, "Fields"));
        assert!(!selected_operation_is_replay_safe(document, "Missing"));
        assert!(!selected_operation_is_replay_safe(
            "query Read { a } mutation Read { b }",
            "Read"
        ));
        assert!(selected_operation_is_replay_safe("{ viewer }", ""));
    }

    #[test]
    fn mutation_op_has_schemas() {
        assert!(MutationOp::variables_schema().is_some());
        assert!(MutationOp::response_schema().is_some());
    }

    // ---- GraphqlQuery edge cases ----

    #[test]
    fn query_very_long_string() {
        let long = "a".repeat(10_000);
        let q = GraphqlQuery::new(long);
        assert_eq!(q.as_str().len(), 10_000);
        let json = serde_json::to_string(&q).unwrap();
        let back: GraphqlQuery = serde_json::from_str(&json).unwrap();
        assert_eq!(q, back);
    }

    #[test]
    fn query_with_special_json_chars() {
        let q = GraphqlQuery::new(r#"{ user(name: "test\"escaped") { id } }"#);
        let json = serde_json::to_string(&q).unwrap();
        let back: GraphqlQuery = serde_json::from_str(&json).unwrap();
        assert_eq!(q, back);
    }

    #[test]
    fn query_with_tab_and_carriage_return() {
        let q = GraphqlQuery::new("{\t\r\n  users { id }\r\n}");
        assert!(q.as_str().contains('\t'));
        assert!(q.as_str().contains('\r'));
    }

    // ---- GraphqlRequest edge cases ----

    #[test]
    fn request_with_deeply_nested_variables() {
        let vars = serde_json::json!({
            "l1": {"l2": {"l3": {"l4": {"l5": "deep"}}}}
        });
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), vars);
        let json = serde_json::to_string(&req).unwrap();
        let back: GraphqlRequest<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.variables["l1"]["l2"]["l3"]["l4"]["l5"], "deep");
    }

    #[test]
    fn request_with_unicode_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("BenutzerAbfrage");
        assert_eq!(req.operation_name.as_deref(), Some("BenutzerAbfrage"));
    }

    #[test]
    fn request_with_empty_operation_name() {
        let req = GraphqlRequest::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("");
        assert_eq!(req.operation_name.as_deref(), Some(""));
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("operationName"));
        assert!(!json.contains("operation_name"));
    }

    // ---- GraphqlBatchItem edge cases ----

    #[test]
    fn batch_item_with_empty_operation_name() {
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), serde_json::json!({}))
            .with_operation_name("");
        assert_eq!(item.operation_name.as_deref(), Some(""));
    }

    #[test]
    fn batch_item_with_deeply_nested_variables() {
        let vars = serde_json::json!({"a": {"b": {"c": 42}}});
        let item = GraphqlBatchItem::new(GraphqlQuery::new("{ x }"), vars);
        let json = serde_json::to_string(&item).unwrap();
        let back: GraphqlBatchItem<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.variables["a"]["b"]["c"], 42);
    }

    // ---- GraphqlResponse edge cases ----

    #[test]
    fn response_serde_with_nested_errors_and_extensions() {
        let json = r#"{
            "data": {"count": 5},
            "errors": [
                {
                    "message": "partial",
                    "locations": [{"line": 2, "column": 3}],
                    "path": ["users", 0],
                    "extensions": {"code": "PARTIAL_RESULT"}
                }
            ],
            "extensions": {"requestId": "req-123", "cost": 7}
        }"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(!resp.is_ok());
        assert_eq!(resp.data.unwrap()["count"], 5);
        assert_eq!(resp.errors.len(), 1);
        assert_eq!(resp.errors[0].locations[0].line, 2);
        assert_eq!(resp.extensions.unwrap()["cost"], 7);
    }

    #[test]
    fn response_with_empty_data_object() {
        let json = r#"{"data":{}}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.is_ok());
        assert!(resp.data.is_some());
        assert!(resp.data.unwrap().is_object());
    }

    #[test]
    fn response_with_empty_errors_array() {
        let json = r#"{"data":null,"errors":[]}"#;
        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_str(json).unwrap();
        assert!(resp.is_ok());
        assert!(resp.data.is_none());
    }

    #[test]
    fn response_clone_with_extensions() {
        let resp = GraphqlResponse {
            data: Some(serde_json::json!({"key": "val"})),
            errors: vec![],
            extensions: Some(serde_json::json!({"trace_id": "abc", "cost": 42})),
        };
        let cloned = resp.clone();
        assert_eq!(cloned.extensions.unwrap()["trace_id"], "abc");
        assert!(resp.extensions.is_some());
    }

    #[test]
    fn response_debug_contains_struct_name() {
        let resp = GraphqlResponse::<String> {
            data: Some("hello".to_string()),
            errors: vec![],
            extensions: None,
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("GraphqlResponse"));
        assert!(dbg.contains("hello"));
    }
}
