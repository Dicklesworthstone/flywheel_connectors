//! Canonical GraphQL documents for host-authorized Linear connector operations.

use serde_json::{Map, Value};

/// Forward pagination arguments bound to one caller-selected Linear connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct PageRequest<'a> {
    page_size: Option<u64>,
    start_cursor: Option<&'a str>,
}

impl<'a> PageRequest<'a> {
    /// # Errors
    /// Rejects page lengths outside Linear's 1–250 range and unusable cursors.
    pub fn new(
        page_size: Option<u64>,
        start_cursor: Option<&'a str>,
    ) -> Result<Self, &'static str> {
        if page_size.is_some_and(|size| !(1..=250).contains(&size)) {
            return Err("page_size must be between 1 and 250");
        }
        if start_cursor.is_some_and(|cursor| !Self::valid_cursor(cursor)) {
            return Err(
                "start_cursor must be nonempty, at most 4096 bytes, and free of control characters",
            );
        }
        Ok(Self {
            page_size,
            start_cursor,
        })
    }

    /// Read the same signed page arguments on either side of the host callback.
    ///
    /// # Errors
    /// Rejects malformed or out-of-bounds arguments before provider dispatch.
    pub fn from_input(input: &'a Value) -> Result<Self, &'static str> {
        let size = input
            .get("page_size")
            .map(|value| value.as_u64().ok_or("page_size must be an integer"))
            .transpose()?;
        let cursor = input
            .get("start_cursor")
            .map(|value| value.as_str().ok_or("start_cursor must be a string"))
            .transpose()?;
        Self::new(size, cursor)
    }

    #[must_use]
    pub const fn page_size(self) -> Option<u64> {
        self.page_size
    }

    #[must_use]
    pub const fn start_cursor(self) -> Option<&'a str> {
        self.start_cursor
    }

    #[must_use]
    pub fn valid_cursor(cursor: &str) -> bool {
        !cursor.is_empty() && cursor.len() <= 4096 && !cursor.chars().any(char::is_control)
    }

    /// Project the operation's required search/team argument and optional page
    /// arguments into the exact upstream GraphQL variables.
    #[must_use]
    pub fn variables(self, argument: Option<(&str, &str)>) -> Option<Value> {
        let mut vars = Map::new();
        if let Some((name, value)) = argument {
            vars.insert(name.into(), value.into());
        }
        if let Some(size) = self.page_size {
            vars.insert("first".into(), size.into());
        }
        if let Some(cursor) = self.start_cursor {
            vars.insert("after".into(), cursor.into());
        }
        (!vars.is_empty()).then_some(Value::Object(vars))
    }
}

/// GraphQL document for `linear.create_issue`.
pub const CREATE_ISSUE: &str = r"mutation IssueCreate($id: String, $title: String!, $teamId: String!, $description: String) {
    issueCreate(input: { id: $id, title: $title, teamId: $teamId, description: $description }) {
        success
        issue {
            id identifier title description priority priorityLabel
            state { id name color type }
            assignee { id name displayName email }
            team { id name key }
            labels { nodes { id name color } }
            createdAt updatedAt url
        }
    }
}";

/// GraphQL document for `linear.get_issue`.
pub const GET_ISSUE: &str = r"query GetIssue($id: String!) {
    issue(id: $id) {
        id identifier title description priority priorityLabel
        state { id name color type }
        assignee { id name displayName email }
        team { id name key }
        labels { nodes { id name color } }
        createdAt updatedAt url
    }
}";

/// GraphQL document for `linear.update_issue`.
pub const UPDATE_ISSUE: &str = r"mutation IssueUpdate($id: String!, $input: IssueUpdateInput!) {
    issueUpdate(id: $id, input: $input) {
        success
        issue {
            id identifier title description priority priorityLabel
            state { id name color type }
            assignee { id name displayName email }
            team { id name key }
            labels { nodes { id name color } }
            createdAt updatedAt url
        }
    }
}";

/// GraphQL document for `linear.search_issues`.
pub const SEARCH_ISSUES: &str = r"query SearchIssues($query: String!, $first: Int, $after: String) {
    searchIssues(term: $query, first: $first, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
            id identifier title description priority priorityLabel
            state { id name color type }
            assignee { id name displayName email }
            team { id name key }
            labels { nodes { id name color } }
            createdAt updatedAt url
        }
    }
}";

/// GraphQL document for `linear.list_teams`.
pub const LIST_TEAMS: &str = r"query ListTeams($first: Int, $after: String) {
    teams(first: $first, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
            id name key description
        }
    }
}";

/// GraphQL document for `linear.list_cycles`.
pub const LIST_CYCLES: &str = r"query ListCycles($teamId: String!, $first: Int, $after: String) {
    team(id: $teamId) {
        cycles(first: $first, after: $after) {
            pageInfo { hasNextPage endCursor }
            nodes {
                id number name startsAt endsAt completedAt
            }
        }
    }
}";

/// GraphQL document for `linear.add_comment`.
pub const ADD_COMMENT: &str = r"mutation CommentCreate($id: String, $issueId: String!, $body: String!) {
    commentCreate(input: { id: $id, issueId: $issueId, body: $body }) {
        success
        comment {
            id body
            user { id name displayName email }
            createdAt updatedAt
        }
    }
}";

/// GraphQL document for `linear.list_projects`.
pub const LIST_PROJECTS: &str = r"query ListProjects($first: Int, $after: String) {
    projects(first: $first, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
            id name description state progress createdAt updatedAt url
        }
    }
}";

/// Stable provider object identity for one host-admitted Linear creation.
/// The host generates a random permit per dispatch. Format its pseudorandom
/// digest as a UUIDv4 to match the existing provider creation path.
#[must_use]
pub fn mutation_id(permit: &str) -> String {
    let digest = blake3::derive_key("fcp.linear.host-egress.mutation-id.v1", permit.as_bytes());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_identity_is_scoped_to_the_dispatch_permit() {
        let first = mutation_id("first-admitted-invocation");
        assert_eq!(first, mutation_id("first-admitted-invocation"));
        assert_ne!(first, mutation_id("second-admitted-invocation"));
        let uuid = uuid::Uuid::parse_str(&first).unwrap();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
    }
}
