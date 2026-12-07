//! Canonical GraphQL documents for host-authorized Linear connector operations.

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
pub const SEARCH_ISSUES: &str = r"query SearchIssues($query: String!) {
    searchIssues(query: $query) {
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
pub const LIST_TEAMS: &str = r"query ListTeams {
    teams {
        nodes {
            id name key description
        }
    }
}";

/// GraphQL document for `linear.list_cycles`.
pub const LIST_CYCLES: &str = r"query ListCycles($teamId: String!) {
    team(id: $teamId) {
        cycles {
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
pub const LIST_PROJECTS: &str = r"query ListProjects {
    projects {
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
