use super::*;

fn valid_body(toml: &str) -> String {
    format!(
        r"## Summary

Changes something.

## Changelog

```toml
{toml}
```
"
    )
}

#[test]
fn accepts_single_entry() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "breaking"
description = "Changed `GetBlockByNumber` to accept a `BlockRequest`."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn accepts_multiple_entries() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "changed"
description = "Changed the RPC response shape."

[[entry]]
scope       = "node"
impact      = "added"
description = "Added a bootstrap command."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn extracts_multiple_entries_from_one_pr_description() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "changed"
description = "Changed the RPC response shape."

[[entry]]
scope       = "node"
impact      = "added"
description = "Added a bootstrap command."
"#,
    );

    let document = pr::changelog_document_from_pr_body(&body).unwrap();
    let pr::ChangelogDocument::Entries(entries) = document else {
        panic!("expected changelog entries");
    };

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].scope, Scope::Rpc);
    assert_eq!(entries[0].impact, Impact::Changed);
    assert_eq!(entries[0].description, "Changed the RPC response shape.");
    assert_eq!(entries[1].scope, Scope::Node);
    assert_eq!(entries[1].impact, Impact::Added);
    assert_eq!(entries[1].description, "Added a bootstrap command.");
}

#[test]
fn rejects_migration_impact() {
    let body = valid_body(
        r#"[[entry]]
scope       = "node"
impact      = "migration"
description = "Added a storage migration for node databases."
"#,
    );

    let error = verify_pr_body(&body).unwrap_err();

    assert!(error.to_string().contains("unknown variant `migration`"));
}

#[test]
fn accepts_validator_and_internal_scopes() {
    let body = valid_body(
        r#"[[entry]]
scope       = "validator"
impact      = "changed"
description = "Changed validator startup behavior."

[[entry]]
scope       = "internal"
impact      = "fixed"
description = "Fixed release automation metadata."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn accepts_note_transport_scope() {
    let body = valid_body(
        r#"[[entry]]
scope       = "note-transport"
impact      = "added"
description = "Added the note transport service."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn accepts_funding_service_scope() {
    let body = valid_body(
        r#"[[entry]]
scope       = "funding-service"
impact      = "added"
description = "Added the funding service."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn accepts_genesis_scope() {
    let body = valid_body(
        r#"[[entry]]
scope       = "genesis"
impact      = "added"
description = "Added the genesis tool."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn accepts_no_changelog_marker() {
    let body = valid_body(
        r#"changelog = "none"
reason    = "Internal refactor only."
"#,
    );

    verify_pr_body(&body).unwrap();
}

#[test]
fn preserves_html_comment_literals_in_changelog_entries() {
    let body = valid_body(
        r#"[[entry]]
scope       = "docs"
impact      = "fixed"
description = "Documented `<!-- example -->` and the lone `<!--` opener."
"#,
    );

    let pr::ChangelogDocument::Entries(entries) =
        pr::changelog_document_from_pr_body(&body).unwrap()
    else {
        panic!("expected changelog entries");
    };

    assert_eq!(
        entries[0].description,
        "Documented `<!-- example -->` and the lone `<!--` opener."
    );
}

#[test]
fn finds_the_changelog_after_an_indented_code_example() {
    let body = r#"## Summary

    ~~~
    ## Changelog

## Changelog

```toml
changelog = "none"
reason = "Internal refactor only."
```
"#;

    verify_pr_body(body).unwrap();
}

#[test]
fn accepts_tilde_fences_and_preserves_indented_fence_markers() {
    let body = r#"## Changelog

~~~toml
[[entry]]
scope       = "docs"
impact      = "fixed"
description = '''
    ~~~
<!-- example -->
'''
~~~
"#;

    let pr::ChangelogDocument::Entries(entries) =
        pr::changelog_document_from_pr_body(body).unwrap()
    else {
        panic!("expected changelog entries");
    };

    assert_eq!(entries[0].description, "    ~~~\n<!-- example -->\n");
}

#[test]
fn ignores_toml_examples_in_html_comments() {
    let body = r#"## Summary

## Changelog

<!--
```toml
changelog = "none"
reason    = "Example only."
```
-->

```toml
[[entry]]
scope       = "docs"
impact      = "fixed"
description = "Fixed the operator migration instructions."
```
"#;

    assert!(matches!(
        pr::changelog_document_from_pr_body(body).unwrap(),
        pr::ChangelogDocument::Entries(_)
    ));
}

#[test]
fn accepts_examples_after_changelog_entry() {
    let body = r#"This PR tries out another new changelog system.

## Changelog

```toml
[[entry]]
scope       = "general"
impact      = "added"
description = "changelog is now derived from PR bodies"

# Supports multiple.
# [[entry]]
# scope       = "general"
# impact      = "added"
# description = "changelog is now derived from PR bodies again"
```

or opt out:

```toml
#changelog = "none"
#reason    = "Internal change only."
```

This later code fence is intentionally incomplete and should not affect the
already-parsed changelog block.

```text
"#;

    verify_pr_body(body).unwrap();
}

#[test]
fn rejects_missing_changelog_section() {
    let err = verify_pr_body("## Summary\n\nNo changelog here.\n").unwrap_err();

    assert!(err.to_string().contains("missing `## Changelog` section"));
}

#[test]
fn rejects_missing_toml_block() {
    let err = verify_pr_body("## Changelog\n\nNo block.\n").unwrap_err();

    assert!(err.to_string().contains("missing fenced `toml` block"));
}

#[test]
fn rejects_an_unterminated_changelog_fence() {
    let body = r#"## Changelog

```toml
changelog = "none"
reason = "Internal refactor only."
"#;

    let err = verify_pr_body(body).unwrap_err();

    assert!(err.to_string().contains("unterminated fenced `toml` block"));
}

#[test]
fn rejects_empty_template_values() {
    let body = valid_body(
        r#"[[entry]]
scope       = ""
impact      = ""
description = ""
"#,
    );

    let err = verify_pr_body(&body).unwrap_err();

    assert!(err.to_string().contains("unknown variant"));
}

#[test]
fn rejects_empty_description() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "changed"
description = ""
"#,
    );

    let err = verify_pr_body(&body).unwrap_err();

    assert!(err.to_string().contains("entry 1 field `description` must not be empty"));
}

#[test]
fn rejects_unknown_enum_value() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "improved"
description = "Improved RPC behavior."
"#,
    );

    let err = verify_pr_body(&body).unwrap_err();

    assert!(err.to_string().contains("unknown variant `improved`"));
}

#[test]
fn rejects_protocol_scope() {
    let body = valid_body(
        r#"[[entry]]
scope       = "protocol"
impact      = "changed"
description = "Bumped the protocol version."
"#,
    );

    let err = verify_pr_body(&body).unwrap_err();

    assert!(err.to_string().contains("unknown variant `protocol`"));
}

#[test]
fn rejects_unknown_fields() {
    let body = valid_body(
        r#"[[entry]]
scope       = "rpc"
impact      = "changed"
description = "Changed RPC behavior."
component   = "rpc"
"#,
    );

    let err = verify_pr_body(&body).unwrap_err();

    assert!(err.to_string().contains("unknown field"));
}
