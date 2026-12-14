use anyhow::{Context, Result, anyhow, bail, ensure};
use comrak::nodes::NodeValue;
use comrak::{Arena, Node, Options};
use serde::Deserialize;

use super::{Impact, Scope};

pub(super) fn verify_pr_body(source: &str) -> Result<()> {
    let _ = changelog_document_from_pr_body(source)?;
    Ok(())
}

pub(super) fn changelog_document_from_pr_body(source: &str) -> Result<ChangelogDocument> {
    let arena = Arena::new();
    let markdown = comrak::parse_document(&arena, source, &Options::default());
    let mut in_changelog = false;

    for node in markdown.children() {
        match &node.data().value {
            NodeValue::Heading(heading) if heading.level <= 2 => {
                if heading.level == 2 && is_changelog_heading(node) {
                    in_changelog = true;
                } else if in_changelog {
                    break;
                }
            },
            NodeValue::CodeBlock(block)
                if in_changelog
                    && block.fenced
                    && block
                        .info
                        .split_whitespace()
                        .next()
                        .is_some_and(|language| language.eq_ignore_ascii_case("toml")) =>
            {
                ensure!(block.closed, "unterminated fenced `toml` block in `## Changelog` section");
                return parse_document(&block.literal);
            },
            _ => (),
        }
    }

    ensure!(in_changelog, "missing `## Changelog` section");
    bail!("missing fenced `toml` block in `## Changelog` section");
}

fn is_changelog_heading(node: Node<'_>) -> bool {
    let mut title = String::new();
    for inline in node.descendants() {
        match &inline.data().value {
            NodeValue::Text(text) => title.push_str(text),
            NodeValue::Code(code) => title.push_str(&code.literal),
            NodeValue::SoftBreak | NodeValue::LineBreak => title.push(' '),
            _ => (),
        }
    }
    title.trim().eq_ignore_ascii_case("changelog")
}

#[derive(Debug)]
pub(super) enum ChangelogDocument {
    Entries(Vec<Entry>),
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) scope: Scope,
    pub(super) impact: Impact,
    pub(super) description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntriesDocument {
    entry: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoChangelogDocument {
    changelog: NoChangelog,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum NoChangelog {
    None,
}

fn parse_document(source: &str) -> Result<ChangelogDocument> {
    let document = toml::from_str::<toml::Table>(source).context("parsing changelog TOML block")?;

    let has_entries = document.contains_key("entry");
    let has_no_changelog_marker = document.contains_key("changelog");

    match (has_entries, has_no_changelog_marker) {
        (true, true) => {
            bail!("changelog TOML block cannot contain both `[[entry]]` and `changelog`")
        },
        (true, false) => Ok(ChangelogDocument::Entries(parse_entries(source)?)),
        (false, true) => {
            validate_no_changelog(source)?;
            Ok(ChangelogDocument::None)
        },
        (false, false) => {
            bail!("changelog TOML block must contain `[[entry]]` or `changelog = \"none\"`")
        },
    }
}

fn parse_entries(source: &str) -> Result<Vec<Entry>> {
    let document = toml::from_str::<EntriesDocument>(source)
        .map_err(|err| anyhow!("parsing changelog entries: {err}"))?;

    ensure!(!document.entry.is_empty(), "`[[entry]]` must contain at least one entry");

    for (index, entry) in document.entry.iter().enumerate() {
        validate_entry(index, entry)?;
    }

    Ok(document.entry)
}

fn validate_entry(index: usize, entry: &Entry) -> Result<()> {
    let ordinal = index + 1;

    let _ = entry.scope;
    let _ = entry.impact;

    ensure!(
        !entry.description.trim().is_empty(),
        "entry {ordinal} field `description` must not be empty"
    );

    Ok(())
}

fn validate_no_changelog(source: &str) -> Result<()> {
    let document = toml::from_str::<NoChangelogDocument>(source)
        .map_err(|err| anyhow!("parsing no-changelog marker: {err}"))?;

    let _ = document.changelog;
    ensure!(
        !document.reason.trim().is_empty(),
        "`reason` must not be empty when `changelog = \"none\"`"
    );

    Ok(())
}
