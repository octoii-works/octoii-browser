use crate::{A11yNode, ObserveView, Sanitizer};
use std::fmt::Write as _;

#[derive(Debug, Clone)]
pub struct A11yCandidate {
    pub node: A11yNode,
    pub ignored: bool,
}

/// Remove presentation noise from a parent-first accessibility tree, keeping
/// descendants connected to their closest retained ancestor.
#[must_use]
pub fn compress_a11y(candidates: Vec<A11yCandidate>, max_nodes: usize) -> (Vec<A11yNode>, bool) {
    let mut projected_parent = vec![None; candidates.len()];
    let mut retained = Vec::with_capacity(candidates.len().min(max_nodes));
    let keep: Vec<_> = candidates
        .iter()
        .map(|candidate| {
            let node = &candidate.node;
            !candidate.ignored
                && (node.interactive
                    || match node.role.as_str() {
                        "" | "none" | "generic" | "InlineTextBox" | "LineBreak" => false,
                        "StaticText" => node
                            .parent_index
                            .and_then(|index| candidates.get(index))
                            .is_none_or(|parent| node.name != parent.node.name),
                        _ => true,
                    })
        })
        .collect();
    for (index, (candidate, keep)) in candidates.into_iter().zip(keep).enumerate() {
        let mut node = candidate.node;
        let parent = node
            .parent_index
            .filter(|parent| *parent < index)
            .and_then(|parent| projected_parent[parent]);
        if keep {
            if retained.len() == max_nodes {
                return (retained, true);
            }
            projected_parent[index] = Some(retained.len());
            node.parent_index = parent;
            retained.push(node);
        } else {
            projected_parent[index] = parent;
        }
    }
    (retained, false)
}

#[derive(Debug, Default)]
pub struct CompactTree {
    pub content: String,
    pub references: Vec<String>,
    pub truncated: bool,
}

/// Render a parent-first semantic tree. Only published lines grant element references.
#[must_use]
pub fn render_compact(nodes: &[A11yNode], view: ObserveView, max_nodes: usize, max_bytes: usize) -> CompactTree {
    let mut result = CompactTree::default();
    let modal = nodes
        .iter()
        .rposition(|node| node.role == "dialog" && node.rendered && node.in_viewport);
    let viewport = matches!(view, ObserveView::Viewport);
    let mut selected = vec![false; nodes.len()];
    let mut inside_modal = vec![false; nodes.len()];
    let mut inside_control = vec![false; nodes.len()];
    let mut depths = vec![0_usize; nodes.len()];
    let parents: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| node.parent_index.filter(|parent| *parent < index))
        .collect();
    for (index, parent) in parents.iter().copied().enumerate() {
        inside_modal[index] = Some(index) == modal || parent.is_some_and(|parent| inside_modal[parent]);
        inside_control[index] = parent.is_some_and(|parent| inside_control[parent] || nodes[parent].interactive);
    }
    let indices = (0..nodes.len())
        .filter(|index| inside_modal[*index])
        .chain((0..nodes.len()).filter(|index| !inside_modal[*index]));
    let mut count = 0;
    for index in indices {
        let node = &nodes[index];
        let parent = parents[index];
        let depth = parent.map_or(0, |parent| depths[parent] + usize::from(selected[parent]));
        depths[index] = depth;
        if !node.rendered
            || (viewport && !inside_modal[index] && (modal.is_some() || !node.in_viewport))
            || (inside_control[index] && !node.interactive)
        {
            continue;
        }
        let line = render_line(node, depth.min(48));
        if count >= max_nodes || result.content.len() + line.len() > max_bytes {
            result.truncated = true;
            break;
        }
        count += 1;
        selected[index] = true;
        result.content.push_str(&line);
        if node.interactive && !node.ref_id.is_empty() {
            result.references.push(node.ref_id.clone());
        }
    }
    result
}

fn render_line(node: &A11yNode, depth: usize) -> String {
    let mut line = "  ".repeat(depth);
    if node.interactive && !node.ref_id.is_empty() {
        let _ = write!(line, "[{}] ", node.ref_id);
    }
    let role = if node.options.is_some() { "select" } else { &node.role };
    if role != "StaticText" {
        line.push_str(role);
    }
    if !node.name.is_empty() {
        if role != "StaticText" {
            line.push(' ');
        }
        line.push_str(&quoted(&node.name));
    }
    if let Some(value) = &node.value {
        let _ = write!(line, " value={}", quoted(value));
    }
    if let Some(options) = &node.options {
        let labels = options
            .labels
            .iter()
            .take(6)
            .map(|label| quoted(label))
            .collect::<Vec<_>>()
            .join("|");
        let _ = write!(line, " options={labels} (count={})", options.count);
    }
    for (enabled, label) in [
        (node.focused, " focused"),
        (node.disabled, " disabled"),
        (node.checked, " checked"),
        (node.interactive && !node.in_viewport, " (offscreen)"),
    ] {
        if enabled {
            line.push_str(label);
        }
    }
    line.push('\n');
    line
}

fn quoted(value: &str) -> String {
    let safe = Sanitizer::sanitize_text(value, 2_048).0;
    serde_json::Value::String(safe).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(role: &str, name: &str, parent_index: Option<usize>) -> A11yCandidate {
        A11yCandidate {
            node: A11yNode {
                ref_id: String::new(),
                role: role.into(),
                name: name.into(),
                value: None,
                description: None,
                focused: false,
                disabled: false,
                interactive: role == "button",
                in_viewport: true,
                rendered: true,
                checked: false,
                options: None,
                parent_index,
            },
            ignored: false,
        }
    }

    #[test]
    fn compact_view_prioritizes_dialogs_and_publishes_only_interactive_refs() {
        let outside = node("heading", "outside", None).node;
        let dialog = node("dialog", "Confirm", None).node;
        let mut button = node("button", "OK", Some(1)).node;
        button.ref_id = "e1-2".into();
        let text = node("StaticText", "OK", Some(2)).node;
        let result = render_compact(&[outside, dialog, button, text], ObserveView::Viewport, 2, 500);
        assert_eq!(result.content, "dialog \"Confirm\"\n  [e1-2] button \"OK\"\n");
        assert_eq!(result.references, ["e1-2"]);
        assert!(!result.truncated);
    }

    #[test]
    fn preserves_actions_and_remaps_through_removed_parents() {
        let mut ignored = node("main", "ignored", Some(0));
        ignored.ignored = true;
        let nodes = vec![
            node("main", "Workspace", None),
            ignored,
            node("generic", "", Some(1)),
            node("button", "Open", Some(2)),
            node("StaticText", "Open", Some(3)),
            node("StaticText", "Independent", Some(2)),
            node("LineBreak", "", Some(0)),
        ];
        let (limited, truncated) = compress_a11y(nodes.clone(), 2);
        assert!(truncated);
        assert_eq!(limited[1].parent_index, Some(0));
        let (compressed, truncated) = compress_a11y(nodes, 3);
        assert!(!truncated);
        assert_eq!(
            compressed.iter().map(|node| node.name.as_str()).collect::<Vec<_>>(),
            ["Workspace", "Open", "Independent"]
        );
        assert_eq!(compressed[2].parent_index, Some(0));
    }
}
