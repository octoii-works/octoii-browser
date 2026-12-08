use crate::A11yNode;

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
                parent_index,
            },
            ignored: false,
        }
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
