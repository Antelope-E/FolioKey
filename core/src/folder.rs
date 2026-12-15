use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::model::VaultDb;

/// Options controlling how [`build_folder_tree_with_options`] merges and sorts folder nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FolderTreeOptions {
    /// Merge segments that differ only in casing, keeping the first-seen display name.
    pub case_insensitive_merge: bool,
}

/// A node in the in-memory hierarchical folder view built from DB v3 group names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderNode {
    pub name: String,
    pub full_path: String,
    pub group_uuids: Vec<String>,
    pub entry_uuids: Vec<String>,
    pub children: Vec<FolderNode>,
}

impl FolderNode {
    /// Returns the total number of entry references in this node and all descendant nodes.
    pub fn total_entry_count(&self) -> usize {
        self.entry_uuids.len()
            + self
                .children
                .iter()
                .map(FolderNode::total_entry_count)
                .sum::<usize>()
    }

    /// Collects all unique entry UUIDs across this node and all descendant nodes in traversal order.
    pub fn collect_unique_entry_uuids(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        self.collect_unique_into(&mut seen, &mut out);
        out
    }

    /// Returns the count of deduplicated entry UUIDs across this node and all descendant nodes.
    pub fn unique_entry_count(&self) -> usize {
        let mut seen = HashSet::new();
        self.count_unique_into(&mut seen);
        seen.len()
    }

    fn collect_unique_into<'a>(&'a self, seen: &mut HashSet<&'a str>, out: &mut Vec<String>) {
        for uuid in &self.entry_uuids {
            if seen.insert(uuid.as_str()) {
                out.push(uuid.clone());
            }
        }
        for child in &self.children {
            child.collect_unique_into(seen, out);
        }
    }

    fn count_unique_into<'a>(&'a self, seen: &mut HashSet<&'a str>) {
        for uuid in &self.entry_uuids {
            seen.insert(uuid.as_str());
        }
        for child in &self.children {
            child.count_unique_into(seen);
        }
    }
}

/// Non-invasive virtual folder tree derived from [`VaultDb`] native `groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderTree {
    pub roots: Vec<FolderNode>,
    pub ungrouped_entry_uuids: Vec<String>,
}

impl FolderTree {
    /// Finds a folder node by slash-separated path (ignoring leading/trailing slashes and segment whitespace).
    pub fn find_node(&self, path: &str) -> Option<&FolderNode> {
        self.find_node_inner(path, false)
    }

    /// Finds a folder node by slash-separated path using case-insensitive segment matching.
    pub fn find_node_case_insensitive(&self, path: &str) -> Option<&FolderNode> {
        self.find_node_inner(path, true)
    }

    fn find_node_inner(&self, path: &str, case_insensitive: bool) -> Option<&FolderNode> {
        let segments = parse_group_path(path);
        let mut current_level = &self.roots;
        let mut found: Option<&FolderNode> = None;

        for segment in segments {
            let node = current_level.iter().find(|n| {
                if case_insensitive {
                    n.name.eq_ignore_ascii_case(&segment)
                        || n.name.to_lowercase() == segment.to_lowercase()
                } else {
                    n.name == segment
                }
            })?;
            found = Some(node);
            current_level = &node.children;
        }
        found
    }
}

/// Splits a DB v3 group name on `/` and removes empty or whitespace-only segments.
pub fn parse_group_path(raw_name: &str) -> Vec<String> {
    raw_name
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Default)]
struct BuilderNode {
    name: String,
    full_path: String,
    group_uuids: Vec<String>,
    entry_uuids: Vec<String>,
    children: BTreeMap<String, BuilderNode>,
}

impl BuilderNode {
    fn insert_path(&mut self, segments: &[String], case_insensitive: bool) -> &mut BuilderNode {
        let mut current = self;

        for segment in segments {
            let key = if case_insensitive {
                segment.to_lowercase()
            } else {
                segment.clone()
            };
            let parent_path = current.full_path.clone();

            current = current.children.entry(key).or_insert_with(|| {
                let full_path = if parent_path.is_empty() {
                    segment.clone()
                } else {
                    format!("{parent_path}/{segment}")
                };
                BuilderNode {
                    name: segment.clone(),
                    full_path,
                    ..Default::default()
                }
            });
        }

        current
    }

    fn into_folder_nodes(self) -> Vec<FolderNode> {
        self.children
            .into_values()
            .map(|child| FolderNode {
                name: child.name,
                full_path: child.full_path,
                group_uuids: child.group_uuids,
                entry_uuids: child.entry_uuids,
                children: child.children.into_values().map(Self::build_node).collect(),
            })
            .collect()
    }

    fn build_node(node: BuilderNode) -> FolderNode {
        FolderNode {
            name: node.name,
            full_path: node.full_path,
            group_uuids: node.group_uuids,
            entry_uuids: node.entry_uuids,
            children: node.children.into_values().map(Self::build_node).collect(),
        }
    }
}

/// Builds a virtual nested folder tree from a DB v3 [`VaultDb`] using default options.
pub fn build_folder_tree(db: &VaultDb) -> FolderTree {
    build_folder_tree_with_options(db, FolderTreeOptions::default())
}

/// Builds a virtual nested folder tree from a DB v3 [`VaultDb`] without mutating it.
///
/// Group names containing `/` (such as `"开发/云服务/阿里云"`) are expanded into nested nodes,
/// shared parent paths are merged automatically, empty segments are stripped, and entries without
/// any valid group membership are placed into `ungrouped_entry_uuids` (deduplicated).
pub fn build_folder_tree_with_options(db: &VaultDb, options: FolderTreeOptions) -> FolderTree {
    let mut root_builder = BuilderNode::default();
    let mut uuid_to_path: HashMap<String, Vec<String>> = HashMap::new();

    for group in &db.groups {
        if uuid_to_path.contains_key(&group.uuid) {
            continue;
        }
        let segments = parse_group_path(&group.name);
        if segments.is_empty() {
            continue;
        }
        let target = root_builder.insert_path(&segments, options.case_insensitive_merge);
        if !target.group_uuids.contains(&group.uuid) {
            target.group_uuids.push(group.uuid.clone());
        }
        uuid_to_path.insert(group.uuid.clone(), segments);
    }

    let mut ungrouped_seen = HashSet::new();
    let mut ungrouped_entry_uuids = Vec::new();
    for entry in &db.entries {
        let mut assigned = false;
        for group_uuid in &entry.groups {
            if let Some(segments) = uuid_to_path.get(group_uuid) {
                let target = root_builder.insert_path(segments, options.case_insensitive_merge);
                if !target.entry_uuids.contains(&entry.uuid) {
                    target.entry_uuids.push(entry.uuid.clone());
                }
                assigned = true;
            }
        }
        if !assigned && ungrouped_seen.insert(entry.uuid.clone()) {
            ungrouped_entry_uuids.push(entry.uuid.clone());
        }
    }

    FolderTree {
        roots: root_builder.into_folder_nodes(),
        ungrouped_entry_uuids,
    }
}
