use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::model::VaultDb;

/// Maximum hierarchical folder nesting depth permitted across parsing and mutation.
pub const MAX_FOLDER_DEPTH: usize = 16;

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
        let mut total = 0usize;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            total = total.saturating_add(node.entry_uuids.len());
            for child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        total
    }

    /// Collects all unique entry UUIDs across this node and all descendant nodes in traversal order.
    pub fn collect_unique_entry_uuids(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            for uuid in &node.entry_uuids {
                if seen.insert(uuid.as_str()) {
                    out.push(uuid.clone());
                }
            }
            for child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        out
    }

    /// Returns the count of deduplicated entry UUIDs across this node and all descendant nodes.
    pub fn unique_entry_count(&self) -> usize {
        let mut seen = HashSet::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            for uuid in &node.entry_uuids {
                seen.insert(uuid.as_str());
            }
            for child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        seen.len()
    }
}

impl Drop for FolderNode {
    fn drop(&mut self) {
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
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

/// Normalizes a DB v3 group name by trimming `/`-separated segments and dropping empty segments
/// **without** truncating nesting depth. Use this for lossless deduplication and import keys;
/// use [`parse_group_path`] when building depth-bounded folder trees.
pub fn normalize_group_path_lossless(raw_name: &str) -> String {
    let mut out = String::new();
    for segment in raw_name.split('/').map(str::trim).filter(|s| !s.is_empty()) {
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(segment);
    }
    out
}

/// Counts non-empty trimmed `/`-separated segments, saturating at `MAX_FOLDER_DEPTH + 1`.
pub fn group_path_depth(raw_name: &str) -> usize {
    raw_name
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .take(MAX_FOLDER_DEPTH + 1)
        .count()
}

pub(crate) fn group_path_depth_exceeds_max(raw_name: &str) -> bool {
    group_path_depth(raw_name) > MAX_FOLDER_DEPTH
}

/// Splits a DB v3 group name on `/`, removes empty or whitespace-only segments, and truncates
/// deeply nested paths to [`MAX_FOLDER_DEPTH`] to prevent memory amplification or deep trees.
pub fn parse_group_path(raw_name: &str) -> Vec<String> {
    raw_name
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .take(MAX_FOLDER_DEPTH)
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
                    group_uuids: Vec::new(),
                    entry_uuids: Vec::new(),
                    children: BTreeMap::new(),
                }
            });
        }

        current
    }

    fn into_folder_nodes(mut self) -> Vec<FolderNode> {
        enum BuildFrame {
            Enter(BuilderNode),
            Assemble {
                name: String,
                full_path: String,
                group_uuids: Vec<String>,
                entry_uuids: Vec<String>,
                child_count: usize,
            },
        }

        let root_children = std::mem::take(&mut self.children);
        let root_count = root_children.len();
        let mut stack: Vec<BuildFrame> = Vec::with_capacity(root_count);
        for child in root_children.into_values().rev() {
            stack.push(BuildFrame::Enter(child));
        }

        let mut results: Vec<FolderNode> = Vec::with_capacity(root_count);
        while let Some(frame) = stack.pop() {
            match frame {
                BuildFrame::Enter(mut node) => {
                    let children = std::mem::take(&mut node.children);
                    let child_count = children.len();
                    stack.push(BuildFrame::Assemble {
                        name: std::mem::take(&mut node.name),
                        full_path: std::mem::take(&mut node.full_path),
                        group_uuids: std::mem::take(&mut node.group_uuids),
                        entry_uuids: std::mem::take(&mut node.entry_uuids),
                        child_count,
                    });
                    for child in children.into_values().rev() {
                        stack.push(BuildFrame::Enter(child));
                    }
                }
                BuildFrame::Assemble {
                    name,
                    full_path,
                    group_uuids,
                    entry_uuids,
                    child_count,
                } => {
                    let start = results.len().saturating_sub(child_count);
                    let children = results.split_off(start);
                    results.push(FolderNode {
                        name,
                        full_path,
                        group_uuids,
                        entry_uuids,
                        children,
                    });
                }
            }
        }

        results
    }
}

impl Drop for BuilderNode {
    fn drop(&mut self) {
        let mut stack: Vec<BuilderNode> = std::mem::take(&mut self.children).into_values().collect();
        while let Some(mut node) = stack.pop() {
            stack.extend(std::mem::take(&mut node.children).into_values());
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
