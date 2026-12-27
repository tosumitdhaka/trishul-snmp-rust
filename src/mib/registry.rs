//! Symbol/OID indexes
//!
//! The in-memory indexes built over loaded module records: symbol → OID,
//! node OID → (module, symbol), and the optional sidecar accelerator
//! (`oid_index.json`). `lookup_oid` implements the longest-prefix semantics
//! and `display_symbolic` the user-facing `.0`-scalar
//! display policy.

use std::collections::{BTreeMap, HashMap};

use crate::error::TranslationError;
use crate::mib::model::{MibModuleRecord, MibNode, MibTypeRecord};
use crate::types::oid::Oid;
use crate::types::varbind::OidMatch;

/// Value-rendering metadata for an object owning a binding OID:
/// the ordered label→number mapping for INTEGER/BITS
/// inline constraints, the SMIv2 UNITS clause, and the SYNTAX name. All three
/// are `None` when the source module did not provide them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeValueMetadata {
    /// Label→number map (INTEGER/BITS inline constraints).
    pub enums: Option<BTreeMap<String, i64>>,
    /// SMIv2 UNITS clause.
    pub units: Option<String>,
    /// SYNTAX name.
    pub syntax: Option<String>,
}

/// A sidecar `oid_index.json` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidIndexEntry {
    /// Module owning the accelerated OID.
    pub module: String,
    /// Symbol within the module.
    pub symbol: String,
}

/// In-memory indexes over loaded MIB modules.
#[derive(Debug)]
pub(crate) struct RegistryInner {
    modules: BTreeMap<String, MibModuleRecord>,
    /// `(module, symbol)` → node OID (objects + notifications).
    symbol_oids: HashMap<(String, String), Oid>,
    /// Node OID → `(module, symbol)` (the reference's `_exact_oid_index`).
    node_oids: BTreeMap<Oid, (String, String)>,
    /// Sidecar accelerator OID → `(module, symbol)` (the reference's
    /// `_oid_index`).
    oid_index: BTreeMap<Oid, OidIndexEntry>,
}

impl RegistryInner {
    /// Builds the indexes over the loaded modules.
    pub(crate) fn new(
        modules: BTreeMap<String, MibModuleRecord>,
        oid_index: BTreeMap<Oid, OidIndexEntry>,
    ) -> Self {
        let mut symbol_oids = HashMap::new();
        let mut node_oids = BTreeMap::new();
        for record in modules.values() {
            for node in record.iter_nodes() {
                symbol_oids.insert((record.module.clone(), node.name.clone()), node.oid.clone());
                node_oids.insert(node.oid.clone(), (record.module.clone(), node.name.clone()));
            }
        }
        Self {
            modules,
            symbol_oids,
            node_oids,
            oid_index,
        }
    }

    /// The loaded module records.
    pub(crate) fn modules(&self) -> &BTreeMap<String, MibModuleRecord> {
        &self.modules
    }

    /// Resolves `MODULE::symbol` to the node's numeric OID.
    pub(crate) fn resolve_node_oid(
        &self,
        module: &str,
        symbol: &str,
    ) -> Result<Oid, TranslationError> {
        self.symbol_oids
            .get(&(module.to_string(), symbol.to_string()))
            .cloned()
            .ok_or_else(|| {
                TranslationError::UnknownSymbol(format!(
                    "Unknown symbolic target: {module}::{symbol}"
                ))
            })
    }

    /// Returns an object or notification node by exact module/symbol.
    pub(crate) fn resolve_node(&self, module: &str, symbol: &str) -> Option<&MibNode> {
        let record = self.modules.get(module)?;
        record
            .objects
            .get(symbol)
            .or_else(|| record.notifications.get(symbol))
    }

    /// Returns a type record from the local module or imported modules.
    /// The first import that names `type_name` decides
    /// (a missing record there yields `None`, exactly like the reference).
    pub(crate) fn resolve_type(&self, module: &str, type_name: &str) -> Option<&MibTypeRecord> {
        let record = self.modules.get(module)?;
        if let Some(type_record) = record.types.get(type_name) {
            return Some(type_record);
        }
        for (imported_module, names) in &record.imports {
            if names.iter().any(|name| name == type_name) {
                return self
                    .modules
                    .get(imported_module)
                    .and_then(|imported| imported.types.get(type_name));
            }
        }
        None
    }

    /// Finds the closest known object for `oid`:
    /// exact match first (sidecar accelerator, then the node index), then
    /// longest-prefix match, then `UnknownOidError`.
    pub(crate) fn lookup_oid(&self, oid: &Oid) -> Result<OidMatch, TranslationError> {
        if let Some(node) = self.lookup_exact(oid) {
            return Ok(Self::match_for_node(oid, node, Vec::new()));
        }

        let arcs = oid.arcs();
        for prefix_len in (1..arcs.len()).rev() {
            let prefix = Oid::from_arcs_unchecked(&arcs[..prefix_len]);
            if let Some(node) = self.lookup_exact(&prefix) {
                let suffix = arcs[prefix_len..].to_vec();
                return Ok(Self::match_for_node(oid, node, suffix));
            }
        }
        Err(TranslationError::UnknownOid(format!(
            "Unknown numeric OID: {}",
            oid.display()
        )))
    }

    /// Renders a numeric OID using the user-facing symbolic display policy.
    pub(crate) fn display_symbolic(&self, oid: &Oid) -> Result<String, TranslationError> {
        let match_ = self.lookup_oid(oid)?;
        Ok(self.display_symbolic_from_match(&match_))
    }

    /// Renders a resolved OID match without cloning `OidMatch` in the common case.
    pub(crate) fn display_symbolic_from_match(&self, match_: &OidMatch) -> String {
        let arcs = match_.oid.arcs();
        if match_.suffix.is_empty()
            && match_.object_type.as_deref() == Some("OBJECT IDENTIFIER")
            && arcs.last() == Some(&0)
        {
            let parent_oid = Oid::from_arcs_unchecked(&arcs[..arcs.len() - 1]);
            if let Some(parent) = self
                .node_oids
                .get(&parent_oid)
                .and_then(|(module, symbol)| self.resolve_node(module, symbol))
                && parent.object_type == "OBJECT-TYPE"
                && parent.nodetype.as_deref() == Some("scalar")
            {
                return format!("{}::{}.0", parent.module, parent.name);
            }
        }
        match_.symbolic()
    }

    /// Resolves value-rendering metadata for the object owning `oid`.
    /// `None` when no object matches.
    pub(crate) fn lookup_metadata(&self, oid: &Oid) -> Option<NodeValueMetadata> {
        let match_ = self.lookup_oid(oid).ok()?;
        let node = self.resolve_node(&match_.module, &match_.symbol)?;
        Some(NodeValueMetadata {
            enums: node.enums.clone(),
            units: node.units.clone(),
            syntax: node.syntax.clone(),
        })
    }

    /// Iterates object nodes, optionally filtered by module and object type.
    pub(crate) fn iter_objects<'a>(
        &'a self,
        module: Option<&str>,
        type_filter: Option<&str>,
    ) -> impl Iterator<Item = &'a MibNode> {
        self.modules
            .iter()
            .filter(move |(mod_name, _)| module.is_none_or(|m| mod_name.as_str() == m))
            .flat_map(move |(_, record)| record.objects.values())
            .filter(move |node| type_filter.is_none_or(|filter| node.object_type == filter))
    }

    /// Iterates notification nodes, optionally filtered by module.
    pub(crate) fn iter_notifications<'a>(
        &'a self,
        module: Option<&str>,
    ) -> impl Iterator<Item = &'a MibNode> {
        self.modules
            .iter()
            .filter(move |(mod_name, _)| module.is_none_or(|m| mod_name.as_str() == m))
            .flat_map(move |(_, record)| record.notifications.values())
    }

    /// Case-insensitive substring search over node names and descriptions.
    pub(crate) fn search(
        &self,
        query: &str,
        module: Option<&str>,
        type_filter: Option<&str>,
        limit: usize,
    ) -> Vec<&MibNode> {
        if limit == 0 {
            return Vec::new();
        }
        let needle = query.to_lowercase();
        let mut results = Vec::new();
        for (mod_name, record) in &self.modules {
            if module.is_some_and(|m| mod_name != m) {
                continue;
            }
            let mut candidates: Vec<&MibNode> = Vec::new();
            if type_filter != Some("NOTIFICATION-TYPE") {
                candidates.extend(record.objects.values());
            }
            if type_filter != Some("OBJECT-TYPE") {
                candidates.extend(record.notifications.values());
            }
            for node in candidates {
                if type_filter.is_some_and(|filter| node.object_type != filter) {
                    continue;
                }
                let name_match = node.name.to_lowercase().contains(&needle);
                let description_match = node
                    .description
                    .as_deref()
                    .is_some_and(|d| d.to_lowercase().contains(&needle));
                if name_match || description_match {
                    results.push(node);
                    if results.len() >= limit {
                        return results;
                    }
                }
            }
        }
        results
    }

    /// Exact lookup through the sidecar accelerator first, then the node index.
    fn lookup_exact(&self, oid: &Oid) -> Option<&MibNode> {
        if let Some(entry) = self.oid_index.get(oid) {
            return self.resolve_node(&entry.module, &entry.symbol);
        }
        self.node_oids
            .get(oid)
            .and_then(|(module, symbol)| self.resolve_node(module, symbol))
    }

    /// Builds the `OidMatch` view for a resolved node.
    fn match_for_node(oid: &Oid, node: &MibNode, suffix: Vec<u32>) -> OidMatch {
        OidMatch {
            oid: oid.clone(),
            module: node.module.clone(),
            symbol: node.name.clone(),
            matched_oid: node.oid.clone(),
            suffix,
            class_name: Some(node.class_name.clone()),
            object_type: Some(node.object_type.clone()),
            nodetype: node.nodetype.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::mib::model::normalize_module_payload;
    use crate::mib::model::tests::test_base_module;

    fn sample_registry() -> RegistryInner {
        let mut payload = test_base_module("SAMPLE-MIB", &json!({}));
        payload["objects"] = json!({
            "sampleScalar": {
                "oid": "1.3.6.1.4.1.99999.1",
                "class": "objecttype",
                "object_type": "OBJECT-TYPE",
                "nodetype": "scalar",
                "syntax": "Integer32",
                "units": "items",
                "enums": {"ok": 1, "fail": 2},
                "description": "Sample scalar counter"
            }
        });
        let record = normalize_module_payload(&payload, Path::new("SAMPLE-MIB.json")).unwrap();
        let mut modules = BTreeMap::new();
        modules.insert("SAMPLE-MIB".to_string(), record);
        RegistryInner::new(modules, BTreeMap::new())
    }

    #[test]
    fn registry_resolves_symbols_longest_prefix_and_metadata() {
        let reg = sample_registry();
        let node_oid = reg.resolve_node_oid("SAMPLE-MIB", "sampleScalar").unwrap();
        assert_eq!(node_oid.display(), "1.3.6.1.4.1.99999.1");
        assert!(reg.resolve_node_oid("SAMPLE-MIB", "missing").is_err());

        let instance_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, 0]).unwrap();
        let matched = reg.lookup_oid(&instance_oid).unwrap();
        assert_eq!(matched.symbolic(), "SAMPLE-MIB::sampleScalar.0");
        assert_eq!(
            reg.display_symbolic(&instance_oid).unwrap(),
            "SAMPLE-MIB::sampleScalar.0"
        );

        let meta = reg.lookup_metadata(&instance_oid).unwrap();
        assert_eq!(meta.units.as_deref(), Some("items"));
        assert_eq!(meta.syntax.as_deref(), Some("Integer32"));
        assert_eq!(meta.enums.unwrap().get("ok"), Some(&1));

        let hits = reg.search("counter", Some("SAMPLE-MIB"), None, 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "sampleScalar");
    }

    fn registry_with_long_oids() -> RegistryInner {
        let mut payload = test_base_module("LONG-MIB", &json!({}));
        let ancestor = [1, 3, 6, 1, 4, 1, 99999, 1];
        let descendant = [1, 3, 6, 1, 4, 1, 99999, 1, 7, 8, 9, 10];
        let node = |arcs: &[u32]| {
            json!({
                "oid": Oid::from_arcs(arcs).unwrap().display(),
                "class": "objecttype",
                "object_type": "OBJECT-TYPE",
                "nodetype": "column",
                "syntax": "Integer32"
            })
        };
        payload["objects"] = json!({
            "ancestor": node(&ancestor),
            "descendantA": node(&descendant),
            "descendantB": node(&descendant)
        });
        for len in [13, 32, 128] {
            let mut exact = vec![1, 3, 6, 1, 4, 1, 99999, 2, len as u32];
            exact.resize(len, 7);
            payload["objects"][format!("exact{len}")] = node(&exact);
        }
        let record = normalize_module_payload(&payload, Path::new("LONG-MIB.json")).unwrap();
        let mut modules = BTreeMap::new();
        modules.insert("LONG-MIB".to_string(), record);
        RegistryInner::new(modules, BTreeMap::new())
    }

    #[test]
    fn registry_long_oid_lookup_and_sidecar_precedence() {
        let mut reg = registry_with_long_oids();
        let ancestor = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap();
        let descendant = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, 7, 8, 9, 10]).unwrap();
        let node_symbol = reg.lookup_oid(&descendant).unwrap().symbol;
        let sidecar_symbol = if node_symbol == "descendantA" {
            "descendantB"
        } else {
            "descendantA"
        };
        reg.oid_index.insert(
            descendant.clone(),
            OidIndexEntry {
                module: "LONG-MIB".into(),
                symbol: sidecar_symbol.into(),
            },
        );
        let sidecar_exact = reg.lookup_oid(&descendant).unwrap();
        assert_eq!(sidecar_exact.symbol, sidecar_symbol);
        assert_eq!(sidecar_exact.matched_oid, descendant);
        assert!(sidecar_exact.suffix.is_empty());

        for len in [13, 14, 32, 128] {
            let mut arcs = descendant.arcs().to_vec();
            arcs.resize(len, 42);
            let query = Oid::from_arcs(&arcs).unwrap();
            let matched = reg.lookup_oid(&query).unwrap();
            assert_eq!(matched.oid, query);
            assert_eq!(matched.matched_oid, descendant);
            assert_eq!(matched.module, "LONG-MIB");
            assert_eq!(matched.symbol, sidecar_symbol);
            assert_eq!(matched.suffix, arcs[descendant.arcs().len()..]);
            assert_eq!(matched.class_name.as_deref(), Some("objecttype"));
            assert_eq!(matched.object_type.as_deref(), Some("OBJECT-TYPE"));
            assert_eq!(matched.nodetype.as_deref(), Some("column"));

            arcs[6] = 99998;
            let miss = Oid::from_arcs(&arcs).unwrap();
            assert!(matches!(
                reg.lookup_oid(&miss),
                Err(TranslationError::UnknownOid(_))
            ));
        }

        for len in [13, 32, 128] {
            let mut arcs = vec![1, 3, 6, 1, 4, 1, 99999, 2, len as u32];
            arcs.resize(len, 7);
            let exact = Oid::from_arcs(&arcs).unwrap();
            let matched = reg.lookup_oid(&exact).unwrap();
            assert_eq!(matched.oid, exact);
            assert_eq!(matched.matched_oid, exact);
            assert_eq!(matched.symbol, format!("exact{len}"));
            assert!(matched.suffix.is_empty());
        }

        // A dangling sidecar entry takes precedence over the same-key node
        // index, so the lookup must fall back to the shorter ancestor.
        reg.oid_index.get_mut(&descendant).unwrap().symbol = "missing".into();
        let matched = reg.lookup_oid(&descendant).unwrap();
        assert_eq!(matched.matched_oid, ancestor);
        assert_eq!(matched.symbol, "ancestor");
        assert_eq!(matched.suffix, descendant.arcs()[ancestor.arcs().len()..]);
        let mut long = descendant.arcs().to_vec();
        long.resize(128, 42);
        let matched = reg.lookup_oid(&Oid::from_arcs(&long).unwrap()).unwrap();
        assert_eq!(matched.matched_oid, ancestor);
        assert_eq!(matched.symbol, "ancestor");
        assert_eq!(matched.suffix, long[ancestor.arcs().len()..]);
    }
}
