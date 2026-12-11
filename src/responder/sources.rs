//! ResponderSource trait, InMemoryObjectSource, CallbackObjectSource.

use crate::util::RwLockExt;
use std::collections::BTreeMap;
#[cfg(feature = "mib")]
use std::net::Ipv4Addr;
use std::ops::Bound;
use std::sync::{Arc, RwLock};

use crate::error::Error;
#[cfg(feature = "mib")]
use crate::error::TranslationError;
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
use crate::responder::rules::SimulationRule;
#[cfg(feature = "mib")]
use crate::responder::rules::{
    CounterRule, CounterValueType, RandomNumericRule, RandomValueType, UptimeRule,
};
use crate::target::{IntoTarget, Target};
#[cfg(feature = "mib")]
use crate::time::{Clock, Rng};
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;

/// One stored object: a literal value or a dynamic rule.
pub enum ObjectValue {
    /// A fixed value.
    Static(SnmpValue),
    /// A simulation rule evaluated on every read.
    Rule(Box<dyn SimulationRule>),
}

impl ObjectValue {
    fn value(&self) -> SnmpValue {
        match self {
            Self::Static(value) => value.clone(),
            Self::Rule(rule) => rule.get_value(),
        }
    }
}

/// `(target, value-or-rule)` input pair.
pub type ObjectInput = (Target, ObjectValue);

/// Protocol for read-only responder lookup sources.
pub trait ResponderSource: Send + Sync {
    /// Return the exact value for `oid`, or `None` when missing.
    fn lookup_exact(&self, oid: &Oid) -> Option<SnmpValue>;

    /// Return the next lexicographic OID/value pair strictly after `oid`.
    fn lookup_next(&self, oid: &Oid) -> Option<(Oid, SnmpValue)>;

    /// Append up to `max` consecutive lexicographic OID/value pairs strictly
    /// after `oid` into `out` (default falls back to `lookup_next`).
    fn lookup_next_many(&self, oid: &Oid, max: usize, out: &mut Vec<(Oid, SnmpValue)>) {
        let mut cursor = oid.clone();
        for _ in 0..max {
            let Some((next_oid, value)) = self.lookup_next(&cursor) else {
                break;
            };
            cursor = next_oid.clone();
            out.push((next_oid, value));
        }
    }
}

/// Mutable in-memory object source for responder and simulator use.
pub struct InMemoryObjectSource {
    #[cfg(feature = "mib")]
    bundle: Option<MibBundle>,
    objects: RwLock<BTreeMap<Oid, ObjectValue>>,
}

impl InMemoryObjectSource {
    /// Creates a source seeded with `objects`.
    pub fn new(
        #[cfg(feature = "mib")] bundle: Option<MibBundle>,
        objects: Vec<ObjectInput>,
    ) -> Result<Self, Error> {
        let source = Self {
            #[cfg(feature = "mib")]
            bundle,
            objects: RwLock::new(BTreeMap::new()),
        };
        source.set_objects(objects)?;
        Ok(source)
    }

    fn resolve(&self, target: &Target) -> Result<Oid, Error> {
        #[cfg(feature = "mib")]
        {
            crate::mib::normalize_target(target, self.bundle.as_ref())
        }
        #[cfg(not(feature = "mib"))]
        {
            match target {
                Target::Numeric(oid) => Ok(oid.clone()),
                Target::Symbolic { .. } => Err(Error::InvalidInput(format!(
                    "symbolic target '{target}' requires the `mib` feature"
                ))),
            }
        }
    }

    /// Insert or replace an object value or rule and return its normalized OID.
    pub fn set_object(&self, target: impl IntoTarget, value: ObjectValue) -> Result<Oid, Error> {
        let target = target.try_into_target()?;
        let oid = self.resolve(&target)?;
        self.objects.write_unpoisoned().insert(oid.clone(), value);
        Ok(oid)
    }

    /// Insert or replace multiple object values or rules.
    pub fn set_objects(&self, objects: Vec<ObjectInput>) -> Result<Vec<Oid>, Error> {
        objects
            .into_iter()
            .map(|(target, value)| self.set_object(target, value))
            .collect()
    }

    /// Delete an object value when present.
    pub fn delete_object(&self, target: impl IntoTarget) -> Result<bool, Error> {
        let target = target.try_into_target()?;
        let oid = self.resolve(&target)?;
        Ok(self.objects.write_unpoisoned().remove(&oid).is_some())
    }

    /// Remove all stored objects.
    pub fn clear(&self) {
        self.objects.write_unpoisoned().clear();
    }

    /// Stored OIDs in lexicographic order.
    #[must_use]
    pub fn oids(&self) -> Vec<Oid> {
        self.objects.read_unpoisoned().keys().cloned().collect()
    }

    /// The bundle used to resolve symbolic `set_object` targets.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn bundle(&self) -> Option<&MibBundle> {
        self.bundle.as_ref()
    }

    /// Generate a populated source from bundle objects with sensible default values.
    #[cfg(feature = "mib")]
    pub fn from_bundle(
        bundle: MibBundle,
        max_instances: u32,
        include_deprecated: bool,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> Result<Self, Error> {
        let source = Self::new(Some(bundle.clone()), Vec::new())?;
        {
            let mut objects = source.objects.write_unpoisoned();
            for node in bundle.iter_objects(None, None) {
                if node.max_access.as_deref() == Some("not-accessible") {
                    continue;
                }
                if node.status.as_deref() == Some("obsolete") {
                    continue;
                }
                if !include_deprecated && node.status.as_deref() == Some("deprecated") {
                    continue;
                }
                match node.nodetype.as_deref() {
                    Some("scalar") => {
                        let mut arcs = node.oid.arcs().to_vec();
                        arcs.push(0);
                        let oid = Oid::from_arcs(&arcs).map_err(TranslationError::InvalidOid)?;
                        objects.insert(oid, default_value(node.syntax.as_deref(), 0, &clock, &rng));
                    }
                    Some("column") => {
                        for instance in 1..=max_instances {
                            let mut arcs = node.oid.arcs().to_vec();
                            arcs.push(instance);
                            let oid =
                                Oid::from_arcs(&arcs).map_err(TranslationError::InvalidOid)?;
                            objects.insert(
                                oid,
                                default_value(node.syntax.as_deref(), instance, &clock, &rng),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(source)
    }
}

impl ResponderSource for InMemoryObjectSource {
    fn lookup_exact(&self, oid: &Oid) -> Option<SnmpValue> {
        let objects = self.objects.read_unpoisoned();
        objects.get(oid).map(ObjectValue::value)
    }

    fn lookup_next(&self, oid: &Oid) -> Option<(Oid, SnmpValue)> {
        let objects = self.objects.read_unpoisoned();
        objects
            .range::<Oid, _>((Bound::Excluded(oid), Bound::Unbounded))
            .next()
            .map(|(next_oid, value)| (next_oid.clone(), value.value()))
    }

    fn lookup_next_many(&self, oid: &Oid, max: usize, out: &mut Vec<(Oid, SnmpValue)>) {
        if max == 0 {
            return;
        }
        let objects = self.objects.read_unpoisoned();
        for (next_oid, value) in objects
            .range::<Oid, _>((Bound::Excluded(oid), Bound::Unbounded))
            .take(max)
        {
            out.push((next_oid.clone(), value.value()));
        }
    }
}

/// Callback-backed responder source for dynamic simulation.
pub struct CallbackObjectSource {
    exact_lookup: Arc<ExactLookup>,
    next_lookup: Arc<NextLookup>,
}

type ExactLookup = dyn Fn(&Oid) -> Option<SnmpValue> + Send + Sync;
type NextLookup = dyn Fn(&Oid) -> Option<(Oid, SnmpValue)> + Send + Sync;

impl CallbackObjectSource {
    /// Creates a source delegating both lookups to the closures.
    #[must_use]
    pub fn new<E, N>(exact_lookup: E, next_lookup: N) -> Self
    where
        E: Fn(&Oid) -> Option<SnmpValue> + Send + Sync + 'static,
        N: Fn(&Oid) -> Option<(Oid, SnmpValue)> + Send + Sync + 'static,
    {
        Self {
            exact_lookup: Arc::new(exact_lookup),
            next_lookup: Arc::new(next_lookup),
        }
    }
}

impl ResponderSource for CallbackObjectSource {
    fn lookup_exact(&self, oid: &Oid) -> Option<SnmpValue> {
        (self.exact_lookup)(oid)
    }

    fn lookup_next(&self, oid: &Oid) -> Option<(Oid, SnmpValue)> {
        (self.next_lookup)(oid)
    }
}

#[cfg(feature = "mib")]
fn default_value(
    syntax: Option<&str>,
    instance: u32,
    clock: &Arc<dyn Clock>,
    rng: &Arc<dyn Rng>,
) -> ObjectValue {
    let Some(syntax) = syntax else {
        return ObjectValue::Static(SnmpValue::OctetString(Vec::new()));
    };
    let base = syntax.split('(').next().unwrap_or_default().trim();
    match base {
        "Counter32" | "ZeroBasedCounter32" => ObjectValue::Rule(Box::new(
            CounterRule::new(0, 1, CounterValueType::Counter32)
                .expect("default counter start is below the modulus"),
        )),
        "Counter64" | "ZeroBasedCounter64" | "CounterBasedGauge64" => ObjectValue::Rule(Box::new(
            CounterRule::new(0, 1, CounterValueType::Counter64)
                .expect("default counter start is below the modulus"),
        )),
        "Gauge32" | "Unsigned32" => ObjectValue::Rule(Box::new(RandomNumericRule::new(
            0,
            1000,
            RandomValueType::Gauge32,
            Arc::clone(rng),
        ))),
        "TimeTicks" | "TimeStamp" | "TimeInterval" => {
            ObjectValue::Rule(Box::new(UptimeRule::new(Arc::clone(clock))))
        }
        "IpAddress" => ObjectValue::Static(SnmpValue::IpAddress(Ipv4Addr::UNSPECIFIED)),
        "Integer32" | "Integer" | "InterfaceIndex" | "TruthValue" | "RowStatus" | "StorageType"
        | "ColumnStatus" => ObjectValue::Static(SnmpValue::Integer(
            i32::try_from(instance).unwrap_or(i32::MAX),
        )),
        _ => ObjectValue::Static(SnmpValue::OctetString(Vec::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_source_crud_and_next_lookup() {
        let o1 = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap();
        let o2 = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();
        let src = InMemoryObjectSource::new(
            #[cfg(feature = "mib")]
            None,
            vec![(
                Target::from(&o1),
                ObjectValue::Static(SnmpValue::Integer(1)),
            )],
        )
        .unwrap();

        src.set_object(
            Target::from(&o2),
            ObjectValue::Static(SnmpValue::TimeTicks(42)),
        )
        .unwrap();

        assert_eq!(src.lookup_exact(&o1), Some(SnmpValue::Integer(1)));
        assert_eq!(
            src.lookup_next(&Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1]).unwrap()),
            Some((o1.clone(), SnmpValue::Integer(1)))
        );
        let mut out = Vec::new();
        src.lookup_next_many(&o1, 2, &mut out);
        assert_eq!(out.len(), 1);
        assert!(src.delete_object(Target::from(&o1)).unwrap());
        assert!(!src.delete_object(Target::from(&o1)).unwrap());
        assert_eq!(src.oids(), vec![o2]);
        src.clear();
        assert!(src.oids().is_empty());
    }

    #[test]
    fn callback_source_delegates_lookups() {
        let o = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap();
        let src = CallbackObjectSource::new(
            |oid| (oid.arcs() == [1, 3, 6, 1, 2, 1, 1, 1, 0]).then_some(SnmpValue::Integer(9)),
            |oid| Some((oid.clone(), SnmpValue::Integer(10))),
        );
        assert_eq!(src.lookup_exact(&o), Some(SnmpValue::Integer(9)));
        assert_eq!(src.lookup_next(&o), Some((o, SnmpValue::Integer(10))));
    }
}
