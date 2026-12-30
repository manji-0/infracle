use super::{Fields, Resolver, Slot};
use crate::diag::Code;
use crate::model::*;
use crate::num::{parse_decimal, parse_hours, parse_percent, Ratio};
use infracle_syntax::ValueKind;
use num_traits::{Signed, Zero};

impl Resolver {
    pub(super) fn figures(&mut self, c: &Fields, has_sla: bool) -> Figures {
        let mtbf = self.hours(c, "mtbf", true);
        let mttr = self.hours(c, "mttr", false);
        let max_repair = self.hours(c, "maxRepair", false);
        if let (Some(mean), Some(bound)) = (&mttr, &max_repair) {
            if bound < mean {
                self.max_repair_below_mttr(c);
            }
        }
        Figures {
            sla: if has_sla {
                self.percent(c, "sla")
            } else {
                None
            },
            estimate: self.percent(c, "estimate"),
            mtbf_hours: mtbf,
            mttr_hours: mttr,
            max_repair_hours: max_repair,
        }
    }

    /// A `maxRepair` under the `mttr` of the same event: a repair that always ends by the bound
    /// cannot take longer on average. The fields are those after the type's defaults and any
    /// `override`, the values the checks read.
    fn max_repair_below_mttr(&mut self, c: &Fields) {
        let (Some(bound), Some(mean)) = (c.get("maxRepair"), c.get("mttr")) else {
            return;
        };
        let text = |slot: &Slot| match &slot.value.kind {
            ValueKind::Dur(t) => t.clone(),
            _ => String::new(),
        };
        self.err(
            Code::MaxRepairBelowMttr,
            bound.name_span,
            format!(
                "`maxRepair` {} is below `mttr` {}: a repair that always ends within `maxRepair` cannot take longer on average",
                text(bound),
                text(mean)
            ),
        );
    }

    pub(super) fn percent(&mut self, c: &Fields, name: &str) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Num(text) => parse_percent(text),
            _ => None,
        };
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a percentage between 0 and 100, such as 99.95"),
            );
        }
        parsed
    }

    /// A number greater than 0, such as 4 or 0.5.
    pub(super) fn positive(&mut self, c: &Fields, name: &str) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Num(text) => parse_decimal(text),
            _ => None,
        }
        .filter(|n| !n.is_zero());
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a number greater than 0, such as 4 or 0.5"),
            );
        }
        parsed
    }

    /// A number of 0 or more, such as 120 or 0.5.
    pub(super) fn amount(&mut self, c: &Fields, name: &str) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Num(text) => parse_decimal(text),
            _ => None,
        };
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a number of 0 or more, such as 120 or 0.5"),
            );
        }
        parsed
    }

    pub(super) fn hours(&mut self, c: &Fields, name: &str, nonzero: bool) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Dur(text) => parse_hours(text),
            _ => None,
        }
        .filter(|h| !h.is_negative() && (!nonzero || !h.is_zero()));
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a duration such as 45m, 60s, 8760h or 30d"),
            );
        }
        parsed
    }

    /// The `replication` field with its `maxLag`. A mode that is wrong for the role's members
    /// is for `check`, which knows them. An `async` role with no `maxLag` is valid: the loss of
    /// a failover to it is not decided (docs/rpo.md).
    pub(super) fn replication(&mut self, c: &Fields) -> Option<ReplicationClause> {
        let slot = c.get("replication")?;
        let word = self.word(c, "replication", Some(&["sync", "async", "none"]))?;
        let mode = match word.as_str() {
            "sync" => Replication::Sync,
            "none" => Replication::None,
            _ => match (c.get("maxLag"), self.hours(c, "maxLag", false)) {
                (None, _) => Replication::Async { max_lag: None },
                (Some(_), Some(max_lag)) => Replication::Async {
                    max_lag: Some(max_lag),
                },
                // A `maxLag` that is not a duration already has its error.
                (Some(_), None) => return None,
            },
        };
        Some(ReplicationClause {
            mode,
            span: slot.name_span,
        })
    }

    pub(super) fn needs(&mut self, c: &Fields) -> u32 {
        self.whole(c, "needs").unwrap_or(1)
    }

    pub(super) fn degraded_below(&mut self, c: &Fields) -> Option<DegradedBelow> {
        let members = self.whole(c, "degradedBelow")?;
        Some(DegradedBelow {
            members,
            span: c.get("degradedBelow")?.name_span,
        })
    }

    /// `replicas`, `spreadOver` and `acks` (docs/replicas.md). The last two without `replicas`,
    /// and `replicas` on a failover role, are `InvalidClause`.
    pub(super) fn replicas(&mut self, c: &Fields, needs: u32) -> Option<Replicas> {
        let spread = self.word(c, "spreadOver", None);
        let Some(slot) = c.get("replicas") else {
            if let Some(slot) = c.get("spreadOver") {
                self.err(
                    Code::InvalidClause,
                    slot.name_span,
                    "`spreadOver` applies to a role with `replicas`",
                );
            }
            if let Some(slot) = c.get("acks") {
                self.err(
                    Code::InvalidClause,
                    slot.name_span,
                    "`acks` applies to a role with `replicas`",
                );
            }
            return None;
        };
        let span = slot.name_span;
        // `replication` needs no check here: `check` refuses it on a role of several members.
        if c.get("mode").is_some() {
            self.err(
                Code::InvalidClause,
                span,
                "`replicas` does not go with `mode`: a failover role has one copy active",
            );
        }
        let acks = self.acks(c, needs);
        let count = self.whole(c, "replicas")?;
        Some(Replicas {
            count,
            acks,
            spread,
            span,
        })
    }

    /// `acks`: how many copies acknowledge a write, `needs` when it is not written. Only data has
    /// writes, and a role that is up with fewer copies than a write needs would refuse writes.
    fn acks(&mut self, c: &Fields, needs: u32) -> u32 {
        let Some(slot) = c.get("acks") else {
            return needs;
        };
        let Some(acks) = self.whole(c, "acks") else {
            return needs;
        };
        if c.get("replication").is_none() {
            self.err(
                Code::InvalidClause,
                slot.name_span,
                "`acks` says where a write is, so it applies to a role with `replication: \"sync\"`",
            );
        }
        if acks > needs {
            self.err(
                Code::InvalidClause,
                slot.name_span,
                format!("`acks` is {acks} but `needs` is {needs}: the role would be up while it cannot take a write; `needs` is the larger of what a read and a write need"),
            );
        }
        acks
    }

    /// `interchangeable` (docs/replicas.md): only where nothing else says how the members
    /// share the work.
    pub(super) fn interchangeable(&mut self, c: &Fields) -> bool {
        let flag = self.flag(c, "interchangeable") == Some(true);
        if flag {
            if let Some(other) = ["mode", "replicas"]
                .into_iter()
                .find(|f| c.get(f).is_some())
            {
                let span = c
                    .get("interchangeable")
                    .expect("the flag is written")
                    .name_span;
                self.err(
                    Code::InvalidClause,
                    span,
                    format!("`interchangeable` does not go with `{other}`, which says what each member holds"),
                );
            }
        }
        flag
    }

    /// A whole number of at least 1, such as `needs` and `degradedBelow` take.
    fn whole(&mut self, c: &Fields, name: &str) -> Option<u32> {
        let slot = c.get(name)?;
        let n = match &slot.value.kind {
            ValueKind::Num(text) if !text.contains('.') => {
                text.parse::<u32>().ok().filter(|&n| n >= 1)
            }
            _ => None,
        };
        if n.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a whole number of at least 1"),
            );
        }
        n
    }

    /// A string field, optionally one of a fixed set.
    pub(super) fn word(
        &mut self,
        c: &Fields,
        name: &str,
        allowed: Option<&[&str]>,
    ) -> Option<String> {
        let slot = c.get(name)?;
        let word = match &slot.value.kind {
            ValueKind::Str(s) => Some(s.clone()),
            _ => None,
        }
        .filter(|w| allowed.is_none_or(|a| a.contains(&w.as_str())));
        if word.is_none() {
            let hint = allowed.map_or("a quoted string".to_string(), |a| {
                format!(
                    "one of {}",
                    a.iter()
                        .map(|w| format!("\"{w}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes {hint}"),
            );
        }
        word
    }

    /// The `terraform` address of a `Guardrail`, which may repeat one another declaration writes:
    /// an SCP's guardrails carry its attachment's address, one per account, and a permissions
    /// boundary's the role's or the user's (docs/guardrail-import.md, Decision 15). `drift` tells
    /// them apart by their labels. It does not take the address from any other declaration.
    pub(super) fn terraform_shared(&mut self, c: &Fields) -> Option<TerraformRef> {
        let address = self.word(c, "terraform", None)?;
        let span = c.get("terraform")?.value.span;
        Some(TerraformRef {
            address,
            span,
            types: Vec::new(),
        })
    }

    /// The `terraform` address of a declaration. An address one declaration already wrote is an
    /// error, and the second declaration has none: `drift` reads each address once. The error
    /// goes on whichever of the two a later file of an `extends` chain wrote, since that file is
    /// the one to fix: a replaced declaration keeps the base's place in the order, so it can come
    /// first.
    ///
    /// The zone copies of one Transit Gateway attachment or route table share its address
    /// (docs/tgw-route-tables.md): a declaration may write an address another wrote when both are
    /// `partOf` the same network that a `Link` is also `partOf`, or when it is `partOf` the other
    /// (a gateway's default table).
    /// `drift` tells such declarations apart by their labels.
    pub(super) fn terraform(&mut self, c: &Fields, owner: &str) -> Option<TerraformRef> {
        let address = self.word(c, "terraform", None)?;
        let span = c.get("terraform")?.value.span;
        let part_of = self.part_of_written.clone();
        if let Some((first, first_span, first_part_of)) = self.terraform_seen.get(&address).cloned()
        {
            let copies = part_of
                .as_ref()
                .is_some_and(|p| self.link_parents.contains(p))
                && (part_of == first_part_of || part_of.as_deref() == Some(first.as_str()));
            if copies {
                return Some(TerraformRef {
                    address,
                    span,
                    types: Vec::new(),
                });
            }
            let shown = infracle_syntax::escape(&address);
            if self.chain_depth(first_span.file) < self.chain_depth(span.file) {
                self.err(
                    Code::InvalidClause,
                    first_span,
                    format!("`{shown}` is also the `terraform` address of `{owner}`"),
                );
            } else {
                self.err(
                    Code::InvalidClause,
                    span,
                    format!("`{shown}` is already the `terraform` address of `{first}`"),
                );
            }
            return None;
        }
        self.terraform_seen
            .insert(address.clone(), (owner.to_string(), span, part_of));
        Some(TerraformRef {
            address,
            span,
            types: Vec::new(),
        })
    }

    pub(super) fn flag(&mut self, c: &Fields, name: &str) -> Option<bool> {
        let slot = c.get(name)?;
        let flag = match &slot.value.kind {
            ValueKind::Bool(b) => Some(*b),
            _ => None,
        };
        if flag.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes true or false"),
            );
        }
        flag
    }
}
