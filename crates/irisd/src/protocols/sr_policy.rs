//! Starts SR policies.

use iris_config::more::{MoreProtoConfig, PolicyBinding, PolicyPath, PolicySegments};
use iris_core::{
    Binding, Candidate, Computation, PolicyKey, Protocol, SegmentKind, SegmentList, Segments,
};
use iris_srpolicy::{PathConfig, SrPolicyConfig, SrPolicyProtocol};

pub fn build(cfg: &MoreProtoConfig, paths: &[PolicyPath]) -> Box<dyn Protocol> {
    let name = cfg.name.clone();
    let paths = paths.iter().map(|p| {
        let lists = p.lists.iter().map(|(weight, segments)| SegmentList {
            weight: *weight,
            segments: match segments {
                PolicySegments::Labels(all) => Segments::Labels(all.clone()),
                PolicySegments::Sids(all) => Segments::Sids(all.clone()),
            },
        });
        let name = p
            .name
            .as_ref()
            .map_or(p.policy.clone(), |name| format!("{}/{name}", p.policy));
        PathConfig {
            key: PolicyKey {
                color: p.color,
                endpoint: p.endpoint,
            },
            discriminator: p.number,
            candidate: Candidate {
                name: Some(name),
                preference: p.preference,
                binding: match p.binding {
                    None => Binding::Any,
                    Some(PolicyBinding::Label(label)) => Binding::Label(label),
                    Some(PolicyBinding::Sid(sid)) => Binding::Sid(sid),
                },
                binding_only: p.binding_only,
                drop_if_invalid: p.drop_if_invalid,
                lists: lists.collect(),
                computed: p.computed.as_ref().map(|c| Computation {
                    kind: match c.srv6 {
                        true => SegmentKind::Sids,
                        false => SegmentKind::Labels,
                    },
                    exclude: c.groups.exclude.clone(),
                    include_any: c.groups.include_any.clone(),
                    include_all: c.groups.include_all.clone(),
                }),
            },
            headends: p.headends.clone(),
        }
    });
    Box::new(SrPolicyProtocol::new(SrPolicyConfig {
        name,
        table: cfg.table().into(),
        paths: paths.collect(),
    }))
}
