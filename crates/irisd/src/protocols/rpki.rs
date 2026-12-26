//! Starts RPKI-to-Router.

use std::path::PathBuf;

use anyhow::Result;
use iris_auth::router_key;
use iris_config::RpkiProtoConfig;
use iris_core::Protocol;
use iris_rpki::{RpkiConfig, RpkiProtocol};
use iris_types::{AspaRecord, RouterKeyRecord};

use super::read_key;

pub fn build(r: &RpkiProtoConfig) -> Result<Box<dyn Protocol>> {
    let mut static_roas = Vec::with_capacity(r.static_roas.len());
    for entry in &r.static_roas {
        static_roas.push(entry.to_record()?);
    }
    let mut static_keys = Vec::with_capacity(r.router_keys.len());
    for (asn, file) in &r.router_keys {
        let (id, key) = read_key(file, router_key::read_public)?;
        static_keys.push(RouterKeyRecord { asn: *asn, id, key });
    }
    let static_aspas = r
        .static_aspas
        .iter()
        .map(|(customer, providers)| AspaRecord {
            customer: *customer,
            providers: providers.iter().copied().collect(),
        });
    let ssh = r.ssh.as_ref().map(|ssh| iris_rpki::Ssh {
        user: ssh.user.clone(),
        private_key: ssh.private_key.clone().into(),
        known_hosts: ssh.known_hosts.as_ref().map(PathBuf::from),
    });
    let interval = |i: iris_config::RpkiInterval| iris_rpki::Interval {
        secs: i.secs,
        keep: i.keep,
    };
    Ok(Box::new(RpkiProtocol::new(RpkiConfig {
        name: r.name.clone(),
        table: r.table.clone(),
        server: r
            .server
            .clone()
            .map(|(host, port)| iris_rpki::Server { host, port, ssh }),
        refresh: interval(r.refresh),
        retry: interval(r.retry),
        expire: interval(r.expire),
        min_version: r.min_version,
        max_version: r.max_version,
        ignore_max_length: r.ignore_max_length,
        roa_tables: r.roa_tables.clone(),
        static_roas,
        static_aspas: static_aspas.collect(),
        static_keys,
    })))
}
