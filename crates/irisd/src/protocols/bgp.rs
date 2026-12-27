//! Starts BGP sessions.

use std::str::FromStr;

use anyhow::{Context, Result};
use iris_auth::router_key::RouterKey;
use iris_bgp::{BgpPeerConfig, BgpProtocol, Bgpsec};
use iris_config::{BgpProtoConfig, IrisConfig};
use iris_core::{IrisDaemon, Protocol};
use iris_types::{BgpsecConfig, NetAddr};

use super::read_key;

pub async fn build(
    daemon: &IrisDaemon,
    cfg: &IrisConfig,
    b: &BgpProtoConfig,
) -> Result<Box<dyn Protocol>> {
    let roa = Some(daemon.roa_table());
    let table = daemon
        .get_table(&b.table)
        .await
        .with_context(|| format!("unknown table '{}'", b.table))?;
    let in_filter = cfg.build_filter(b.import_filter.as_deref(), roa.clone())?;
    let out_filter = cfg.build_export_filter(b.export_filter.as_deref(), roa.clone())?;
    let (secondary_family, secondary_in_filter, secondary_out_filter) =
        if let Some(ref sec_name) = b.secondary_table {
            let sec_tbl = daemon
                .get_table(sec_name)
                .await
                .with_context(|| format!("unknown secondary table '{sec_name}'"))?;
            let sec_in = cfg.build_filter(b.secondary_import_filter.as_deref(), roa.clone())?;
            let sec_out = cfg.build_export_filter(b.secondary_export_filter.as_deref(), roa)?;
            (Some(sec_tbl.family()), Some(sec_in), Some(sec_out))
        } else {
            (None, None, None)
        };
    Ok(Box::new(BgpProtocol::new(BgpPeerConfig {
        name: b.name.clone(),
        table: b.table.clone(),
        family: table.family(),
        local_as: b.local_as,
        peer_as: b.peer_as,
        peer_external: b.peer_external,
        peer_addr: b.peer_addr,
        peer_interface: b.peer_interface.clone(),
        peer_port: b.peer_port,
        listen_addr: Some(b.effective_listen_addr()),
        passive: b.passive,
        local_addr: b.local_addr,
        tcp_auth: b.tcp_auth.clone(),
        hold_time: b.hold_time,
        preference: b.preference,
        next_hop_self: b.next_hop_self,
        next_hop_keep: b.next_hop_keep,
        rs_client: b.rs_client,
        enforce_first_as: b.enforce_first_as,
        igp_table: b.igp_table.clone(),
        rr_client: b.rr_client,
        rr_cluster_id: b.rr_cluster_id,
        graceful_restart: b.graceful_restart,
        gr_time: b.gr_time,
        long_lived_gr: b.long_lived_gr,
        long_lived_gr_time: b.long_lived_gr_time,
        bfd: b.bfd,
        rpki_reload: b.rpki_reload,
        graceful_notification: b.graceful_notification,
        honor_blackhole: b.honor_blackhole,
        send_validation_state: b.send_validation_state,
        orf: b.orf.clone(),
        secondary_orf: b.secondary_orf.clone(),
        damping: b.damping,
        keep_filtered: b.keep_filtered,
        add_path_rx: b.add_path_rx,
        add_path_tx: b.add_path_tx,
        multihop: b.multihop,
        ttl_security: b.ttl_security,
        extended_next_hop: b.extended_next_hop,
        extended_messages: b.extended_messages,
        link_state: b.link_state,
        flow_spec: b.flow_spec,
        overlays: b.overlays.clone(),
        confederation: b.confederation,
        confederation_member: b.confederation_member,
        aigp: b.aigp,
        prefer_older: b.prefer_older,
        local_role: b.local_role,
        allow_local_as: b.allow_local_as,
        allow_as_sets: b.allow_as_sets,
        previous_as: b.previous_as,
        bgpsec: b.bgpsec.as_ref().map(read_bgpsec).transpose()?,
        labels: b.labels.clone(),
        send_hold_time: b.send_hold_time,
        graceful_shutdown: b.graceful_shutdown,
        graceful_shutdown_auto_lp: b.graceful_shutdown_auto_lp,
        peer_range: b.peer_range.as_deref().map(NetAddr::from_str).transpose()?,
        labeled: b.labeled,
        secondary_labeled: b.secondary_labeled,
        segment_routing: b.segment_routing.clone(),
        vpn_next_hop_self: b.vpn_next_hop_self,
        srv6: b.srv6,
        srv6_sid: b.srv6_sid.clone(),
        secondary_srv6_sid: b.secondary_srv6_sid.clone(),
        secondary_table: b.secondary_table.clone(),
        secondary_family,
        secondary_local_addr: b.secondary_local_addr,
        secondary_igp_table: b.secondary_igp_table.clone(),
        other_table: b.other_table.clone(),
        secondary_preference: b.secondary_preference,
        secondary_next_hop_self: b.secondary_next_hop_self,
        secondary_next_hop_keep: b.secondary_next_hop_keep,
        secondary_add_path_rx: b.secondary_add_path_rx,
        secondary_add_path_tx: b.secondary_add_path_tx,
        secondary_keep_filtered: b.secondary_keep_filtered,
        secondary_import_limit: b.secondary_import_limit,
        secondary_receive_limit: b.secondary_receive_limit,
        secondary_export_limit: b.secondary_export_limit,
        secondary_in_filter,
        secondary_out_filter,
        import_limit: b.import_limit,
        receive_limit: b.receive_limit,
        export_limit: b.export_limit,
        in_filter,
        out_filter,
    })))
}

fn read_bgpsec(c: &BgpsecConfig) -> Result<Bgpsec> {
    let key = c.key.as_deref();
    Ok(Bgpsec {
        key: key
            .map(|file| read_key(file, RouterKey::from_pem))
            .transpose()?,
        send_only: c.send_only,
        transparent_neighbor: c.transparent_neighbor,
    })
}
