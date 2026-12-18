//! RPKI-to-Router (RTR) protocol client (analogous to BIRD's `proto/rpki`).
//!
//! Connects to an RPKI validator (e.g. Routinator, StayRTR, OctoRPKI) over TCP,
//! synchronizes Validated ROA Payloads (VRPs) into `ctx.roa_table`, and supports
//! incremental `SerialQuery` refreshes as well as static local ROA entries.

pub mod pdu;

use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext};
use iris_rib::ChannelConfig;
use iris_types::{ProtoClass, RoaRecord};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::pdu::{RtrError, RtrPdu, read_pdu, write_pdu};

#[derive(Debug, Clone)]
pub struct RpkiConfig {
    pub name: String,
    pub table: String,
    /// Optional RTR validator TCP endpoint (e.g. `127.0.0.1:3323`).
    pub remote: Option<SocketAddr>,
    pub refresh_secs: u64,
    pub retry_secs: u64,
    /// Optional static local ROA overrides (useful for private ASNs or offline testing).
    pub static_roas: Vec<RoaRecord>,
}

pub struct RpkiProtocol {
    cfg: RpkiConfig,
}

impl RpkiProtocol {
    pub fn new(cfg: RpkiConfig) -> Self {
        Self { cfg }
    }
}

fn pdu_version(pdu: &RtrPdu) -> Option<u8> {
    match pdu {
        RtrPdu::SerialNotify { version, .. }
        | RtrPdu::SerialQuery { version, .. }
        | RtrPdu::ResetQuery { version }
        | RtrPdu::CacheResponse { version, .. }
        | RtrPdu::Ipv4Prefix { version, .. }
        | RtrPdu::Ipv6Prefix { version, .. }
        | RtrPdu::EndOfData { version, .. }
        | RtrPdu::CacheReset { version }
        | RtrPdu::RouterKey { version, .. }
        | RtrPdu::ErrorReport { version, .. } => Some(*version),
    }
}

/// RPKI-5: Sleeps for `delay` while continuing to answer `GetStatus` / `Reload` / `Shutdown`.
/// Returns `true` if the protocol should shut down, `false` to continue reconnecting.
async fn sleep_responsive(
    name: &str,
    table: &str,
    state_str: &str,
    since: SystemTime,
    delay: Duration,
    ctx: &ProtocolContext,
    cmd_rx: &mut mpsc::Receiver<ProtoCmd>,
) -> bool {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => return true,
            _ = tokio::time::sleep_until(deadline) => return false,
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let _ = reply.send(ProtoStatus {
                            name: name.to_string(),
                            class: ProtoClass::Rpki,
                            table: table.to_string(),
                            state: ProtoState::Start,
                            info: state_str.to_string(),
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        let _ = reply.send(Ok(()));
                        // Interrupt retry backoff immediately on operator reload
                        return false;
                    }
                    Some(ProtoCmd::Shutdown) | None => return true,
                }
            }
        }
    }
}

/// Reads one PDU, handing the read half back with it. Reading is not cancel-safe, so the
/// returned future must be kept across `select!` iterations until it completes.
async fn read_owned(mut reader: OwnedReadHalf) -> (OwnedReadHalf, Result<RtrPdu, RtrError>) {
    let res = read_pdu(&mut reader).await;
    (reader, res)
}

#[async_trait]
impl Protocol for RpkiProtocol {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn proto_class(&self) -> ProtoClass {
        ProtoClass::Rpki
    }

    fn table_name(&self) -> &str {
        &self.cfg.table
    }

    fn channel_config(&self) -> ChannelConfig {
        ChannelConfig {
            name: self.cfg.name.clone(),
            export_enabled: false,
            ..ChannelConfig::new(self.cfg.name.clone())
        }
    }

    async fn run(
        self: Box<Self>,
        ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let source_name = self.cfg.name.clone();

        // Seed any configured static ROAs scoped to this RPKI instance
        ctx.roa_table
            .replace_source(&source_name, self.cfg.static_roas.clone());

        let mut serial: Option<(u16, u32)> = None;
        let mut rtr_version: u8 = 1;
        let mut refresh_secs: u64 = self.cfg.refresh_secs.max(10);
        let mut retry_secs: u64 = self.cfg.retry_secs.max(1);
        let mut expire_secs: u64 = 7200;
        let mut expire_deadline: Option<tokio::time::Instant> = None;

        let mut state_str = if self.cfg.remote.is_some() {
            "Connecting".to_string()
        } else {
            format!("Static ({} ROAs)", self.cfg.static_roas.len())
        };

        'outer: loop {
            let Some(remote) = self.cfg.remote else {
                // Static-only ROA mode: just serve status & shutdown commands
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Rpki,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: format!("{} ROAs (static)", ctx.roa_table.len()),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                }
                continue;
            };

            // RFC 8210 §6: expire cached VRPs from this source if expire_interval elapsed
            if let Some(dl) = expire_deadline
                && tokio::time::Instant::now() >= dl
            {
                warn!(
                    protocol = %self.cfg.name,
                    expire_secs,
                    "RPKI-RTR expire_interval elapsed -> purging stale VRPs for this source"
                );
                ctx.roa_table
                    .replace_source(&source_name, self.cfg.static_roas.clone());
                serial = None;
                expire_deadline = None;
            }

            // Connect to remote RTR cache server (with bounded timeout & responsive cmd handling)
            let stream = tokio::select! {
                _ = ctx.cancel.cancelled() => break 'outer,
                res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(remote)) => {
                    match res {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            state_str = format!("Retry ({remote})");
                            debug!(protocol = %self.cfg.name, %remote, error = %err, "RPKI-RTR connect failed");
                            if sleep_responsive(
                                &self.cfg.name,
                                &self.cfg.table,
                                &state_str,
                                since,
                                Duration::from_secs(retry_secs.max(1)),
                                &ctx,
                                &mut cmd_rx,
                            )
                            .await
                            {
                                break 'outer;
                            }
                            continue;
                        }
                        Err(_) => {
                            state_str = format!("Retry timeout ({remote})");
                            debug!(protocol = %self.cfg.name, %remote, "RPKI-RTR connect timed out");
                            if sleep_responsive(
                                &self.cfg.name,
                                &self.cfg.table,
                                &state_str,
                                since,
                                Duration::from_secs(retry_secs.max(1)),
                                &ctx,
                                &mut cmd_rx,
                            )
                            .await
                            {
                                break 'outer;
                            }
                            continue;
                        }
                    }
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ProtoCmd::GetStatus(reply)) => {
                            let _ = reply.send(ProtoStatus {
                                name: self.cfg.name.clone(),
                                class: ProtoClass::Rpki,
                                table: self.cfg.table.clone(),
                                state: ProtoState::Start,
                                info: state_str.clone(),
                                since,
                            });
                        }
                        Some(ProtoCmd::Reload(reply)) => { let _ = reply.send(Ok(())); }
                        Some(ProtoCmd::Shutdown) | None => break 'outer,
                    }
                    continue;
                }
            };

            info!(protocol = %self.cfg.name, %remote, version = rtr_version, "connected to RPKI-RTR server");
            let (reader, mut writer) = stream.into_split();

            // Send initial ResetQuery (or SerialQuery if we have a prior serial)
            let query = match serial {
                Some((sid, ser)) => RtrPdu::SerialQuery {
                    version: rtr_version,
                    session_id: sid,
                    serial: ser,
                },
                None => RtrPdu::ResetQuery {
                    version: rtr_version,
                },
            };
            if write_pdu(&mut writer, &query).await.is_err() {
                continue;
            }

            let mut refresh_interval =
                tokio::time::interval(Duration::from_secs(refresh_secs.max(10)));
            refresh_interval.tick().await;
            let mut full_reset_buf: Option<Vec<RoaRecord>> = if serial.is_none() {
                Some(self.cfg.static_roas.clone())
            } else {
                None
            };
            let mut pending_deltas: Vec<(bool, RoaRecord)> = Vec::new();
            let mut sync_in_flight = true;
            // RPKI-2: Bound every in-flight sync so a hung RTR server triggers reconnect instead of wedging forever
            let sync_timeout_dur = |r_secs: u64| Duration::from_secs(r_secs.max(30));
            let mut sync_deadline: Option<tokio::time::Instant> =
                Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
            // RPKI-6: Dedicated retry timer after ErrorCode 2 (No Data Available)
            let mut no_data_retry: Option<tokio::time::Instant> = None;
            // RPKI-7: Defer ResetQuery reload until any in-flight incremental sync completes
            let mut pending_reload = false;
            let mut downgraded_version = false;
            // In-flight read, kept across iterations so partially read PDUs are not lost.
            let reading = read_owned(reader);
            tokio::pin!(reading);

            loop {
                let expire_fut = async {
                    match expire_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let sync_timeout_fut = async {
                    match sync_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let no_data_retry_fut = async {
                    match no_data_retry {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    _ = expire_fut => {
                        warn!(protocol = %self.cfg.name, expire_secs, "RPKI-RTR expire_interval elapsed -> purging stale VRPs");
                        ctx.roa_table
                            .replace_source(&source_name, self.cfg.static_roas.clone());
                        serial = None;
                        expire_deadline = None;
                    }
                    _ = sync_timeout_fut => {
                        // RPKI-2: Server stopped answering -> reset TCP connection & resync
                        warn!(protocol = %self.cfg.name, "RPKI-RTR query timed out -> reconnecting");
                        break;
                    }
                    _ = no_data_retry_fut => {
                        no_data_retry = None;
                        if !sync_in_flight {
                            full_reset_buf = Some(self.cfg.static_roas.clone());
                            sync_in_flight = true;
                            sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                            if write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version }).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ = refresh_interval.tick() => {
                        if !sync_in_flight {
                            let q = match serial {
                                Some((sid, ser)) => RtrPdu::SerialQuery {
                                    version: rtr_version,
                                    session_id: sid,
                                    serial: ser,
                                },
                                None => {
                                    full_reset_buf = Some(self.cfg.static_roas.clone());
                                    RtrPdu::ResetQuery { version: rtr_version }
                                }
                            };
                            sync_in_flight = true;
                            sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                            if write_pdu(&mut writer, &q).await.is_err() {
                                break;
                            }
                        }
                    }
                    (reader, res) = &mut reading => {
                        reading.set(read_owned(reader));
                        // REV-6: Remember prior rtr_version before RPKI-8 auto-downgrade so ErrorCode 4
                        // still triggers an immediate v0 reconnect instead of waiting a full retry interval!
                        let prev_rtr_version = rtr_version;
                        // RPKI-8: Auto-downgrade to v0 if the server replies directly with v0 PDUs
                        if let Ok(ref pdu) = res
                            && !matches!(pdu, RtrPdu::ErrorReport { error_code: 4, .. })
                            && let Some(ver) = pdu_version(pdu)
                            && ver < rtr_version
                        {
                            info!(protocol = %self.cfg.name, from = rtr_version, to = ver, "RPKI-RTR peer replied with lower version -> auto-downgrading");
                            rtr_version = ver;
                        }
                        match res {
                            Ok(RtrPdu::CacheResponse { session_id, .. }) => {
                                sync_in_flight = true;
                                sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                pending_deltas.clear();
                                // RPKI-1 / RFC 8210 §5.4: If session_id changed during an incremental
                                // SerialQuery, DO NOT treat delta as full snapshot — error & reconnect!
                                if let Some((prev_sid, _)) = serial
                                    && prev_sid != session_id
                                    && full_reset_buf.is_none()
                                {
                                    warn!(
                                        protocol = %self.cfg.name,
                                        prev_sid,
                                        new_sid = session_id,
                                        "RPKI-1: RTR session_id changed during incremental sync -> resetting session"
                                    );
                                    serial = None;
                                    downgraded_version = true; // reconnect immediately for full ResetQuery
                                    break;
                                }
                                state_str = format!("Syncing (v{rtr_version}, session {session_id})");
                            }
                            Ok(RtrPdu::Ipv4Prefix { announce, record, .. })
                            | Ok(RtrPdu::Ipv6Prefix { announce, record, .. }) => {
                                // Refresh in-flight sync deadline while data PDUs are actively arriving
                                sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                if let Some(ref mut buf) = full_reset_buf {
                                    if announce {
                                        buf.push(record);
                                    }
                                } else {
                                    // Buffer incremental updates and commit atomically on EndOfData
                                    pending_deltas.push((announce, record));
                                }
                            }
                            Ok(RtrPdu::RouterKey { .. }) => {
                                sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                            }
                            Ok(RtrPdu::EndOfData {
                                session_id,
                                serial: new_serial,
                                refresh_interval: srv_refresh,
                                retry_interval: srv_retry,
                                expire_interval: srv_expire,
                                ..
                            }) => {
                                sync_in_flight = false;
                                sync_deadline = None;
                                no_data_retry = None;
                                if let Some(buf) = full_reset_buf.take() {
                                    ctx.roa_table.replace_source(&source_name, buf);
                                } else if !pending_deltas.is_empty() {
                                    for (announce, record) in pending_deltas.drain(..) {
                                        if announce {
                                            ctx.roa_table.insert_for_source(&source_name, record);
                                        } else {
                                            ctx.roa_table.remove_for_source(&source_name, &record);
                                        }
                                    }
                                }
                                serial = Some((session_id, new_serial));
                                if let Some(r) = srv_refresh.filter(|&v| v >= 1) {
                                    refresh_secs = u64::from(r).max(10);
                                    refresh_interval = tokio::time::interval(Duration::from_secs(refresh_secs));
                                    refresh_interval.tick().await;
                                }
                                if let Some(r) = srv_retry.filter(|&v| v >= 1) {
                                    retry_secs = u64::from(r);
                                }
                                if let Some(e) = srv_expire.filter(|&v| v >= 60) {
                                    expire_secs = u64::from(e);
                                }
                                expire_deadline = Some(
                                    tokio::time::Instant::now() + Duration::from_secs(expire_secs),
                                );
                                state_str = format!(
                                    "Established (v{rtr_version}, serial {}, {} ROAs)",
                                    new_serial,
                                    ctx.roa_table.len()
                                );
                                info!(
                                    protocol = %self.cfg.name,
                                    version = rtr_version,
                                    serial = new_serial,
                                    refresh_secs,
                                    retry_secs,
                                    expire_secs,
                                    roas = ctx.roa_table.len(),
                                    "RPKI-RTR sync complete"
                                );
                                // RPKI-7: If a Reload was requested mid-sync, start full ResetQuery now
                                if pending_reload {
                                    pending_reload = false;
                                    full_reset_buf = Some(self.cfg.static_roas.clone());
                                    sync_in_flight = true;
                                    sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                    if write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version }).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Ok(RtrPdu::SerialNotify {
                                session_id: notify_sid,
                                serial: notify_ser,
                                ..
                            }) => {
                                if !sync_in_flight
                                    && let Some((sid, ser)) = serial
                                    && (sid != notify_sid || ser != notify_ser)
                                {
                                    sync_in_flight = true;
                                    sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                    if write_pdu(&mut writer, &RtrPdu::SerialQuery {
                                        version: rtr_version,
                                        session_id: sid,
                                        serial: ser,
                                    })
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            Ok(RtrPdu::CacheReset { .. }) => {
                                serial = None;
                                pending_deltas.clear();
                                full_reset_buf = Some(self.cfg.static_roas.clone());
                                sync_in_flight = true;
                                sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                if write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version }).await.is_err() {
                                    break;
                                }
                            }
                            Ok(RtrPdu::ErrorReport { error_code, text, .. }) => {
                                sync_in_flight = false;
                                sync_deadline = None;
                                // RPKI-6 / RFC 8210 §10: Error Code 2 = No Data Available -> retry after `retry_secs`!
                                if error_code == 2 {
                                    info!(protocol = %self.cfg.name, %text, retry_secs, "RPKI-RTR cache has no data yet; retrying after retry_secs");
                                    state_str = format!("Waiting (no data: {text})");
                                    no_data_retry = Some(
                                        tokio::time::Instant::now() + Duration::from_secs(retry_secs.max(1)),
                                    );
                                    continue;
                                }
                                // RFC 8210 §7 + REV-6: Error Code 4 = Unsupported Protocol Version -> immediately downgrade v1 -> v0
                                if error_code == 4 && prev_rtr_version > 0 {
                                    warn!(
                                        protocol = %self.cfg.name,
                                        "RPKI-RTR server rejected v{prev_rtr_version} (Unsupported Protocol Version) -> immediately downgrading to v0"
                                    );
                                    rtr_version = 0;
                                    serial = None;
                                    downgraded_version = true;
                                } else {
                                    warn!(protocol = %self.cfg.name, error_code, %text, "RPKI-RTR error report");
                                }
                                break;
                            }
                            Ok(_) => {}
                            Err(err) => {
                                warn!(protocol = %self.cfg.name, error = %err, "RPKI-RTR connection closed");
                                break;
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ProtoCmd::GetStatus(reply)) => {
                                let _ = reply.send(ProtoStatus {
                                    name: self.cfg.name.clone(),
                                    class: ProtoClass::Rpki,
                                    table: self.cfg.table.clone(),
                                    state: ProtoState::Up,
                                    info: state_str.clone(),
                                    since,
                                });
                            }
                            Some(ProtoCmd::Reload(reply)) => {
                                // RPKI-7: If an incremental sync is already in flight, defer the
                                // full ResetQuery until EndOfData so deltas aren't treated as full!
                                if sync_in_flight {
                                    pending_reload = true;
                                    let _ = reply.send(Ok(()));
                                } else {
                                    full_reset_buf = Some(self.cfg.static_roas.clone());
                                    sync_in_flight = true;
                                    sync_deadline = Some(tokio::time::Instant::now() + sync_timeout_dur(retry_secs));
                                    let r = write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version })
                                        .await
                                        .map_err(|e| e.to_string());
                                    let _ = reply.send(r);
                                }
                            }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                }
            }

            if !downgraded_version
                && sleep_responsive(
                    &self.cfg.name,
                    &self.cfg.table,
                    &state_str,
                    since,
                    Duration::from_secs(retry_secs.max(1)),
                    &ctx,
                    &mut cmd_rx,
                )
                .await
            {
                break 'outer;
            }
        }

        // Remove only this RPKI instance's ROAs on clean shutdown
        ctx.roa_table.clear_source(&source_name);
        let _ = ctx.channel.detach().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::encode_pdu;
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, NetAddr, RoaStatus};
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn rpki_client_syncs_vrps_from_rtr_server_and_validates_roa() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), Arc::new(MemoryKernelBackend::new()));
        daemon.create_table("master4", AddrFamily::Ipv4).await.unwrap();

        let rpki = RpkiProtocol::new(RpkiConfig {
            name: "rpki1".into(),
            table: "master4".into(),
            remote: Some(addr),
            refresh_secs: 60,
            retry_secs: 2,
            static_roas: Vec::new(),
        });
        daemon.spawn_protocol(Box::new(rpki)).await.unwrap();

        // Mock RTR v1 server
        let (mut sock, _) = listener.accept().await.unwrap();
        let _req = read_pdu(&mut sock).await.unwrap();
        write_pdu(&mut sock, &RtrPdu::CacheResponse { version: 1, session_id: 7 })
            .await
            .unwrap();
        let prefix = encode_pdu(&RtrPdu::Ipv4Prefix {
            version: 1,
            announce: true,
            record: RoaRecord {
                prefix: NetAddr::from_str("198.51.100.0/24").unwrap(),
                max_len: 24,
                asn: 65010,
            },
        });
        // A status query handled while a PDU is only partially received must not desync the stream
        let (head, tail) = prefix.split_at(12);
        sock.write_all(head).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(daemon.list_protocols().await[0].info.contains("Syncing"));
        sock.write_all(tail).await.unwrap();
        write_pdu(
            &mut sock,
            &RtrPdu::EndOfData {
                version: 1,
                session_id: 7,
                serial: 42,
                refresh_interval: Some(300),
                retry_interval: Some(60),
                expire_interval: Some(600),
            },
        )
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(150)).await;
        let roa = daemon.roa_table();
        let pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        assert_eq!(roa.validate(pfx, 65010), RoaStatus::Valid);
        assert_eq!(roa.validate(pfx, 65999), RoaStatus::Invalid);

        daemon.shutdown().await;
    }
}
