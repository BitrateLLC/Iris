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
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::pdu::{RtrPdu, read_pdu, write_pdu};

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
            if let Some(dl) = expire_deadline {
                if tokio::time::Instant::now() >= dl {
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
            }

            // Connect to remote RTR cache server
            let stream = tokio::select! {
                _ = ctx.cancel.cancelled() => break 'outer,
                res = TcpStream::connect(remote) => {
                    match res {
                        Ok(s) => s,
                        Err(err) => {
                            state_str = format!("Retry ({remote})");
                            debug!(protocol = %self.cfg.name, %remote, error = %err, "RPKI-RTR connect failed");
                            tokio::select! {
                                _ = ctx.cancel.cancelled() => break 'outer,
                                _ = tokio::time::sleep(Duration::from_secs(retry_secs.max(1))) => continue,
                            }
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
            let (mut reader, mut writer) = stream.into_split();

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
            let mut downgraded_version = false;

            loop {
                let expire_fut = async {
                    match expire_deadline {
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
                    _ = refresh_interval.tick() => {
                        let q = match serial {
                            Some((sid, ser)) => RtrPdu::SerialQuery {
                                version: rtr_version,
                                session_id: sid,
                                serial: ser,
                            },
                            None => RtrPdu::ResetQuery { version: rtr_version },
                        };
                        if write_pdu(&mut writer, &q).await.is_err() {
                            break;
                        }
                    }
                    res = read_pdu(&mut reader) => {
                        match res {
                            Ok(RtrPdu::CacheResponse { session_id, .. }) => {
                                if let Some((prev_sid, _)) = serial {
                                    if prev_sid != session_id {
                                        full_reset_buf = Some(self.cfg.static_roas.clone());
                                    }
                                }
                                state_str = format!("Syncing (v{rtr_version}, session {session_id})");
                            }
                            Ok(RtrPdu::Ipv4Prefix { announce, record, .. })
                            | Ok(RtrPdu::Ipv6Prefix { announce, record, .. }) => {
                                if let Some(ref mut buf) = full_reset_buf {
                                    if announce {
                                        buf.push(record);
                                    }
                                } else if announce {
                                    ctx.roa_table.insert_for_source(&source_name, record);
                                } else {
                                    ctx.roa_table.remove_for_source(&source_name, &record);
                                }
                            }
                            Ok(RtrPdu::EndOfData {
                                session_id,
                                serial: new_serial,
                                refresh_interval: srv_refresh,
                                retry_interval: srv_retry,
                                expire_interval: srv_expire,
                                ..
                            }) => {
                                if let Some(buf) = full_reset_buf.take() {
                                    ctx.roa_table.replace_source(&source_name, buf);
                                }
                                serial = Some((session_id, new_serial));
                                // Honor RFC 8210 v1 server-negotiated timers; RTR v0 sends None
                                // so user-configured refresh_secs / retry_secs are preserved.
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
                            }
                            Ok(RtrPdu::SerialNotify { .. }) => {
                                if let Some((sid, ser)) = serial {
                                    let _ = write_pdu(&mut writer, &RtrPdu::SerialQuery {
                                        version: rtr_version,
                                        session_id: sid,
                                        serial: ser,
                                    }).await;
                                }
                            }
                            Ok(RtrPdu::CacheReset { .. }) => {
                                serial = None;
                                full_reset_buf = Some(self.cfg.static_roas.clone());
                                if write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version }).await.is_err() {
                                    break;
                                }
                            }
                            Ok(RtrPdu::ErrorReport { error_code, text, .. }) => {
                                // RFC 8210 §7: Error Code 4 = Unsupported Protocol Version -> downgrade v1 -> v0
                                if error_code == 4 && rtr_version > 0 {
                                    warn!(
                                        protocol = %self.cfg.name,
                                        "RPKI-RTR server rejected v{rtr_version} (Unsupported Protocol Version) -> downgrading to v0"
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
                                full_reset_buf = Some(self.cfg.static_roas.clone());
                                let r = write_pdu(&mut writer, &RtrPdu::ResetQuery { version: rtr_version })
                                    .await
                                    .map_err(|e| e.to_string());
                                let _ = reply.send(r);
                            }
                            Some(ProtoCmd::Shutdown) | None => break 'outer,
                        }
                    }
                }
            }

            if !downgraded_version {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => break 'outer,
                    _ = tokio::time::sleep(Duration::from_secs(retry_secs.max(1))) => {}
                }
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
    use iris_core::IrisDaemon;
    use iris_sys::memory::MemoryKernelBackend;
    use iris_types::{AddrFamily, NetAddr, RoaStatus};
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn rpki_client_syncs_vrps_from_rtr_server_and_validates_roa() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Mock RTR v1 server task
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _req = read_pdu(&mut sock).await.unwrap();
            write_pdu(&mut sock, &RtrPdu::CacheResponse { version: 1, session_id: 7 })
                .await
                .unwrap();
            write_pdu(
                &mut sock,
                &RtrPdu::Ipv4Prefix {
                    version: 1,
                    announce: true,
                    record: RoaRecord {
                        prefix: NetAddr::from_str("198.51.100.0/24").unwrap(),
                        max_len: 24,
                        asn: 65010,
                    },
                },
            )
            .await
            .unwrap();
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
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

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

        tokio::time::sleep(Duration::from_millis(150)).await;
        let roa = daemon.roa_table();
        let pfx = NetAddr::from_str("198.51.100.0/24").unwrap();
        assert_eq!(roa.validate(pfx, 65010), RoaStatus::Valid);
        assert_eq!(roa.validate(pfx, 65999), RoaStatus::Invalid);

        daemon.shutdown().await;
    }
}
