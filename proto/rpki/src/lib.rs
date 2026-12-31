//! RPKI-to-Router (RTR) client (RFC 6810, RFC 8210, draft-ietf-sidrops-8210bis-32).
//!
//! Gets the validated ROA payloads, router keys and ASPAs of an RPKI cache, such as Routinator or
//! StayRTR, and keeps them up to date in `ctx.roa_table`. Entries from the configuration go there too.

pub mod pdu;
mod transport;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use iris_core::{ProtoCmd, ProtoState, ProtoStatus, Protocol, ProtocolContext, RestartHold};
use iris_rib::ChannelConfig;
use iris_types::{AspaRecord, ProtoClass, RoaRecord, RoaTable, RouterKeyRecord, RouterKeys};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::pdu::{RtrError, RtrPdu, read_pdu, write_pdu};
use crate::transport::{Connection, Reader, Writer};
pub use crate::transport::{Server, Ssh};

/// The newest version of the protocol that is supported
pub const MAX_VERSION: u8 = 2;
/// A cache that takes longer is treated as gone.
const MIN_PATIENCE: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a graceful restart of Iris waits for the cache
const RESTART_PATIENCE: Duration = Duration::from_secs(30);

/// How long to leave a cache without data alone at least
const NO_DATA_PATIENCE: Duration = Duration::from_secs(60);

/// Error codes of RFC 8210 12 and draft-ietf-sidrops-8210bis 13
const CORRUPT_DATA: u16 = 0;
const NO_DATA_AVAILABLE: u16 = 2;
const UNSUPPORTED_VERSION: u16 = 4;
const UNSUPPORTED_TYPE: u16 = 5;
const UNEXPECTED_VERSION: u16 = 8;
const WRONG_PROVIDERS: u16 = 9;
const TRANSPORT_FAILURE: u16 = 10;
const CACHE_RESTART: u16 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub secs: u64,
    /// Do not let the server change it.
    pub keep: bool,
}

#[derive(Debug, Clone)]
pub struct RpkiConfig {
    pub name: String,
    pub table: String,
    pub server: Option<Server>,
    pub refresh: Interval,
    pub retry: Interval,
    pub expire: Interval,
    pub min_version: u8,
    pub max_version: u8,
    /// Also accept more specific routes than the ROAs from the server allow.
    pub ignore_max_length: bool,
    /// For filters that only want to know about these ROAs
    pub roa_tables: Vec<String>,
    pub static_roas: Vec<RoaRecord>,
    pub static_aspas: Vec<AspaRecord>,
    pub static_keys: Vec<RouterKeyRecord>,
}

pub struct RpkiProtocol {
    cfg: RpkiConfig,
}

impl RpkiProtocol {
    pub fn new(cfg: RpkiConfig) -> Self {
        Self { cfg }
    }
}

type Status = Arc<Mutex<(ProtoState, String)>>;

/// When to connect again
enum Next {
    Now,
    AfterRetry,
}

struct Client {
    cfg: RpkiConfig,
    server: Server,
    roas: RoaTable,
    keys: RouterKeys,
    status: Status,
    /// Asks for everything again, or ends the wait for the next attempt to connect.
    reload: Arc<Notify>,
    hold: Option<RestartHold>,
    version: u8,
    /// The version, the session and the serial number of the data
    serial: Option<(u8, u16, u32)>,
    expires: Option<Instant>,
}

/// Reads one PDU, handing the reader back with it. Reading is not cancel-safe, so the
/// returned future must be kept across `select!` iterations until it completes.
async fn read_owned(mut reader: Reader) -> (Reader, Result<RtrPdu, RtrError>) {
    let result = read_pdu(&mut reader).await;
    (reader, result)
}

/// What the ASPAs of the configuration are kept under. They are added to those of the server.
fn fixed_source(name: &str) -> String {
    format!("{name} (configuration)")
}

async fn at(time: Option<Instant>) {
    match time {
        Some(time) => tokio::time::sleep_until(time).await,
        None => std::future::pending().await,
    }
}

fn secs(interval: Interval) -> Duration {
    Duration::from_secs(interval.secs.max(1))
}

impl Client {
    fn set_status(&self, state: ProtoState, info: String) {
        *self.status.lock().expect("no panics while locked") = (state, info);
    }

    async fn run(mut self) {
        let give_up_restart = Instant::now() + RESTART_PATIENCE;
        loop {
            let attempt =
                tokio::time::timeout(CONNECT_TIMEOUT, self.server.connect(&self.cfg.name));
            let host = &self.server.host;
            let next = match attempt.await {
                Ok(Ok(connection)) => {
                    info!(protocol = %self.cfg.name, %host, "connected to RPKI cache");
                    self.session(connection).await
                }
                failed => {
                    let why = match failed {
                        Ok(Err(error)) => error.to_string(),
                        _ => "no answer".to_string(),
                    };
                    debug!(protocol = %self.cfg.name, %host, %why, "cannot connect to RPKI cache");
                    self.set_status(ProtoState::Start, format!("Retry ({host}: {why})"));
                    Next::AfterRetry
                }
            };
            if matches!(next, Next::Now) {
                continue;
            }
            // It may be a newer one by then.
            self.version = self.cfg.max_version;
            let retry_at = Instant::now() + secs(self.cfg.retry);
            loop {
                tokio::select! {
                    () = tokio::time::sleep_until(retry_at) => break,
                    () = self.reload.notified() => break,
                    () = at(self.expires) => self.expire(),
                    () = tokio::time::sleep_until(give_up_restart), if self.hold.is_some() => {
                        self.hold = None;
                    }
                }
            }
        }
    }

    fn expire(&mut self) {
        warn!(protocol = %self.cfg.name, "no news from the RPKI cache for too long, dropping its data");
        self.flush();
    }

    /// Since version 2, nothing stays after an error that ends the session.
    fn fail(&mut self) {
        if self.version >= 2 && self.serial.is_some() {
            warn!(protocol = %self.cfg.name, "dropping the data of the RPKI cache");
            self.flush();
        }
    }

    fn flush(&mut self) {
        self.roas
            .replace_source(&self.cfg.name, self.cfg.static_roas.iter().copied());
        self.keys
            .replace_source(&self.cfg.name, self.cfg.static_keys.iter().cloned());
        self.roas.replace_aspas(&self.cfg.name, []);
        self.serial = None;
        self.expires = None;
    }

    async fn report(&self, writer: &mut Writer, error_code: u16, text: &str) {
        let report = RtrPdu::ErrorReport {
            version: self.version,
            error_code,
            text: text.to_string(),
        };
        let _ = write_pdu(writer, &report).await;
    }

    fn query(&self, all: bool) -> RtrPdu {
        let version = self.version;
        match self.serial.filter(|s| !all && s.0 == version) {
            Some((_, session_id, serial)) => RtrPdu::SerialQuery {
                version,
                session_id,
                serial,
            },
            None => RtrPdu::ResetQuery { version },
        }
    }

    /// Talks to the server until the connection is of no more use.
    async fn session(&mut self, connection: Connection) -> Next {
        let Connection {
            reader,
            mut writer,
            _program,
        } = connection;
        let name = self.cfg.name.clone();
        let patience = secs(self.cfg.retry).max(MIN_PATIENCE);
        // What the server has sent since its last `Cache Response`; for a `Reset Query`, all of it
        let mut changes: Vec<(bool, RoaRecord)> = Vec::new();
        let mut key_changes: Vec<(bool, RouterKeyRecord)> = Vec::new();
        let mut aspa_changes: Vec<AspaRecord> = Vec::new();
        let first = self.query(false);
        let mut wants_all = matches!(first, RtrPdu::ResetQuery { .. });
        let mut current_session = None;
        // The time by which the server has to say something
        let mut answer_by = Some(Instant::now() + patience);
        let mut next_query = None;
        let mut has_agreed_on_version = false;
        self.set_status(ProtoState::Start, "Connected, waiting for data".to_string());
        if write_pdu(&mut writer, &first).await.is_err() {
            return Next::AfterRetry;
        }
        let reading = read_owned(reader);
        tokio::pin!(reading);
        loop {
            let is_idle = answer_by.is_none();
            let query = tokio::select! {
                () = at(self.expires) => {
                    self.expire();
                    if !is_idle && !wants_all {
                        // The changes on the way are for data that is gone.
                        return Next::Now;
                    }
                    continue;
                }
                () = at(answer_by) => {
                    warn!(protocol = %name, "the RPKI cache does not answer, connecting again");
                    if self.version >= 2 && has_agreed_on_version {
                        self.report(&mut writer, TRANSPORT_FAILURE, "no answer").await;
                    }
                    return Next::AfterRetry;
                }
                () = at(next_query), if is_idle => false,
                () = self.reload.notified(), if is_idle => true,
                (reader, result) = &mut reading => {
                    reading.set(read_owned(reader));
                    let pdu = match result {
                        Ok(pdu) => pdu,
                        Err(RtrError::Io(error)) => {
                            let error = match error.kind() {
                                std::io::ErrorKind::UnexpectedEof => "closed".to_string(),
                                _ => error.to_string(),
                            };
                            warn!(protocol = %name, %error, "lost the connection to the RPKI cache");
                            self.set_status(ProtoState::Start, format!("Disconnected ({error})"));
                            // Some do that when they do not know the version.
                            if !has_agreed_on_version && self.version > self.cfg.min_version {
                                self.version -= 1;
                                return Next::Now;
                            }
                            return Next::AfterRetry;
                        }
                        Err(error) => {
                            warn!(protocol = %name, %error, "bad data from the RPKI cache");
                            self.set_status(ProtoState::Start, format!("Error ({error})"));
                            let code = match error {
                                RtrError::UnknownType(_) => UNSUPPORTED_TYPE,
                                RtrError::Providers(_) if self.version >= 2 => WRONG_PROVIDERS,
                                _ => CORRUPT_DATA,
                            };
                            self.report(&mut writer, code, &error.to_string()).await;
                            self.fail();
                            return Next::AfterRetry;
                        }
                    };
                    if answer_by.is_some() {
                        answer_by = Some(Instant::now() + patience);
                    }

                    if let RtrPdu::ErrorReport { error_code, text, version } = &pdu {
                        if *error_code == NO_DATA_AVAILABLE {
                            info!(protocol = %name, %text, "the RPKI cache has no data yet");
                            self.set_status(ProtoState::Up, format!("Waiting (no data: {text})"));
                            answer_by = None;
                            let pause = secs(self.cfg.retry).max(NO_DATA_PATIENCE);
                            next_query = Some(Instant::now() + pause);
                            continue;
                        }
                        let lower = (*version).min(self.version.saturating_sub(1));
                        if *error_code == UNSUPPORTED_VERSION
                            && !has_agreed_on_version
                            && lower < self.version
                            && lower >= self.cfg.min_version
                        {
                            info!(protocol = %name, version = lower, "the RPKI cache wants an older version of the protocol");
                            self.version = lower;
                            return Next::Now;
                        }
                        warn!(protocol = %name, error_code, %text, "the RPKI cache reports an error");
                        self.set_status(ProtoState::Start, format!("Error {error_code} ({text})"));
                        // The others mean that what we have is still right.
                        let codes = [UNSUPPORTED_VERSION, TRANSPORT_FAILURE, CACHE_RESTART];
                        if !codes.contains(error_code) {
                            self.fail();
                        }
                        return Next::AfterRetry;
                    }

                    let version = pdu.version();
                    if version != self.version {
                        // The server may send news before it has seen our version (RFC 8210 7).
                        if !has_agreed_on_version && matches!(pdu, RtrPdu::SerialNotify { .. }) {
                            continue;
                        }
                        if has_agreed_on_version
                            || !(self.cfg.min_version..self.version).contains(&version)
                        {
                            let text = format!("version {version} instead of {}", self.version);
                            warn!(protocol = %name, "the RPKI cache uses {text}");
                            self.set_status(ProtoState::Start, format!("Error ({text})"));
                            self.report(&mut writer, UNEXPECTED_VERSION, &text).await;
                            if has_agreed_on_version {
                                self.fail();
                            }
                            return Next::AfterRetry;
                        }
                        info!(protocol = %name, version, "the RPKI cache uses an older version of the protocol");
                        self.version = version;
                    }

                    match pdu {
                        RtrPdu::CacheResponse { session_id, .. } => {
                            has_agreed_on_version = true;
                            changes.clear();
                            key_changes.clear();
                            aspa_changes.clear();
                            current_session = Some(session_id);
                            if !wants_all && self.serial.is_some_and(|(_, old, _)| old != session_id) {
                                info!(protocol = %name, "the RPKI cache has started a new session");
                                if self.version >= 2 {
                                    self.report(&mut writer, CORRUPT_DATA, "wrong session").await;
                                    self.fail();
                                }
                                self.serial = None;
                                return Next::Now;
                            }
                            self.set_status(ProtoState::Up, format!("Syncing (v{version})"));
                        }
                        RtrPdu::Ipv4Prefix { announce, mut record, .. }
                        | RtrPdu::Ipv6Prefix { announce, mut record, .. } => {
                            if self.cfg.ignore_max_length {
                                record.max_len = record.longest();
                            }
                            changes.push((announce, record));
                        }
                        RtrPdu::EndOfData {
                            session_id,
                            serial,
                            refresh_interval,
                            retry_interval,
                            expire_interval,
                            ..
                        } => {
                            if current_session != Some(session_id) {
                                warn!(protocol = %name, "the RPKI cache mixes up its sessions");
                                let text = "wrong session at the end of the data";
                                self.set_status(ProtoState::Start, format!("Error ({text})"));
                                self.report(&mut writer, CORRUPT_DATA, text).await;
                                self.fail();
                                return Next::AfterRetry;
                            }
                            if wants_all {
                                let new = changes.drain(..).filter(|(announce, _)| *announce);
                                let new = new.map(|(_, record)| record);
                                let all = new.chain(self.cfg.static_roas.iter().copied());
                                self.roas.replace_source(&name, all);
                                let new = key_changes.drain(..).filter(|(announce, _)| *announce);
                                let new = new.map(|(_, key)| key);
                                let all = new.chain(self.cfg.static_keys.iter().cloned());
                                self.keys.replace_source(&name, all);
                                let new = aspa_changes.drain(..);
                                self.roas.replace_aspas(&name, new.filter(|r| !r.providers.is_empty()));
                            } else {
                                // Entries of the configuration stay, whatever the server says.
                                let fixed = &self.cfg.static_roas;
                                let changes = changes
                                    .drain(..)
                                    .filter(|(announce, roa)| *announce || !fixed.contains(roa));
                                self.roas.update_source(&name, changes);
                                let fixed = &self.cfg.static_keys;
                                let changes = key_changes
                                    .drain(..)
                                    .filter(|(announce, key)| *announce || !fixed.contains(key));
                                self.keys.update_source(&name, changes);
                                self.roas.update_aspas(&name, aspa_changes.drain(..));
                            }
                            wants_all = false;
                            self.serial = Some((version, session_id, serial));
                            for (interval, new, least) in [
                                (&mut self.cfg.refresh, refresh_interval, 10),
                                (&mut self.cfg.retry, retry_interval, 1),
                                (&mut self.cfg.expire, expire_interval, 60),
                            ] {
                                if let Some(new) = new.filter(|n| *n > 0 && !interval.keep) {
                                    interval.secs = u64::from(new).max(least);
                                }
                            }
                            let now = Instant::now();
                            self.expires = Some(now + secs(self.cfg.expire));
                            next_query = Some(now + secs(self.cfg.refresh));
                            answer_by = None;
                            self.hold = None;
                            let roas = self.roas.len_of(&name);
                            let mut others = String::new();
                            for (count, what) in [
                                (self.keys.len_of(&name), "router keys"),
                                (self.roas.aspas_of(&name), "ASPAs"),
                            ] {
                                if count > 0 {
                                    others += &format!(", {count} {what}");
                                }
                            }
                            self.set_status(
                                ProtoState::Up,
                                format!("Established (v{version}, serial {serial}, {roas} ROAs{others})"),
                            );
                            info!(protocol = %name, version, serial, roas, "RPKI data is complete");
                        }
                        RtrPdu::SerialNotify { session_id, serial, .. } => {
                            if is_idle && self.serial.is_some_and(|old| (old.1, old.2) != (session_id, serial)) {
                                next_query = Some(Instant::now());
                            }
                        }
                        RtrPdu::CacheReset { .. } => {
                            self.serial = None;
                            next_query = Some(Instant::now());
                            answer_by = None;
                        }
                        RtrPdu::RouterKey { announce, ski, asn, spki, .. } => {
                            let key = RouterKeyRecord { asn, id: ski, key: spki };
                            key_changes.push((announce, key));
                        }
                        RtrPdu::Aspa { record, .. } => aspa_changes.push(record),
                        // Not for a router: `ErrorReport` is handled above.
                        RtrPdu::SerialQuery { .. }
                        | RtrPdu::ResetQuery { .. }
                        | RtrPdu::ErrorReport { .. } => {}
                    }
                    continue;
                }
            };
            changes.clear();
            key_changes.clear();
            aspa_changes.clear();
            let query = self.query(query);
            wants_all = matches!(query, RtrPdu::ResetQuery { .. });
            answer_by = Some(Instant::now() + patience);
            if write_pdu(&mut writer, &query).await.is_err() {
                return Next::AfterRetry;
            }
        }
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

    fn learns_routes_again(&self) -> bool {
        self.cfg.server.is_some()
    }

    async fn run(
        self: Box<Self>,
        mut ctx: ProtocolContext,
        mut cmd_rx: mpsc::Receiver<ProtoCmd>,
    ) -> anyhow::Result<()> {
        let since = SystemTime::now();
        let RpkiConfig { name, table, .. } = self.cfg.clone();
        ctx.roa_table.set_tables(&name, self.cfg.roa_tables.clone());
        ctx.roa_table
            .replace_source(&name, self.cfg.static_roas.iter().copied());
        ctx.router_keys
            .replace_source(&name, self.cfg.static_keys.iter().cloned());
        let fixed = fixed_source(&name);
        ctx.roa_table
            .replace_aspas(&fixed, self.cfg.static_aspas.iter().cloned());

        let configured = format!("{} ROAs from the configuration", self.cfg.static_roas.len());
        let status: Status = Arc::new(Mutex::new((ProtoState::Up, configured)));
        let reload = Arc::new(Notify::new());
        let client = self.cfg.server.clone().map(|server| Client {
            server,
            roas: ctx.roa_table.clone(),
            keys: ctx.router_keys.clone(),
            status: Arc::clone(&status),
            reload: Arc::clone(&reload),
            hold: ctx.restart_hold.take(),
            version: self.cfg.max_version,
            serial: None,
            expires: None,
            cfg: self.cfg,
        });
        let client = async {
            match client {
                Some(client) => {
                    client.set_status(ProtoState::Start, "Connecting".to_string());
                    client.run().await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(client);
        loop {
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                () = &mut client => break,
                cmd = cmd_rx.recv() => match cmd {
                    Some(ProtoCmd::GetStatus(reply)) => {
                        let (state, info) = status.lock().expect("no panics while locked").clone();
                        let _ = reply.send(ProtoStatus {
                            name: name.clone(),
                            class: ProtoClass::Rpki,
                            table: table.clone(),
                            state,
                            info,
                            since,
                        });
                    }
                    Some(ProtoCmd::Reload(reply)) => {
                        reload.notify_one();
                        let _ = reply.send(Ok(()));
                    }
                    Some(ProtoCmd::Shutdown) | None => break,
                }
            }
        }
        ctx.roa_table.clear_source(&name);
        ctx.roa_table.replace_aspas(&name, []);
        ctx.roa_table.replace_aspas(&fixed, []);
        ctx.router_keys.replace_source(&name, []);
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
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    fn prefix(version: u8, announce: bool, prefix: &str, max_len: u8, asn: u32) -> RtrPdu {
        let prefix: NetAddr = prefix.parse().unwrap();
        let record = RoaRecord {
            prefix,
            max_len,
            asn,
        };
        match prefix {
            NetAddr::V4(_) => RtrPdu::Ipv4Prefix {
                version,
                announce,
                record,
            },
            _ => RtrPdu::Ipv6Prefix {
                version,
                announce,
                record,
            },
        }
    }

    fn key(announce: bool, id: u8) -> RtrPdu {
        RtrPdu::RouterKey {
            version: 1,
            announce,
            ski: [id; 20],
            asn: 65010,
            spki: vec![id],
        }
    }

    fn end(version: u8, serial: u32) -> RtrPdu {
        RtrPdu::EndOfData {
            version,
            session_id: 7,
            serial,
            refresh_interval: Some(300),
            retry_interval: Some(60),
            expire_interval: Some(600),
        }
    }

    async fn send(sock: &mut TcpStream, pdus: &[RtrPdu]) {
        for pdu in pdus {
            write_pdu(sock, pdu).await.unwrap();
        }
    }

    async fn info(daemon: &IrisDaemon) -> String {
        daemon.list_protocols().await[0].info.clone()
    }

    async fn wait_for(daemon: &IrisDaemon, text: &str) {
        for _ in 0..200 {
            if info(daemon).await.contains(text) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("`{}` instead of `{text}`", info(daemon).await);
    }

    async fn start(change: impl FnOnce(&mut RpkiConfig)) -> (IrisDaemon, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kernel = Arc::new(MemoryKernelBackend::new());
        let daemon = IrisDaemon::new(Ipv4Addr::new(10, 0, 0, 1), kernel);
        let table = daemon.create_table("main4", AddrFamily::Ipv4);
        table.await.unwrap();
        let interval = |secs| Interval { secs, keep: false };
        let mut cfg = RpkiConfig {
            name: "rpki1".into(),
            table: "main4".into(),
            server: Some(Server {
                host: "localhost".into(),
                port: listener.local_addr().unwrap().port(),
                ssh: None,
            }),
            refresh: interval(60),
            retry: interval(1),
            expire: interval(7200),
            min_version: 0,
            max_version: 1,
            ignore_max_length: false,
            roa_tables: vec!["r4".into()],
            static_roas: Vec::new(),
            static_aspas: Vec::new(),
            static_keys: Vec::new(),
        };
        change(&mut cfg);
        let protocol = Box::new(RpkiProtocol::new(cfg));
        daemon.spawn_protocol(protocol).await.unwrap();
        (daemon, listener)
    }

    #[tokio::test]
    async fn gets_all_roas_and_then_changes() {
        let (daemon, listener) = start(|_| ()).await;
        let (mut sock, _) = listener.accept().await.unwrap();
        let first = read_pdu(&mut sock).await.unwrap();
        assert_eq!(first, RtrPdu::ResetQuery { version: 1 });
        let response = RtrPdu::CacheResponse {
            version: 1,
            session_id: 7,
        };
        send(&mut sock, std::slice::from_ref(&response)).await;
        // A status query handled while a PDU is only partially received must not desync the stream
        let bytes = encode_pdu(&prefix(1, true, "198.51.100.0/24", 24, 65010));
        let (head, tail) = bytes.split_at(12);
        sock.write_all(head).await.unwrap();
        wait_for(&daemon, "Syncing").await;
        sock.write_all(tail).await.unwrap();
        send(
            &mut sock,
            &[
                prefix(1, true, "2001:db8::/32", 48, 65011),
                key(true, 1),
                key(true, 2),
                end(1, 42),
            ],
        )
        .await;
        wait_for(&daemon, "serial 42, 2 ROAs, 2 router keys").await;
        let has_key = |id: u8| daemon.router_keys().any(65010, &[id; 20], |k| k == [id]);
        assert!(has_key(1) && has_key(2) && !has_key(3));
        let roa = daemon.roa_table();
        let pfx: NetAddr = "198.51.100.0/24".parse().unwrap();
        assert_eq!(roa.validate(pfx, 65010), RoaStatus::Valid);
        assert_eq!(roa.validate_in(Some("r4"), pfx, 65999), RoaStatus::Invalid);
        assert_eq!(roa.validate_in(Some("r6"), pfx, 65999), RoaStatus::Unknown);

        let news = RtrPdu::SerialNotify {
            version: 1,
            session_id: 7,
            serial: 43,
        };
        send(&mut sock, &[news]).await;
        let query = RtrPdu::SerialQuery {
            version: 1,
            session_id: 7,
            serial: 42,
        };
        assert_eq!(read_pdu(&mut sock).await.unwrap(), query);
        let changes = [
            response,
            prefix(1, false, "198.51.100.0/24", 24, 65010),
            prefix(1, true, "203.0.113.0/24", 24, 65012),
            key(false, 1),
            end(1, 43),
        ];
        send(&mut sock, &changes).await;
        wait_for(&daemon, "serial 43, 2 ROAs, 1 router keys").await;
        assert!(has_key(2) && !has_key(1));
        assert_eq!(roa.validate(pfx, 65010), RoaStatus::Unknown);

        // A reload asks for everything.
        daemon.reload_protocol("rpki1").await.unwrap();
        let again = read_pdu(&mut sock).await.unwrap();
        assert_eq!(again, RtrPdu::ResetQuery { version: 1 });
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn changes_for_data_that_has_expired_are_not_used() {
        let expire = Interval {
            secs: 1,
            keep: true,
        };
        let (daemon, listener) = start(|cfg| cfg.expire = expire).await;
        let (mut sock, _) = listener.accept().await.unwrap();
        read_pdu(&mut sock).await.unwrap();
        let response = RtrPdu::CacheResponse {
            version: 1,
            session_id: 7,
        };
        let roa = prefix(1, true, "198.51.100.0/24", 24, 65010);
        send(&mut sock, &[response.clone(), roa, end(1, 42)]).await;
        wait_for(&daemon, "1 ROAs").await;
        let news = RtrPdu::SerialNotify {
            version: 1,
            session_id: 7,
            serial: 43,
        };
        send(&mut sock, &[news]).await;
        let query = read_pdu(&mut sock).await.unwrap();
        assert!(matches!(query, RtrPdu::SerialQuery { .. }));
        send(&mut sock, &[response]).await;
        // The rest takes too long, so it asks for everything instead.
        let again = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await;
        let (mut sock, _) = again.expect("a new connection").unwrap();
        let again = read_pdu(&mut sock).await.unwrap();
        assert_eq!(again, RtrPdu::ResetQuery { version: 1 });
        daemon.shutdown().await;
    }

    #[tokio::test]
    async fn providers_come_with_version_2() {
        let record = |customer, providers: &[u32]| AspaRecord {
            customer,
            providers: providers.iter().copied().collect(),
        };
        let (daemon, listener) = start(|cfg| {
            cfg.max_version = 2;
            cfg.static_aspas = vec![record(1, &[9])];
        })
        .await;
        let (mut sock, _) = listener.accept().await.unwrap();
        let first = read_pdu(&mut sock).await.unwrap();
        assert_eq!(first, RtrPdu::ResetQuery { version: 2 });
        let aspa = |customer, providers: &[u32]| RtrPdu::Aspa {
            version: 2,
            record: record(customer, providers),
        };
        let response = RtrPdu::CacheResponse {
            version: 2,
            session_id: 7,
        };
        let data = [
            response.clone(),
            prefix(2, true, "10.0.0.0/8", 8, 2),
            aspa(1, &[2, 3]),
            aspa(2, &[0]),
            end(2, 1),
        ];
        send(&mut sock, &data).await;
        wait_for(&daemon, "v2, serial 1, 1 ROAs, 2 ASPAs").await;
        let table = daemon.roa_table();
        assert_eq!(table.aspas(), [record(1, &[2, 3, 9]), record(2, &[0])]);

        daemon.reload_protocol("rpki1").await.unwrap();
        read_pdu(&mut sock).await.unwrap();
        send(&mut sock, &data).await;
        let news = RtrPdu::SerialNotify {
            version: 2,
            session_id: 7,
            serial: 2,
        };
        send(&mut sock, &[news]).await;
        read_pdu(&mut sock).await.unwrap();
        let changes = [response, aspa(1, &[4]), aspa(2, &[]), end(2, 2)];
        send(&mut sock, &changes).await;
        wait_for(&daemon, "serial 2, 1 ROAs, 1 ASPAs").await;
        assert_eq!(table.aspas(), [record(1, &[4, 9])]);

        // Nothing of the server stays after an error.
        send(&mut sock, &[aspa(3, &[3])]).await;
        let report = read_pdu(&mut sock).await.unwrap();
        let RtrPdu::ErrorReport { error_code, .. } = report else {
            panic!("{report:?}");
        };
        assert_eq!(error_code, WRONG_PROVIDERS);
        wait_for(&daemon, "Error").await;
        assert!(table.is_empty());
        assert_eq!(table.aspas(), [record(1, &[9])]);
        daemon.shutdown().await;
        assert!(table.aspas().is_empty());
    }

    #[tokio::test]
    async fn older_servers_and_options() {
        let fixed = RoaRecord {
            prefix: "192.0.2.0/24".parse().unwrap(),
            max_len: 24,
            asn: 1,
        };
        let (daemon, listener) = start(|cfg| {
            cfg.ignore_max_length = true;
            cfg.static_roas = vec![fixed];
        })
        .await;
        // One that only knows version 0
        let (mut sock, _) = listener.accept().await.unwrap();
        read_pdu(&mut sock).await.unwrap();
        let error = RtrPdu::ErrorReport {
            version: 0,
            error_code: UNSUPPORTED_VERSION,
            text: "what?".into(),
        };
        send(&mut sock, &[error]).await;
        let (mut sock, _) = listener.accept().await.unwrap();
        let query = read_pdu(&mut sock).await.unwrap();
        assert_eq!(query, RtrPdu::ResetQuery { version: 0 });
        let response = RtrPdu::CacheResponse {
            version: 0,
            session_id: 7,
        };
        let data = [response, prefix(0, true, "10.0.0.0/8", 8, 2), end(0, 1)];
        send(&mut sock, &data).await;
        wait_for(&daemon, "v0, serial 1, 2 ROAs").await;
        let roa = daemon.roa_table();
        let longer = "10.1.0.0/16".parse().unwrap();
        assert_eq!(roa.validate(longer, 2), RoaStatus::Valid);
        assert_eq!(roa.validate(fixed.prefix, 1), RoaStatus::Valid);

        // Bad data is reported.
        sock.write_all(&[0, 99, 0, 0, 0, 0, 0, 8]).await.unwrap();
        let report = read_pdu(&mut sock).await.unwrap();
        assert!(matches!(report, RtrPdu::ErrorReport { .. }), "{report:?}");
        daemon.shutdown().await;
        assert!(roa.is_empty());

        // The oldest version that the configuration accepts is newer.
        let (daemon, listener) = start(|cfg| cfg.min_version = 1).await;
        let (mut sock, _) = listener.accept().await.unwrap();
        read_pdu(&mut sock).await.unwrap();
        send(&mut sock, &data).await;
        wait_for(&daemon, "version 0 instead of 1").await;
        assert!(daemon.roa_table().is_empty());
        daemon.shutdown().await;
    }
}
