//! The data behind both protocols: what `irisd` says and its configuration file.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use iris_rpc::{ActiveConfig, RpcRequest, RpcResponse, send_unix};
use serde_json::{Map, Value, json};

use crate::model::{self, CONFIG};

/// Keeps others from changing something.
pub struct Lock {
    /// Unlocked when closed
    _file: File,
}

pub enum LockError {
    /// Who has it: the process, which is also the number of a NETCONF session
    HeldBy(u32),
    Other(String),
}

/// Access to `irisd` through its control socket
#[derive(Clone)]
pub struct Store {
    socket: PathBuf,
}

impl Store {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    async fn ask(&self, request: RpcRequest) -> Result<RpcResponse, String> {
        match send_unix(&self.socket, &request).await {
            Ok(RpcResponse::Error { message }) => Err(message),
            Ok(response) => Ok(response),
            Err(e) => Err(format!("irisd does not answer: {e}")),
        }
    }

    async fn order(&self, request: RpcRequest) -> Result<String, String> {
        match self.ask(request).await? {
            RpcResponse::Ack { message } => Ok(message),
            _ => Err("unexpected answer of irisd".into()),
        }
    }

    /// The state, in the names of RFC 7951
    pub(crate) async fn state(
        &self,
        table: Option<String>,
        without_routes: bool,
    ) -> Result<Map<String, Value>, String> {
        let request = RpcRequest::ShowYang {
            table,
            without_routes,
        };
        let RpcResponse::Yang(Value::Object(mut state)) = self.ask(request).await? else {
            return Err("unexpected answer of irisd".into());
        };
        if let Value::Object(library) = model::yang_library() {
            state.extend(library);
        }
        Ok(state)
    }

    pub(crate) async fn config(&self) -> Result<ActiveConfig, String> {
        match self.ask(RpcRequest::ShowConfig).await? {
            RpcResponse::Config(config) => Ok(config),
            _ => Err("unexpected answer of irisd".into()),
        }
    }

    /// Makes a configuration the running one.
    pub(crate) async fn apply(
        &self,
        text: &str,
        confirm_within: Option<u32>,
        token: Option<String>,
    ) -> Result<String, String> {
        self.configure(text, false, confirm_within, token).await
    }

    /// Tells whether it could be.
    pub(crate) async fn check(&self, text: &str) -> Result<String, String> {
        self.configure(text, true, None, None).await
    }

    async fn configure(
        &self,
        text: &str,
        check: bool,
        confirm_within: Option<u32>,
        token: Option<String>,
    ) -> Result<String, String> {
        self.order(RpcRequest::Configure {
            path: None,
            text: Some(text.into()),
            check,
            confirm_within,
            token,
        })
        .await
    }

    pub(crate) async fn confirm(&self) -> Result<String, String> {
        self.order(RpcRequest::Confirm).await
    }

    pub(crate) async fn rollback(&self) -> Result<String, String> {
        self.order(RpcRequest::Rollback).await
    }

    /// The configuration for the next start
    pub(crate) async fn read_startup(&self) -> Result<String, String> {
        let path = self.config().await?.path;
        std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))
    }

    /// Replaces it, or leaves it as it is.
    pub(crate) async fn write_startup(&self, text: &str) -> Result<(), String> {
        let path = self.config().await?.path;
        let failed = |e: std::io::Error| format!("cannot write {path}: {e}");
        // Not the link, if it is one
        let target = std::fs::canonicalize(&path).map_err(failed)?;
        let old = std::fs::metadata(&target).map_err(failed)?;
        let mut name = target.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".{}.new", std::process::id()));
        let new = target.with_file_name(name);
        let write = || {
            let mut file = File::create(&new)?;
            // Before there is anything to read
            file.set_permissions(old.permissions())?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&new, &target)
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&new);
            failed(e)
        })
    }

    /// Locks a datastore, among all sessions and `irisctl configure`.
    pub fn lock(&self, datastore: &str) -> Result<Lock, LockError> {
        let failed = |e: std::io::Error| LockError::Other(format!("cannot lock: {e}"));
        let mut path = self.socket.clone().into_os_string();
        path.push(format!(".{datastore}.lock"));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(failed)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let mut owner = String::new();
                let _ = file.read_to_string(&mut owner);
                return Err(LockError::HeldBy(owner.trim().parse().unwrap_or(0)));
            }
            Err(TryLockError::Error(e)) => return Err(failed(e)),
        }
        let owner = std::process::id().to_string();
        let mut write = || {
            file.set_len(0)?;
            file.rewind()?;
            file.write_all(owner.as_bytes())
        };
        write().map_err(failed)?;
        Ok(Lock { _file: file })
    }
}

/// The configuration as YANG data
pub(crate) fn config_data(text: &str) -> (String, Value) {
    (format!("{CONFIG}:config"), json!({ "text": text }))
}
