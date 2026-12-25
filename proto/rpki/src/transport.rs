//! Connections to an RPKI cache (RFC 8210 9): plain TCP, or SSH through the `ssh` program.

use std::path::PathBuf;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// A name or an address
    pub host: String,
    pub port: u16,
    pub ssh: Option<Ssh>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh {
    pub user: String,
    pub private_key: PathBuf,
    /// The keys of servers to accept; else those that the user of this process knows
    pub known_hosts: Option<PathBuf>,
}

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + Send + Unpin>;

pub struct Connection {
    pub reader: Reader,
    pub writer: Writer,
    /// Ends with the connection.
    pub _program: Option<Child>,
}

impl Server {
    pub async fn connect(&self, protocol: &str) -> std::io::Result<Connection> {
        let Some(ssh) = &self.ssh else {
            let stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
            stream.set_nodelay(true)?;
            let (reader, writer) = stream.into_split();
            return Ok(Connection {
                reader: Box::new(BufReader::new(reader)),
                writer: Box::new(writer),
                _program: None,
            });
        };
        let mut program = ssh.command(&self.host, self.port).spawn()?;
        let (stdin, stdout) = (program.stdin.take(), program.stdout.take());
        if let Some(stderr) = program.stderr.take() {
            let protocol = protocol.to_string();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    warn!(%protocol, "ssh: {line}");
                }
            });
        }
        Ok(Connection {
            reader: Box::new(BufReader::new(stdout.expect("is piped"))),
            writer: Box::new(stdin.expect("is piped")),
            _program: Some(program),
        })
    }
}

impl Ssh {
    fn command(&self, host: &str, port: u16) -> Command {
        let mut command = Command::new("ssh");
        // Nobody is there to answer questions, and a server with another key is an attacker.
        for option in [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "IdentitiesOnly=yes",
            "ConnectTimeout=10",
            "ServerAliveInterval=30",
            "ClearAllForwardings=yes",
            "LogLevel=ERROR",
        ] {
            command.args(["-o", option]);
        }
        if let Some(path) = &self.known_hosts {
            let mut option = std::ffi::OsString::from("UserKnownHostsFile=");
            option.push(path);
            command.arg("-o").arg(option);
        }
        command.arg("-i").arg(&self.private_key);
        command.args(["-p", &port.to_string(), "-l", &self.user]);
        command.args(["-T", "-s", "--", host, "rpki-rtr"]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        command.stderr(Stdio::piped()).kill_on_drop(true);
        command
    }
}
