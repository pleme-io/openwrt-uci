use crate::device::{Device, DeviceError, Probe, ServiceState};
use crate::layout::{Artifact, DIR, LOOPBACK_CONFIGS, SERVICE};
use openwrt_uci_transport::{HostKeyPolicy, Output, SshTarget};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use ubus_facade::json::{Json, parse};

const LEGACY_ALGORITHMS: [&str; 2] = [
    "PubkeyAcceptedAlgorithms=+ssh-rsa",
    "HostKeyAlgorithms=+ssh-rsa",
];

#[derive(Debug, Clone)]
pub struct SshDevice {
    argv: Vec<String>,
    pub calls: Vec<Vec<String>>,
}

impl SshDevice {
    #[must_use]
    pub fn new(host: &str, known_hosts: PathBuf, connect_timeout_secs: u32) -> Self {
        let mut target =
            SshTarget::new("root", host, HostKeyPolicy::TrustOnFirstUse { known_hosts });
        target.connect_timeout_secs = connect_timeout_secs;
        Self {
            argv: Self::argv_for(&target),
            calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn argv_for(target: &SshTarget) -> Vec<String> {
        let mut argv = target.args();
        let destination = argv.pop().unwrap_or_default();
        for opt in LEGACY_ALGORITHMS {
            argv.push("-o".to_owned());
            argv.push(opt.to_owned());
        }
        argv.push(destination);
        argv
    }

    #[must_use]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    fn exec(&mut self, remote: &[&str], stdin: Option<&[u8]>) -> Result<Output, DeviceError> {
        self.calls
            .push(remote.iter().map(|s| (*s).to_owned()).collect());
        let mut cmd = Command::new("ssh");
        cmd.args(&self.argv)
            .args(remote)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = cmd
            .spawn()
            .map_err(|e| DeviceError::Unreachable(format!("could not run ssh: {e}")))?;
        if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(bytes).map_err(|e| DeviceError::Failed {
                op: remote.join(" "),
                detail: format!("writing stdin: {e}"),
            })?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| DeviceError::Unreachable(format!("ssh did not finish: {e}")))?;
        let output = Output {
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            exit_code: out.status.code().unwrap_or(-1),
        };
        if output.exit_code == 255 {
            return Err(DeviceError::Unreachable(output.stderr.trim().to_owned()));
        }
        Ok(output)
    }

    fn must(&mut self, remote: &[&str], stdin: Option<&[u8]>) -> Result<Output, DeviceError> {
        let out = self.exec(remote, stdin)?;
        if out.success() {
            Ok(out)
        } else {
            Err(DeviceError::Failed {
                op: remote.join(" "),
                detail: format!("exit {}: {}", out.exit_code, out.stderr.trim()),
            })
        }
    }
}

#[must_use]
pub fn parse_sha256sum(path: &str, out: &Output) -> Option<Result<String, String>> {
    if out.success() {
        let mut parts = out.stdout.split_whitespace();
        let hash = parts.next().unwrap_or_default();
        let named = parts.next().unwrap_or_default();
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && named == path {
            return Some(Ok(hash.to_ascii_lowercase()));
        }
        return Some(Err(format!(
            "unexpected sha256sum output: {}",
            out.stdout.trim()
        )));
    }
    if out.stderr.contains("No such file") {
        return None;
    }
    Some(Err(format!(
        "exit {}: {}",
        out.exit_code,
        out.stderr.trim()
    )))
}

#[must_use]
pub fn parse_configs(body: &str) -> Probe {
    let Ok(Json::Obj(pairs)) = parse(body.trim()) else {
        return Probe::Silent(format!("not a JSON object: {}", body.trim()));
    };
    match pairs.iter().find(|(k, _)| k == "configs").map(|(_, v)| v) {
        Some(Json::Arr(items)) if !items.is_empty() => Probe::Answering {
            packages: items.len(),
        },
        _ => Probe::Silent("answer carries no non-empty `configs` array".to_owned()),
    }
}

impl Device for SshDevice {
    fn hash(&mut self, path: &'static str) -> Result<Option<String>, DeviceError> {
        let out = self.exec(&["sha256sum", path], None)?;
        match parse_sha256sum(path, &out) {
            None => Ok(None),
            Some(Ok(h)) => Ok(Some(h)),
            Some(Err(detail)) => Err(DeviceError::Failed {
                op: format!("sha256sum {path}"),
                detail,
            }),
        }
    }

    fn service(&mut self) -> Result<ServiceState, DeviceError> {
        let enabled = self.exec(&[SERVICE, "enabled"], None)?.success();
        let running = self.exec(&[SERVICE, "running"], None)?.success();
        Ok(ServiceState { enabled, running })
    }

    fn probe(&mut self) -> Result<Probe, DeviceError> {
        let out = self.exec(
            &[
                "curl",
                "-s",
                "-m",
                "5",
                "-X",
                "POST",
                "-d",
                "{}",
                LOOPBACK_CONFIGS,
            ],
            None,
        )?;
        if !out.success() {
            return Ok(Probe::Silent(format!(
                "curl exit {}: {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(parse_configs(&out.stdout))
    }

    fn prepare(&mut self) -> Result<(), DeviceError> {
        self.must(&["mkdir", "-p", DIR], None).map(drop)
    }

    fn stage(&mut self, artifact: Artifact, bytes: &[u8]) -> Result<(), DeviceError> {
        let of = format!("of={}", artifact.staged());
        self.must(&["dd", &of], Some(bytes)).map(drop)
    }

    fn keep_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        self.must(&["cp", "-p", artifact.path(), artifact.previous()], None)
            .map(drop)
    }

    fn restore_previous(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        self.must(&["cp", "-p", artifact.previous(), artifact.staged()], None)?;
        self.must(&["mv", "-f", artifact.staged(), artifact.path()], None)
            .map(drop)
    }

    fn commit(&mut self, artifact: Artifact) -> Result<(), DeviceError> {
        self.must(&["chmod", artifact.mode(), artifact.staged()], None)?;
        self.must(&["mv", "-f", artifact.staged(), artifact.path()], None)
            .map(drop)
    }

    fn enable(&mut self) -> Result<(), DeviceError> {
        self.must(&[SERVICE, "enable"], None).map(drop)
    }

    fn restart(&mut self) -> Result<(), DeviceError> {
        self.must(&[SERVICE, "restart"], None).map(drop)
    }
}
