use crate::device::{Device, DeviceError, Probe, ServiceState};
use crate::layout::Artifact;
use crate::sha256;
use std::time::Duration;
use ubus_facade::json::Json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Check,
    Apply,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Apply => "apply",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Install,
    Replace,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Install => "install",
            Self::Replace => "replace",
        }
    }
}

#[must_use]
pub fn plan(before: Option<&str>, desired: &str) -> Action {
    match before {
        None => Action::Install,
        Some(h) if h == desired => Action::None,
        Some(_) => Action::Replace,
    }
}

#[derive(Debug, Clone)]
pub struct Wanted {
    pub artifact: Artifact,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct Desired {
    pub items: Vec<Wanted>,
}

impl Desired {
    #[must_use]
    pub fn new(binary: Vec<u8>, facade: Vec<u8>, init_script: Vec<u8>) -> Self {
        let items = [
            (Artifact::Binary, binary),
            (Artifact::Facade, facade),
            (Artifact::InitScript, init_script),
        ]
        .into_iter()
        .map(|(artifact, bytes)| Wanted {
            artifact,
            sha256: sha256::hex(&bytes),
            bytes,
        })
        .collect();
        Self { items }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Settle {
    pub attempts: u32,
    pub delay: Duration,
}

impl Settle {
    #[must_use]
    pub fn immediate() -> Self {
        Self {
            attempts: 1,
            delay: Duration::ZERO,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Converged,
    Refused(String),
    Blind(String),
}

#[derive(Debug, Clone)]
pub struct FileReport {
    pub artifact: Artifact,
    pub desired: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub action: Action,
    pub previous_kept: bool,
}

#[derive(Debug, Clone)]
pub struct Receipt {
    pub router: String,
    pub mode: Mode,
    pub files: Vec<FileReport>,
    pub service_before: Option<ServiceState>,
    pub service_after: Option<ServiceState>,
    pub adapter_before: Option<Probe>,
    pub adapter_after: Option<Probe>,
    pub enabled: bool,
    pub restarted: bool,
    pub rollback: Option<Rollback>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackOutcome {
    RolledBack,
    Failed,
}

impl RollbackOutcome {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::RolledBack => "rolled back",
            Self::Failed => "rollback failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rollback {
    pub outcome: RollbackOutcome,
    pub restored: Vec<Artifact>,
    pub service: ServiceState,
    pub adapter: Probe,
}

impl Receipt {
    #[must_use]
    pub fn refused(router: &str, mode: Mode, reason: String) -> Self {
        Self {
            router: router.to_owned(),
            mode,
            files: Vec::new(),
            service_before: None,
            service_after: None,
            adapter_before: None,
            adapter_after: None,
            enabled: false,
            restarted: false,
            rollback: None,
            verdict: Verdict::Refused(reason),
        }
    }

    #[must_use]
    pub fn changed(&self) -> bool {
        self.enabled
            || self.restarted
            || self
                .files
                .iter()
                .any(|f| f.action != Action::None && self.mode == Mode::Apply)
    }

    #[must_use]
    pub fn adapter_failed(&self) -> bool {
        self.adapter_after.as_ref().is_some_and(|p| !p.answering())
            || self.service_after.is_some_and(|s| !s.running)
    }

    #[must_use]
    pub fn can_roll_back(&self) -> bool {
        self.files.iter().any(|f| f.previous_kept)
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.verdict {
            Verdict::Converged => 0,
            Verdict::Refused(_) => 1,
            Verdict::Blind(_) => 2,
        }
    }

    #[must_use]
    pub fn to_json(&self) -> Json {
        let (verdict, reason) = match &self.verdict {
            Verdict::Converged => ("converged", Json::Null),
            Verdict::Refused(r) => ("refused", Json::str(r.clone())),
            Verdict::Blind(r) => ("blind", Json::str(r.clone())),
        };
        let opt = |h: &Option<String>| h.clone().map_or(Json::Null, Json::Str);
        let files = self
            .files
            .iter()
            .map(|f| {
                Json::obj([
                    ("artifact", Json::str(f.artifact.name())),
                    ("path", Json::str(f.artifact.path())),
                    ("desired", Json::str(f.desired.clone())),
                    ("before", opt(&f.before)),
                    ("after", opt(&f.after)),
                    ("action", Json::str(f.action.name())),
                    ("previousKept", Json::Bool(f.previous_kept)),
                ])
            })
            .collect();
        let svc = |s: &Option<ServiceState>| {
            s.map_or(Json::Null, |s| {
                Json::obj([
                    ("enabled", Json::Bool(s.enabled)),
                    ("running", Json::Bool(s.running)),
                ])
            })
        };
        let probe = |p: &Option<Probe>| match p {
            None => Json::Null,
            Some(Probe::Answering { packages }) => Json::obj([
                ("answering", Json::Bool(true)),
                (
                    "packages",
                    Json::Int(i64::try_from(*packages).unwrap_or(i64::MAX)),
                ),
            ]),
            Some(Probe::Silent(d)) => Json::obj([
                ("answering", Json::Bool(false)),
                ("detail", Json::str(d.clone())),
            ]),
        };
        Json::obj([
            ("router", Json::str(self.router.clone())),
            ("mode", Json::str(self.mode.name())),
            ("verdict", Json::str(verdict)),
            ("reason", reason),
            ("changed", Json::Bool(self.changed())),
            ("files", Json::Arr(files)),
            (
                "service",
                Json::obj([
                    ("before", svc(&self.service_before)),
                    ("after", svc(&self.service_after)),
                    ("enabledByTool", Json::Bool(self.enabled)),
                    ("restarted", Json::Bool(self.restarted)),
                ]),
            ),
            (
                "adapter",
                Json::obj([
                    ("before", probe(&self.adapter_before)),
                    ("after", probe(&self.adapter_after)),
                ]),
            ),
            (
                "rollback",
                self.rollback.as_ref().map_or(Json::Null, |r| {
                    Json::obj([
                        ("outcome", Json::str(r.outcome.name())),
                        (
                            "restored",
                            Json::Arr(r.restored.iter().map(|a| Json::str(a.name())).collect()),
                        ),
                        ("service", svc(&Some(r.service))),
                        ("adapter", probe(&Some(r.adapter.clone()))),
                    ])
                }),
            ),
        ])
    }
}

enum Stop {
    Refused(String),
    Blind(String),
}

impl From<DeviceError> for Stop {
    fn from(e: DeviceError) -> Self {
        match e {
            DeviceError::Unreachable(d) => Self::Blind(d),
            DeviceError::Failed { .. } => Self::Refused(e.to_string()),
        }
    }
}

pub fn run<D: Device>(
    device: &mut D,
    router: &str,
    desired: &Desired,
    mode: Mode,
    settle: Settle,
) -> Receipt {
    let mut receipt = Receipt::refused(router, mode, String::new());
    receipt.verdict = match drive(device, desired, mode, settle, &mut receipt) {
        Ok(()) => Verdict::Converged,
        Err(Stop::Refused(r)) => Verdict::Refused(r),
        Err(Stop::Blind(r)) => Verdict::Blind(r),
    };
    receipt
}

fn drift(receipt: &Receipt, needs_enable: bool, needs_restart: bool) -> Vec<String> {
    let mut out: Vec<String> = receipt
        .files
        .iter()
        .filter(|f| f.action != Action::None)
        .map(|f| format!("{} {}", f.artifact.name(), f.action.name()))
        .collect();
    if needs_enable {
        out.push("service not enabled".to_owned());
    }
    if needs_restart {
        out.push("service restart".to_owned());
    }
    out
}

fn drive<D: Device>(
    device: &mut D,
    desired: &Desired,
    mode: Mode,
    settle: Settle,
    receipt: &mut Receipt,
) -> Result<(), Stop> {
    for w in &desired.items {
        let before = device.hash(w.artifact.path())?;
        receipt.files.push(FileReport {
            artifact: w.artifact,
            desired: w.sha256.clone(),
            action: plan(before.as_deref(), &w.sha256),
            before,
            after: None,
            previous_kept: false,
        });
    }
    let service = device.service()?;
    receipt.service_before = Some(service);
    let adapter = device.probe()?;
    let answering = adapter.answering();
    receipt.adapter_before = Some(adapter);

    let files_change = receipt.files.iter().any(|f| f.action != Action::None);
    let needs_enable = !service.enabled;
    let needs_restart = files_change || !service.running || !answering;

    if mode == Mode::Check {
        let d = drift(receipt, needs_enable, needs_restart);
        return if d.is_empty() {
            Ok(())
        } else {
            Err(Stop::Refused(format!(
                "not converged (check mode acted on nothing): {}",
                d.join(", ")
            )))
        };
    }

    if files_change {
        device.prepare()?;
    }
    for (w, f) in desired.items.iter().zip(&receipt.files) {
        if f.action == Action::None {
            continue;
        }
        device.stage(w.artifact, &w.bytes)?;
        let staged = device.hash(w.artifact.staged())?;
        if staged.as_deref() != Some(w.sha256.as_str()) {
            return Err(Stop::Refused(format!(
                "staged {} at {} hashes {}, expected {}; nothing was moved into place",
                w.artifact.name(),
                w.artifact.staged(),
                staged.as_deref().unwrap_or("nothing"),
                w.sha256
            )));
        }
    }
    for f in &mut receipt.files {
        if f.action == Action::None {
            continue;
        }
        if f.before.is_some() {
            device.keep_previous(f.artifact)?;
            f.previous_kept = true;
        }
        device.commit(f.artifact)?;
    }
    if needs_enable {
        device.enable()?;
        receipt.enabled = true;
    }
    if needs_restart {
        device.restart()?;
        receipt.restarted = true;
    }

    match verify(device, settle, receipt) {
        Err(Stop::Refused(reason)) if receipt.adapter_failed() && receipt.can_roll_back() => {
            Err(roll_back(device, settle, receipt, &reason)?)
        }
        other => other,
    }
}

fn settled_probe<D: Device>(device: &mut D, settle: Settle) -> Result<Probe, Stop> {
    let mut probe = device.probe()?;
    for _ in 1..settle.attempts.max(1) {
        if probe.answering() {
            break;
        }
        std::thread::sleep(settle.delay);
        probe = device.probe()?;
    }
    Ok(probe)
}

fn roll_back<D: Device>(
    device: &mut D,
    settle: Settle,
    receipt: &mut Receipt,
    cause: &str,
) -> Result<Stop, Stop> {
    let restored: Vec<Artifact> = receipt
        .files
        .iter()
        .filter(|f| f.previous_kept)
        .map(|f| f.artifact)
        .collect();
    for artifact in &restored {
        device.restore_previous(*artifact)?;
    }
    device.restart()?;
    let probe = settled_probe(device, settle)?;
    let service = device.service()?;
    let names: Vec<&str> = restored.iter().map(|a| a.name()).collect();
    let recovered = probe.answering() && service.running;
    let outcome = if recovered {
        RollbackOutcome::RolledBack
    } else {
        RollbackOutcome::Failed
    };
    let reason = match &probe {
        Probe::Silent(d) if !recovered => format!(
            "{}: the new adapter failed ({cause}); restored {} and the old adapter is silent too: {d}; the restored files and their .prev copies are left in place",
            outcome.name(),
            names.join(", ")
        ),
        _ if !recovered => format!(
            "{}: the new adapter failed ({cause}); restored {} and the service is not running; the restored files and their .prev copies are left in place",
            outcome.name(),
            names.join(", ")
        ),
        _ => format!(
            "{}: the new adapter failed ({cause}); restored {} and the old adapter answers",
            outcome.name(),
            names.join(", ")
        ),
    };
    receipt.rollback = Some(Rollback {
        outcome,
        restored,
        service,
        adapter: probe,
    });
    Ok(Stop::Refused(reason))
}

fn verify<D: Device>(device: &mut D, settle: Settle, receipt: &mut Receipt) -> Result<(), Stop> {
    for f in &mut receipt.files {
        f.after = device.hash(f.artifact.path())?;
    }
    let probe = settled_probe(device, settle)?;
    receipt.adapter_after = Some(probe.clone());
    let service = device.service()?;
    receipt.service_after = Some(service);

    if let Some(f) = receipt
        .files
        .iter()
        .find(|f| f.after.as_deref() != Some(f.desired.as_str()))
    {
        return Err(Stop::Refused(format!(
            "{} at {} hashes {} after the run, expected {}",
            f.artifact.name(),
            f.artifact.path(),
            f.after.as_deref().unwrap_or("nothing"),
            f.desired
        )));
    }
    if !service.enabled {
        return Err(Stop::Refused(
            "service is not enabled after the run".to_owned(),
        ));
    }
    if !service.running {
        return Err(Stop::Refused(
            "service is not running after the run".to_owned(),
        ));
    }
    if let Probe::Silent(d) = probe {
        return Err(Stop::Refused(format!(
            "adapter does not answer uci configs on loopback after the run: {d}"
        )));
    }
    Ok(())
}
