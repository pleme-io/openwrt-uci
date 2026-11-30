use roteador_bootstrap::reconcile::{Desired, Mode, Receipt, Settle, run};
use roteador_bootstrap::ssh::SshDevice;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
roteador-bootstrap: install and verify the ubus-http adapter on an OpenWrt router

USAGE:
    roteador-bootstrap --router NAME --binary PATH --facade PATH --init-script PATH
                       [--known-hosts PATH] [--check]

    --router NAME        ssh name of the router (login root)
    --binary PATH        ubus-http built for the router's target
    --facade PATH        the facade OpenAPI spec the adapter serves
    --init-script PATH   the procd script for /etc/init.d/roteador-adapter
    --known-hosts PATH   host keys, trust on first use [default: ~/.ssh/known_hosts]
    --check              read and report; change nothing

EXIT: 0 converged, 1 refused (named reason), 2 blind (device unreachable).
";

struct Args {
    router: String,
    binary: PathBuf,
    facade: PathBuf,
    init_script: PathBuf,
    known_hosts: PathBuf,
    mode: Mode,
}

fn parse(argv: &[String]) -> Result<Args, String> {
    let mut router = None;
    let mut binary = None;
    let mut facade = None;
    let mut init_script = None;
    let mut known_hosts = None;
    let mut mode = Mode::Apply;
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--router" => router = Some(value()?),
            "--binary" => binary = Some(PathBuf::from(value()?)),
            "--facade" => facade = Some(PathBuf::from(value()?)),
            "--init-script" => init_script = Some(PathBuf::from(value()?)),
            "--known-hosts" => known_hosts = Some(PathBuf::from(value()?)),
            "--check" => mode = Mode::Check,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let known_hosts = match known_hosts {
        Some(p) => p,
        None => std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".ssh/known_hosts"))
            .ok_or("--known-hosts not given and HOME is unset")?,
    };
    Ok(Args {
        router: router.ok_or("--router is required")?,
        binary: binary.ok_or("--binary is required")?,
        facade: facade.ok_or("--facade is required")?,
        init_script: init_script.ok_or("--init-script is required")?,
        known_hosts,
        mode,
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprint!("{e}\n\n{USAGE}");
            return ExitCode::from(1);
        }
    };
    let receipt = match (
        read(&args.binary),
        read(&args.facade),
        read(&args.init_script),
    ) {
        (Ok(b), Ok(f), Ok(i)) => {
            let mut device = SshDevice::new(&args.router, args.known_hosts.clone(), 10);
            let settle = Settle {
                attempts: 10,
                delay: Duration::from_secs(1),
            };
            run(
                &mut device,
                &args.router,
                &Desired::new(b, f, i),
                args.mode,
                settle,
            )
        }
        (b, f, i) => {
            let reason = [b.err(), f.err(), i.err()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; ");
            Receipt::refused(&args.router, args.mode, reason)
        }
    };
    print!("{}", receipt.to_json().render());
    ExitCode::from(receipt.exit_code())
}
