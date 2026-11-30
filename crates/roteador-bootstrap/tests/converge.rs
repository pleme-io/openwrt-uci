use openwrt_uci_transport::Output;
use roteador_bootstrap::fake::FakeDevice;
use roteador_bootstrap::reconcile::{Action, Desired, Mode, RollbackOutcome, Settle, Verdict, run};
use roteador_bootstrap::ssh::{SshDevice, parse_configs, parse_sha256sum};
use roteador_bootstrap::{Artifact, Probe, sha256};

const ROUTER: &str = "router-a";
const BINARY: &[u8] = b"ubus-http new build";
const OLD_BINARY: &[u8] = b"ubus-http old build";
const FACADE: &[u8] = b"{\"openapi\":\"3.0.3\"}";
const INIT: &[u8] = include_bytes!("../assets/roteador-adapter");

fn desired() -> Desired {
    Desired::new(BINARY.to_vec(), FACADE.to_vec(), INIT.to_vec())
}

fn in_sync() -> FakeDevice {
    FakeDevice::empty()
        .with_file(Artifact::Binary, BINARY)
        .with_file(Artifact::Facade, FACADE)
        .with_file(Artifact::InitScript, INIT)
        .serving()
}

fn apply(device: &mut FakeDevice) -> roteador_bootstrap::Receipt {
    run(device, ROUTER, &desired(), Mode::Apply, Settle::immediate())
}

fn action(receipt: &roteador_bootstrap::Receipt, artifact: Artifact) -> Action {
    receipt
        .files
        .iter()
        .find(|f| f.artifact == artifact)
        .map(|f| f.action)
        .expect("artifact in receipt")
}

#[test]
fn sha256_matches_published_vectors() {
    assert_eq!(
        sha256::hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256::hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256::hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256::hex(&[b'a'; 1000]),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
}

#[test]
fn bundled_init_script_is_the_measured_device_file() {
    assert_eq!(
        sha256::hex(INIT),
        "863ff2d259444b45369896f582d114380aace5370b4c12ba172c0300dd3488c6"
    );
}

#[test]
fn absent_adapter_is_installed() {
    let mut device = FakeDevice::empty();
    let receipt = apply(&mut device);

    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(receipt.exit_code(), 0);
    for artifact in Artifact::ALL {
        assert_eq!(action(&receipt, artifact), Action::Install);
    }
    assert_eq!(device.file(Artifact::Binary.path()), Some(BINARY));
    assert_eq!(device.file(Artifact::Facade.path()), Some(FACADE));
    assert_eq!(device.file(Artifact::InitScript.path()), Some(INIT));
    assert_eq!(
        device
            .modes
            .get(Artifact::Binary.path())
            .map(String::as_str),
        Some("755")
    );
    assert!(device.file(Artifact::Binary.previous()).is_none());
    assert!(device.enabled && device.running);
    assert!(receipt.enabled && receipt.restarted && receipt.changed());
    assert_eq!(
        receipt.adapter_after,
        Some(Probe::Answering { packages: 3 })
    );
}

#[test]
fn identical_adapter_is_left_alone() {
    let mut device = in_sync();
    let receipt = apply(&mut device);

    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(receipt.exit_code(), 0);
    assert!(device.mutations().is_empty(), "{:?}", device.mutations());
    for artifact in Artifact::ALL {
        assert_eq!(action(&receipt, artifact), Action::None);
    }
    assert!(!receipt.changed());
}

#[test]
fn changed_binary_is_replaced_and_previous_kept() {
    let mut device = in_sync().with_file(Artifact::Binary, OLD_BINARY);
    let receipt = apply(&mut device);

    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(action(&receipt, Artifact::Binary), Action::Replace);
    assert_eq!(action(&receipt, Artifact::Facade), Action::None);
    assert_eq!(action(&receipt, Artifact::InitScript), Action::None);
    assert_eq!(device.file(Artifact::Binary.path()), Some(BINARY));
    assert_eq!(device.file(Artifact::Binary.previous()), Some(OLD_BINARY));
    assert!(device.file(Artifact::Binary.staged()).is_none());
    assert_eq!(
        device.mutations(),
        [
            "prepare",
            "stage binary",
            "keep-previous binary",
            "commit binary",
            "restart"
        ]
    );
    let binary = &receipt.files[0];
    assert_eq!(
        binary.before.as_deref(),
        Some(sha256::hex(OLD_BINARY).as_str())
    );
    assert_eq!(binary.after.as_deref(), Some(sha256::hex(BINARY).as_str()));
    assert!(binary.previous_kept);
}

#[test]
fn stopped_service_is_restarted() {
    let mut device = in_sync();
    device.running = false;
    let receipt = apply(&mut device);

    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(device.mutations(), ["restart"]);
    assert!(receipt.restarted);
    assert_eq!(receipt.service_before.map(|s| s.running), Some(false));
    assert_eq!(receipt.service_after.map(|s| s.running), Some(true));
}

#[test]
fn disabled_service_is_enabled_without_restart() {
    let mut device = in_sync();
    device.enabled = false;
    let receipt = apply(&mut device);

    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(device.mutations(), ["enable"]);
}

#[test]
fn unreachable_device_is_blind() {
    let mut device = in_sync();
    device.unreachable = true;
    let receipt = apply(&mut device);

    assert!(matches!(receipt.verdict, Verdict::Blind(_)));
    assert_eq!(receipt.exit_code(), 2);
    assert_eq!(device.mutations(), [] as [&str; 0]);
}

#[test]
fn check_mode_reports_drift_and_acts_on_nothing() {
    let mut device = in_sync().with_file(Artifact::Binary, OLD_BINARY);
    device.running = false;
    let receipt = run(
        &mut device,
        ROUTER,
        &desired(),
        Mode::Check,
        Settle::immediate(),
    );

    assert!(device.mutations().is_empty(), "{:?}", device.mutations());
    assert_eq!(receipt.exit_code(), 1);
    let Verdict::Refused(reason) = &receipt.verdict else {
        panic!("expected refused, got {:?}", receipt.verdict)
    };
    assert!(reason.contains("binary replace"), "{reason}");
    assert!(reason.contains("service restart"), "{reason}");
    assert!(!receipt.changed());
}

#[test]
fn check_mode_in_sync_converges() {
    let mut device = in_sync();
    let receipt = run(
        &mut device,
        ROUTER,
        &desired(),
        Mode::Check,
        Settle::immediate(),
    );
    assert_eq!(receipt.verdict, Verdict::Converged);
    assert_eq!(device.mutations(), [] as [&str; 0]);
}

fn refusal(receipt: &roteador_bootstrap::Receipt) -> &str {
    let Verdict::Refused(reason) = &receipt.verdict else {
        panic!("expected refused, got {:?}", receipt.verdict)
    };
    reason
}

#[test]
fn successful_replace_needs_no_rollback() {
    let mut device = in_sync().with_file(Artifact::Binary, OLD_BINARY);
    let receipt = apply(&mut device);
    assert_eq!(receipt.verdict, Verdict::Converged);
    assert!(receipt.rollback.is_none());
    assert!(!device.mutations().iter().any(|m| m.starts_with("restore")));
}

#[test]
fn failed_new_adapter_is_rolled_back() {
    const OLD_FACADE: &[u8] = b"{\"openapi\":\"old\"}";
    let mut device = in_sync()
        .with_file(Artifact::Binary, OLD_BINARY)
        .with_file(Artifact::Facade, OLD_FACADE);
    device.broken_binaries.push(BINARY.to_vec());
    let receipt = apply(&mut device);

    assert_eq!(receipt.exit_code(), 1);
    let reason = refusal(&receipt);
    assert!(reason.starts_with("rolled back:"), "{reason}");
    assert!(reason.contains("does not answer uci configs"), "{reason}");
    let rollback = receipt.rollback.as_ref().expect("rollback recorded");
    assert_eq!(rollback.outcome, RollbackOutcome::RolledBack);
    assert_eq!(rollback.restored, [Artifact::Binary, Artifact::Facade]);
    assert!(rollback.adapter.answering());
    assert_eq!(device.file(Artifact::Binary.path()), Some(OLD_BINARY));
    assert_eq!(device.file(Artifact::Facade.path()), Some(OLD_FACADE));
    assert_eq!(device.file(Artifact::Facade.previous()), Some(OLD_FACADE));
    assert!(device.file(Artifact::InitScript.previous()).is_none());
    assert_eq!(
        device.mutations(),
        [
            "prepare",
            "stage binary",
            "stage facade",
            "keep-previous binary",
            "commit binary",
            "keep-previous facade",
            "commit facade",
            "restart",
            "restore-previous binary",
            "restore-previous facade",
            "restart",
        ]
    );
    assert!(
        receipt
            .to_json()
            .render()
            .contains("\"outcome\": \"rolled back\"")
    );
}

#[test]
fn failed_rollback_leaves_files_for_a_human() {
    let mut device = in_sync().with_file(Artifact::Binary, OLD_BINARY);
    device.broken_binaries.push(BINARY.to_vec());
    device.broken_binaries.push(OLD_BINARY.to_vec());
    let receipt = apply(&mut device);

    assert_eq!(receipt.exit_code(), 1);
    let reason = refusal(&receipt);
    assert!(reason.starts_with("rollback failed:"), "{reason}");
    assert!(reason.contains("left in place"), "{reason}");
    let rollback = receipt.rollback.as_ref().expect("rollback recorded");
    assert_eq!(rollback.outcome, RollbackOutcome::Failed);
    assert_eq!(device.file(Artifact::Binary.path()), Some(OLD_BINARY));
    assert_eq!(device.file(Artifact::Binary.previous()), Some(OLD_BINARY));
}

#[test]
fn failed_fresh_install_has_nothing_to_roll_back() {
    let mut device = FakeDevice::empty();
    device.broken_binaries.push(BINARY.to_vec());
    let receipt = apply(&mut device);

    assert_eq!(receipt.exit_code(), 1);
    assert!(refusal(&receipt).contains("does not answer uci configs"));
    assert!(receipt.rollback.is_none());
}

#[test]
fn receipt_renders_every_field() {
    let mut device = in_sync().with_file(Artifact::Binary, OLD_BINARY);
    let json = apply(&mut device).to_json().render();
    for needle in [
        "\"router\": \"router-a\"",
        "\"mode\": \"apply\"",
        "\"verdict\": \"converged\"",
        "\"action\": \"replace\"",
        "\"previousKept\": true",
        "\"restarted\": true",
        "\"answering\": true",
    ] {
        assert!(json.contains(needle), "{needle} missing from {json}");
    }
}

#[test]
fn ssh_argv_refuses_multiplexing_and_ends_at_the_router() {
    let device = SshDevice::new(ROUTER, "/nonexistent/known_hosts".into(), 7);
    let argv = device.argv();
    assert_eq!(argv.last().map(String::as_str), Some("root@router-a"));
    for opt in [
        "BatchMode=yes",
        "ConnectTimeout=7",
        "ControlMaster=no",
        "ControlPath=none",
        "StrictHostKeyChecking=accept-new",
        "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "HostKeyAlgorithms=+ssh-rsa",
    ] {
        let at = argv
            .iter()
            .position(|a| a == opt)
            .unwrap_or_else(|| panic!("{opt} missing from {argv:?}"));
        assert_eq!(argv[at - 1], "-o");
    }
}

fn output(stdout: &str, stderr: &str, exit_code: i32) -> Output {
    Output {
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        exit_code,
    }
}

#[test]
fn busybox_sha256sum_is_read_by_path() {
    let path = Artifact::Facade.path();
    let hash = "b1eb4dec8256026ecb2f62c3ab82f8919b6e61dfd9a11df094a83bf762a6c035";
    assert_eq!(
        parse_sha256sum(path, &output(&format!("{hash}  {path}\n"), "", 0)),
        Some(Ok(hash.to_owned()))
    );
    assert_eq!(
        parse_sha256sum(
            path,
            &output(
                "",
                &format!("sha256sum: can't open '{path}': No such file or directory\n"),
                1
            )
        ),
        None
    );
    assert!(matches!(
        parse_sha256sum(path, &output("", "sha256sum: Permission denied\n", 1)),
        Some(Err(_))
    ));
    assert!(matches!(
        parse_sha256sum(path, &output(&format!("{hash}  /other\n"), "", 0)),
        Some(Err(_))
    ));
}

#[test]
fn loopback_answer_needs_a_configs_array() {
    assert_eq!(
        parse_configs("{\"configs\": [\"dhcp\", \"network\"]}"),
        Probe::Answering { packages: 2 }
    );
    assert!(!parse_configs("{\"configs\": []}").answering());
    assert!(!parse_configs("{\"error\": \"x\"}").answering());
    assert!(!parse_configs("Bad Gateway").answering());
}
