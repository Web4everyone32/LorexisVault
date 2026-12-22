//! Several real processes sharing one state file. Each test re-runs this test
//! binary as its child processes. Clocks are fixed, so no lease or rate window
//! ends during a race.

mod common;

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use vault_agent_auth::{Capability, Decision, Limits, ReasonCode, Request};
use vault_agent_store::{AgentStore, CallError, StoreError, request_disable, system_clock};
use vault_storage::StorageError;

const ROLE: &str = "LVAULT_AGENT_STORE_ROLE";
const STATE: &str = "LVAULT_AGENT_STORE_STATE";
const PROCESSES: usize = 6;

/// Not a test of its own: the entry point of child processes.
#[test]
fn child_process() {
    let Ok(role) = env::var(ROLE) else { return };
    let path = env::var_os(STATE).unwrap();
    let path = Path::new(&path);
    if role == "abort-in-transaction" {
        // Opening reads no clock; a decision reads it while its transaction
        // holds the write lock.
        let clock = || {
            say("in transaction");
            std::process::abort()
        };
        let store = server(path, Box::new(clock));
        let _ = store.decide(&status());
        unreachable!("the clock aborts");
    }
    if role == "flood" {
        let store = server(path, system_clock());
        say("ready");
        wait_for_line();
        flood(&store);
        return;
    }
    let store = server(path, fixed(1));
    say("ready");
    wait_for_line();
    match role.as_str() {
        "use" => race(&store, &status(), 6, true),
        "hold" => race(&store, &status(), 2, false),
        "approved" => race(&store, &trash(), 1, true),
        "live-call" => {
            let call = store
                .decide(&status())
                .unwrap()
                .decision
                .into_call()
                .unwrap();
            assert_eq!(store.revalidate(&call), Ok(()));
            say("started");
            wait_for_line();
            match store.revalidate(&call) {
                Err(CallError::Denied(reason)) => say(reason.audit_code()),
                other => say(&format!("{other:?}")),
            }
        }
        "abort-after-allow" => {
            let outcome = store.decide(&status()).unwrap();
            assert!(outcome.decision.is_allow());
            std::process::abort();
        }
        other => panic!("unknown role {other}"),
    }
}

/// Decides without pause, ignoring a busy lock, until agents are disabled. The
/// clock moves, so every decision writes, denied ones included.
fn flood(store: &AgentStore) {
    let end = Instant::now() + Duration::from_secs(60);
    let mut decided = 0;
    while Instant::now() < end {
        match store.decide(&status()) {
            Ok(outcome) => match outcome.decision.deny_reason() {
                Some(ReasonCode::KillSwitchEngaged) => return say("stopped"),
                Some(ReasonCode::RateLimit) => {
                    decided += 1;
                    if decided == 5 {
                        say("flooding");
                    }
                }
                other => assert_eq!(other, Some(ReasonCode::NoGrant)),
            },
            Err(StoreError::Storage(StorageError::Busy)) => {}
            Err(error) => panic!("{error}"),
        }
    }
    say("never stopped");
}

fn say(line: &str) {
    println!("\nCHILD {line}");
    std::io::stdout().flush().unwrap();
}

fn wait_for_line() {
    std::io::stdin().read_line(&mut String::new()).unwrap();
}

/// Repeats an operation that could not get the lock in time. On a slow disk
/// several processes can keep one waiting past its limit; it then changed
/// nothing.
fn patiently<T>(mut operation: impl FnMut() -> Result<T, StoreError>) -> T {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        match operation() {
            Err(StoreError::Storage(StorageError::Busy)) if Instant::now() < end => {}
            result => return result.unwrap(),
        }
    }
}

/// Decides `attempts` times and reports each outcome.
fn race(store: &AgentStore, request: &Request, attempts: usize, finish: bool) {
    for _ in 0..attempts {
        match patiently(|| store.decide(request)).decision {
            Decision::Allow { call, .. } => {
                say("allow");
                if finish {
                    // The token is spent either way; after a timeout its
                    // slot stays taken until the lease ends.
                    match store.finish_call(call) {
                        Err(StoreError::Storage(StorageError::Busy)) => say("unfinished"),
                        result => result.unwrap(),
                    }
                }
            }
            Decision::Deny { reason } => say(reason.audit_code()),
            Decision::ApprovalRequired { .. } => say("approval_required"),
        }
    }
}

struct Process {
    child: Child,
    output: BufReader<std::process::ChildStdout>,
}

impl Process {
    fn start(role: &str, state: &Path) -> Self {
        let mut child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "child_process", "--nocapture"])
            .env(ROLE, role)
            .env(STATE, state)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    /// The child's next report.
    fn hear(&mut self) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(self.output.read_line(&mut line).unwrap(), 0, "child ended");
            if let Some(report) = line.trim_end().strip_prefix("CHILD ") {
                return report.to_owned();
            }
        }
    }

    fn go(&mut self) {
        self.child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    }

    /// Waits for the end and returns the remaining reports.
    fn finish(mut self) -> (bool, Vec<String>) {
        let mut rest = String::new();
        self.output.read_to_string(&mut rest).unwrap();
        let success = self.child.wait().unwrap().success();
        let reports = rest
            .lines()
            .filter_map(|line| line.strip_prefix("CHILD ").map(str::to_owned))
            .collect();
        (success, reports)
    }
}

/// Runs the role in every process at once and returns all reports.
fn race_all(role: &str, state: &Path) -> Vec<String> {
    let mut processes: Vec<Process> = (0..PROCESSES)
        .map(|_| Process::start(role, state))
        .collect();
    for process in &mut processes {
        assert_eq!(process.hear(), "ready");
    }
    for process in &mut processes {
        process.go();
    }
    processes
        .into_iter()
        .flat_map(|process| {
            let (success, reports) = process.finish();
            assert!(success, "{reports:?}");
            reports
        })
        .collect()
}

fn count(reports: &[String], what: &str) -> usize {
    reports.iter().filter(|report| *report == what).count()
}

fn roomy() -> Limits {
    Limits {
        max_concurrent_calls: 100,
        max_calls_per_window: 1_000,
        ..Limits::default()
    }
}

/// Room for any number of calls at once, but few per window.
fn roomy_rate(max_calls_per_window: u32) -> Limits {
    Limits {
        max_calls_per_window,
        ..roomy()
    }
}

#[test]
fn a_use_limit_holds_across_processes() {
    let dir = TestDir::new("race-uses");
    let path = dir.state();
    let admin = admin(&path, roomy(), fixed(0));
    let id = grant(&admin, Capability::VaultStatus, hour().with_max_uses(17));
    let reports = race_all("use", &path);
    let unfinished = count(&reports, "unfinished");
    assert_eq!(reports.len(), PROCESSES * 6 + unfinished);
    assert_eq!(count(&reports, "allow"), 17);
    assert_eq!(count(&reports, "uses_exhausted"), PROCESSES * 6 - 17);
    admin
        .update(|policy, _| {
            assert_eq!(policy.grant(id).unwrap().uses(), 17);
            assert_eq!(policy.in_flight(&agent()), unfinished);
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_rate_limit_holds_across_processes() {
    let dir = TestDir::new("race-rate");
    let path = dir.state();
    let admin = admin(&path, roomy_rate(11), fixed(0));
    grant(&admin, Capability::VaultStatus, hour());
    let reports = race_all("use", &path);
    assert_eq!(count(&reports, "allow"), 11);
    assert_eq!(count(&reports, "rate_limit"), PROCESSES * 6 - 11);
}

#[test]
fn a_concurrency_limit_holds_across_processes() {
    let dir = TestDir::new("race-concurrency");
    let path = dir.state();
    let limits = Limits {
        max_concurrent_calls: 5,
        ..roomy()
    };
    let admin = admin(&path, limits, fixed(0));
    grant(&admin, Capability::VaultStatus, hour());
    let reports = race_all("hold", &path);
    assert_eq!(count(&reports, "allow"), 5);
    assert_eq!(count(&reports, "concurrency_limit"), PROCESSES * 2 - 5);
}

#[test]
fn an_approval_is_used_once_across_processes() {
    let dir = TestDir::new("race-approval");
    let path = dir.state();
    let admin = admin(&path, roomy(), fixed(0));
    grant(
        &admin,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let asking = server(&path, fixed(0));
    let approval = asking
        .decide(&trash())
        .unwrap()
        .decision
        .approval()
        .unwrap();
    admin
        .update(|policy, now| policy.approve(approval, &digest(), now))
        .unwrap();
    let reports = race_all("approved", &path);
    assert_eq!(count(&reports, "allow"), 1);
    assert_eq!(count(&reports, "approval_required"), PROCESSES - 1);
}

/// Starts a call in another process, changes the state here, and returns what
/// the other process then hears about its call.
fn interrupt(name: &str, change: impl FnOnce(&vault_agent_store::AdminStore, &Path)) -> String {
    let dir = TestDir::new(name);
    let path = dir.state();
    let admin = admin(&path, roomy(), fixed(0));
    grant(&admin, Capability::VaultStatus, hour());
    let mut process = Process::start("live-call", &path);
    assert_eq!(process.hear(), "ready");
    process.go();
    assert_eq!(process.hear(), "started");
    change(&admin, &path);
    process.go();
    let report = process.hear();
    assert!(process.finish().0);
    report
}

#[test]
fn changes_in_one_process_stop_calls_in_another() {
    let engage = |on| {
        move |admin: &vault_agent_store::AdminStore| {
            admin
                .update(|policy, _| {
                    policy.set_kill_switch(on);
                    Ok(())
                })
                .unwrap();
        }
    };
    assert_eq!(
        interrupt("live-kill", |admin, _| engage(true)(admin)),
        ReasonCode::KillSwitchEngaged.audit_code()
    );
    assert_eq!(
        interrupt("live-toggle", |admin, _| {
            engage(true)(admin);
            engage(false)(admin);
        }),
        ReasonCode::CallInterrupted.audit_code()
    );
    assert_eq!(
        interrupt("live-disable", |_, path| request_disable(path).unwrap()),
        ReasonCode::KillSwitchEngaged.audit_code()
    );
    assert_eq!(
        interrupt("live-revoke", |admin, _| {
            admin
                .update(|policy, _| policy.revoke_identity(&agent()))
                .unwrap();
        }),
        ReasonCode::IdentityRevoked.audit_code()
    );
}

#[test]
fn agents_that_flood_the_lock_can_still_be_disabled() {
    let dir = TestDir::new("flood");
    let path = dir.state();
    drop(admin(&path, roomy_rate(5), fixed(0)));
    let mut processes: Vec<Process> = (0..PROCESSES)
        .map(|_| Process::start("flood", &path))
        .collect();
    // Every store is open before the first process floods.
    for process in &mut processes {
        assert_eq!(process.hear(), "ready");
    }
    for process in &mut processes {
        process.go();
    }
    for process in &mut processes {
        assert_eq!(process.hear(), "flooding");
    }
    let start = Instant::now();
    request_disable(&path).unwrap();
    println!("disabled after {:?}", start.elapsed());
    for process in processes {
        assert_eq!(process.finish(), (true, vec!["stopped".to_owned()]));
    }
}

#[test]
fn a_process_that_dies_during_a_call_frees_its_slot_when_the_lease_ends() {
    let dir = TestDir::new("die-after-allow");
    let path = dir.state();
    let limits = Limits {
        max_concurrent_calls: 1,
        ..roomy()
    };
    let hand = Hand::new(0);
    let admin = admin(&path, limits, hand.clock());
    let id = grant(&admin, Capability::VaultStatus, hour());
    let mut process = Process::start("abort-after-allow", &path);
    assert_eq!(process.hear(), "ready");
    process.go();
    assert!(!process.finish().0);

    let survivor = server(&path, hand.clock());
    let decide = || survivor.decide(&status()).unwrap().decision;
    // The child decided at 1 ms and the call timeout is ten seconds.
    hand.set(10_000);
    assert_eq!(decide().deny_reason(), Some(ReasonCode::ConcurrencyLimit));
    hand.set(10_001);
    assert!(decide().is_allow());
    admin
        .update(|policy, _| {
            assert_eq!(policy.grant(id).unwrap().uses(), 2, "its use stays spent");
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_process_that_dies_in_a_transaction_changes_nothing() {
    let dir = TestDir::new("die-in-transaction");
    let path = dir.state();
    let admin = admin(&path, roomy(), fixed(0));
    let id = grant(&admin, Capability::VaultStatus, hour());
    let before = std::fs::read(&path).unwrap();
    let (success, reports) = Process::start("abort-in-transaction", &path).finish();
    assert!(!success);
    assert_eq!(reports, ["in transaction"]);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    admin
        .update(|policy, _| {
            assert_eq!(policy.grant(id).unwrap().uses(), 0);
            Ok::<_, vault_agent_auth::AdminError>(())
        })
        .unwrap_or_else(|error: StoreError| panic!("{error}"));
}
