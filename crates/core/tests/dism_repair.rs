use optimizer_core::{
    DismCheck, DismRestore, Health, RepairConfirmation, RepairReport, RepairState, run_dism_repair,
};
use std::{cell::RefCell, io};

const REPAIRABLE: DismCheck = DismCheck {
    health: Health::Repairable,
    hresult: Some(0),
};
const HEALTHY: DismCheck = DismCheck {
    health: Health::Healthy,
    hresult: Some(0),
};
const RESTORED: DismRestore = DismRestore {
    hresult: Some(0),
    cleanup_hresult: None,
};

#[test]
fn fresh_scan_must_succeed_and_report_repairable() {
    for preflight in [
        HEALTHY,
        DismCheck {
            health: Health::NonRepairable,
            hresult: Some(0),
        },
        DismCheck {
            health: Health::Inconclusive,
            hresult: None,
        },
        DismCheck {
            health: Health::Repairable,
            hresult: Some(1),
        },
    ] {
        let report = run_dism_repair(
            |_| Ok(()),
            || preflight,
            || panic!("ineligible scan reached confirmation"),
            || panic!("ineligible scan reached servicing"),
        )
        .unwrap();
        assert_eq!(report.state, RepairState::NotEligible { preflight });
        assert!(report.completed_at.is_some());
    }
}

#[test]
fn decline_or_unavailable_confirmation_prevents_repair() {
    for (confirmation, expected) in [
        (
            RepairConfirmation::Declined,
            RepairState::Declined {
                preflight: REPAIRABLE,
            },
        ),
        (
            RepairConfirmation::Unavailable {
                windows_error: Some(5),
            },
            RepairState::ConfirmationUnavailable {
                preflight: REPAIRABLE,
                windows_error: Some(5),
            },
        ),
    ] {
        let mut scans = 0;
        let report = run_dism_repair(
            |_| Ok(()),
            || {
                scans += 1;
                REPAIRABLE
            },
            || confirmation,
            || panic!("repair started without approval"),
        )
        .unwrap();
        assert_eq!(report.state, expected);
        assert_eq!(scans, 1);
    }
}

#[test]
fn approval_runs_restore_then_verifies_in_a_separate_scan() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dism-repair.json");
    let scans = RefCell::new([REPAIRABLE, HEALTHY].into_iter());
    let completed = RepairState::Completed {
        preflight: REPAIRABLE,
        restore: RESTORED,
        verification: HEALTHY,
    };
    let report = run_dism_repair(
        |report| report.save(&path),
        || {
            let result = scans.borrow_mut().next().expect("two full scans");
            let recorded = RepairReport::read(&path).unwrap().state;
            assert_eq!(
                recorded,
                if result == REPAIRABLE {
                    RepairState::Checking
                } else {
                    RepairState::Verifying {
                        preflight: REPAIRABLE,
                        restore: RESTORED,
                    }
                }
            );
            result
        },
        || {
            assert_eq!(
                RepairReport::read(&path).unwrap().state,
                RepairState::AwaitingConfirmation {
                    preflight: REPAIRABLE
                },
            );
            RepairConfirmation::Approved
        },
        || {
            assert_eq!(
                RepairReport::read(&path).unwrap().state,
                RepairState::Restoring {
                    preflight: REPAIRABLE
                },
            );
            RESTORED
        },
    )
    .unwrap();
    assert!(scans.borrow_mut().next().is_none());
    assert_eq!(report.state, completed);
    assert!(!report.state.requires_attention());
    let saved = RepairReport::read(&path).unwrap();
    assert_eq!(saved.state, completed);
    assert_eq!(saved.completed_at, report.completed_at);
}

#[test]
fn verification_runs_when_restore_fails_and_records_the_failure() {
    let restore = DismRestore {
        hresult: Some(0x800F_0915u32 as i32),
        cleanup_hresult: None,
    };
    let mut scans = [REPAIRABLE, REPAIRABLE].into_iter();
    let report = run_dism_repair(
        |report| {
            if matches!(report.state, RepairState::Verifying { .. }) {
                return Err(io::Error::other("temporary publication failure"));
            }
            Ok(())
        },
        || scans.next().unwrap(),
        || RepairConfirmation::Approved,
        || restore,
    )
    .unwrap();
    assert_eq!(
        report.state,
        RepairState::Completed {
            preflight: REPAIRABLE,
            restore,
            verification: REPAIRABLE
        }
    );
    assert!(report.state.requires_attention());
    assert!(scans.next().is_none());
}

#[test]
fn failed_record_write_before_restore_prevents_servicing() {
    let result = run_dism_repair(
        |report| {
            if matches!(report.state, RepairState::Restoring { .. }) {
                return Err(io::Error::other("cannot record servicing start"));
            }
            Ok(())
        },
        || REPAIRABLE,
        || RepairConfirmation::Approved,
        || panic!("servicing started before recording its start"),
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "cannot record servicing start"
    );
}

#[test]
fn verified_success_requires_both_successful_restore_and_healthy_full_scan() {
    for (restore, verification) in [
        (RESTORED, REPAIRABLE),
        (
            RESTORED,
            DismCheck {
                health: Health::Inconclusive,
                hresult: None,
            },
        ),
        (
            DismRestore {
                hresult: Some(3010),
                cleanup_hresult: None,
            },
            HEALTHY,
        ),
        (
            DismRestore {
                hresult: Some(0),
                cleanup_hresult: Some(1),
            },
            HEALTHY,
        ),
    ] {
        let state = RepairState::Completed {
            preflight: REPAIRABLE,
            restore,
            verification,
        };
        assert!(state.requires_attention());
    }
    for status in [3010, 0x8007_0BC2u32 as i32] {
        assert!(
            DismRestore {
                hresult: Some(status),
                cleanup_hresult: None
            }
            .restart_required()
        );
    }
}
