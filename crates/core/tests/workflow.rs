use optimizer_core::{
    CheckResult, CheckStatus, Health, IncidentExport, ScanRecord, VolumeCheck, classify_chkdsk,
    classify_sfc,
};
use std::{
    fs::File,
    io::{self, Read},
};

#[test]
fn latest_scan_reports_an_incomplete_run_then_the_completed_result() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("component-store.json");
    let mut scan = ScanRecord::started();
    scan.save(&path).unwrap();
    let started = ScanRecord::read(&path).unwrap();
    assert_eq!(started.health, Health::InProgress);
    assert!(started.completed_at.is_none());

    scan.finish(Health::Repairable, Some(0));
    scan.save(&path).unwrap();
    let completed = ScanRecord::read(&path).unwrap();
    assert_eq!(completed.health, Health::Repairable);
    assert_eq!(completed.started_at, started.started_at);
    assert!(completed.completed_at.is_some());
}

#[test]
fn saved_archive_matches_preview_and_preserves_an_existing_archive() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("incident.zip");
    let mut scan = ScanRecord::started();
    scan.finish(Health::Inconclusive, Some(0x8007_0005_u32 as i32));
    scan.sfc = Some(CheckResult {
        status: CheckStatus::Clean,
        exit_code: Some(0),
        windows_error: None,
    });
    scan.volumes = Some(vec![VolumeCheck {
        drive: 'C',
        result: CheckResult {
            status: CheckStatus::PossibleFilesystemErrors,
            exit_code: Some(3),
            windows_error: None,
        },
    }]);
    let preview = IncidentExport::from_scan(&scan).unwrap();
    assert!(preview.summary.contains("0x80070005"));
    assert!(preview.summary.contains("Possible filesystem errors"));
    let restored: ScanRecord = serde_json::from_str(&preview.evidence).unwrap();
    assert_eq!(restored.sfc.unwrap().status, CheckStatus::Clean);
    assert_eq!(restored.volumes.unwrap()[0].drive, 'C');
    preview.save_new(&path).unwrap();
    assert_eq!(
        preview.save_new(&path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );

    let mut archive = zip::ZipArchive::new(File::open(path).unwrap()).unwrap();
    assert_eq!(archive.len(), 3);
    for (name, expected) in [
        ("summary.md", preview.summary),
        ("scan.jsonl", preview.evidence),
        ("manifest.json", preview.manifest),
    ] {
        let mut contents = String::new();
        archive
            .by_name(name)
            .unwrap()
            .read_to_string(&mut contents)
            .unwrap();
        assert_eq!(contents, expected);
    }
}

#[test]
fn legacy_dism_record_does_not_imply_new_checks_were_run() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("component-store.json");
    std::fs::write(&path, r#"{"schema_version":1,"started_at":"2026-11-22T15:35:35Z","completed_at":"2026-11-22T15:38:05Z","health":"healthy","hresult":0}"#).unwrap();
    let record = ScanRecord::read(&path).unwrap();
    assert_eq!(record.health, Health::Healthy);
    assert!(record.sfc.is_none() && record.volumes.is_none());
}

#[test]
fn classify_only_supported_evidence() {
    let clean = "Verification 100% complete.\rWindows Resource Protection did not find any integrity violations.";
    assert_eq!(classify_sfc(clean, Some(0)), CheckStatus::Clean);
    assert_eq!(classify_sfc(clean, Some(1)), CheckStatus::Inconclusive);
    assert_eq!(classify_sfc("", Some(0)), CheckStatus::Inconclusive);
    assert_eq!(
        classify_sfc(
            "Windows Resource Protection found integrity violations.",
            Some(1)
        ),
        CheckStatus::IntegrityViolations
    );
    assert_eq!(classify_chkdsk("", Some(0)), CheckStatus::Clean);
    assert_eq!(
        classify_chkdsk("", Some(1)),
        CheckStatus::PossibleFilesystemErrors
    );
    assert_eq!(classify_chkdsk("", Some(2)), CheckStatus::Inconclusive);
    assert_eq!(classify_chkdsk("", Some(3)), CheckStatus::Inconclusive);
    assert_eq!(
        classify_chkdsk("Windows found problems with the file system.", Some(3)),
        CheckStatus::PossibleFilesystemErrors
    );
}

#[test]
fn driver_age_and_problem_code_survive_the_incident_export() {
    use optimizer_core::{DeviceStatus, DriverClass, DriverDevice, DriverInventory};
    let mut scan = ScanRecord::started();
    scan.drivers = Some(DriverInventory {
        collected_at: scan.started_at,
        partial: false,
        devices: vec![DriverDevice {
            class: DriverClass::Network,
            name: Some("Fixture network adapter".into()),
            provider: None,
            version: Some("1.2.3".into()),
            package_date: Some("2025-11-22".into()),
            age_days: Some(365),
            status: DeviceStatus::Problem { code: 22 },
            problem_device_hash: Some([197; 32]),
        }],
    });
    let export = IncidentExport::from_scan(&scan).unwrap();
    assert!(export.summary.contains("365 days"));
    assert!(export.summary.contains("Device disabled (code 22)"));
    assert!(
        export
            .summary
            .contains("Age alone does not establish update availability")
    );
    let parsed: ScanRecord = serde_json::from_str(&export.evidence).unwrap();
    assert_eq!(parsed.schema_version, 5);
    assert!(!export.evidence.contains("problem_device_hash"));
    assert!(!export.summary.contains("problem_device_hash"));
    assert!(!export.manifest.contains("problem_device_hash"));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scan.json");
    scan.save(&path).unwrap();
    let local = ScanRecord::read(&path).unwrap();
    assert_eq!(local.schema_version, 6);
    assert_eq!(
        local.drivers.unwrap().devices[0]
            .problem_key()
            .unwrap()
            .device_hash,
        [197; 32],
    );
    let device = &parsed.drivers.as_ref().unwrap().devices[0];
    assert!(device.problem_key().is_none());
    assert_eq!(device.status, DeviceStatus::Problem { code: 22 });
}

#[test]
fn storage_evidence_preserves_nvme_precision_and_separates_recent_events() {
    use optimizer_core::{
        DriveHealth, NvmeHealth, SmartHealth, StorageEvent, StorageEvents, StorageInventory,
    };
    let mut scan = ScanRecord::started();
    let mut log = [0_u8; 512];
    log[0] = 0b1001;
    log[1..3].copy_from_slice(&310_u16.to_le_bytes());
    log[3..6].copy_from_slice(&[4, 10, 117]);
    log[160..176].copy_from_slice(&u128::MAX.to_le_bytes());
    assert!(NvmeHealth::from_log_page(&log[..511]).is_none());
    let health = NvmeHealth::from_log_page(&log).unwrap();
    assert_eq!(health.temperature_celsius, Some(37));
    assert_eq!(health.estimated_endurance_used_percent, 117);
    assert_eq!(health.media_errors, u128::MAX.to_string());
    scan.storage = Some(StorageInventory {
        collected_at: scan.started_at,
        partial: false,
        drives: vec![DriveHealth {
            disk_number: Some(0),
            model: Some("Fixture SSD".into()),
            bus: Some("NVMe".into()),
            smart: SmartHealth::Nvme { log: health },
        }],
        recent_events: Some(StorageEvents {
            partial: false,
            events: vec![StorageEvent {
                provider: "disk".into(),
                event_id: 153,
                record_id: 42,
                level: Some(3),
                occurred_at: scan.started_at,
            }],
        }),
    });
    let export = IncidentExport::from_scan(&scan).unwrap();
    assert!(export.summary.contains("Media placed in read-only mode"));
    assert!(export.summary.contains("I/O operation retried"));
    assert!(
        export
            .summary
            .contains("without attribution to an individual disk")
    );
    let decoded: ScanRecord = serde_json::from_str(&export.evidence).unwrap();
    let storage = decoded.storage.unwrap();
    let SmartHealth::Nvme { log } = &storage.drives[0].smart else {
        panic!("Expected NVMe health log")
    };
    assert_eq!(log.media_errors, u128::MAX.to_string());
    assert_eq!(storage.recent_events.unwrap().events[0].record_id, 42);
}

#[test]
fn profile_search_matches_section_field_and_value_and_export_keeps_full_snapshot() {
    use optimizer_core::{ProfileVolume, SystemProfile};
    let mut scan = ScanRecord::started();
    scan.profile = Some(SystemProfile {
        collected_at: scan.started_at,
        windows_edition: Some("Professional".into()),
        windows_release: Some("25H2".into()),
        windows_build: Some("26200.100".into()),
        architecture: Some("x64".into()),
        firmware_mode: Some("UEFI".into()),
        secure_boot: Some(false),
        bios_vendor: None,
        bios_version: None,
        bios_date: None,
        system_vendor: None,
        system_model: None,
        board_model: None,
        cpu_model: Some("Fixture processor".into()),
        logical_processors: Some(16),
        installed_memory_bytes: Some(64 * 1024 * 1024 * 1024),
        usable_memory_bytes: None,
        uptime_seconds: Some(3600),
        volumes: Some(vec![ProfileVolume {
            drive: 'C',
            filesystem: Some("NTFS".into()),
            total_bytes: Some(100 * 1024 * 1024 * 1024),
            free_bytes: Some(80 * 1024 * 1024 * 1024),
        }]),
    });
    let rows = scan.profile_rows();
    assert_eq!(
        rows.iter()
            .filter(|row| row.matches("WINDOWS BUILD 26200"))
            .count(),
        1
    );
    assert_eq!(rows.iter().filter(|row| row.matches("not-here")).count(), 0);
    assert_eq!(
        rows.iter().filter(|row| row.matches("  ")).count(),
        rows.len()
    );
    let export = IncidentExport::from_scan(&scan).unwrap();
    assert!(export.summary.contains("**Secure Boot:** Disabled"));
    assert!(export.summary.contains("**Installed RAM:** 64.0 GiB"));
    assert!(export.summary.contains("80.0 GiB free"));
    let decoded: ScanRecord = serde_json::from_str(&export.evidence).unwrap();
    assert_eq!(
        decoded.profile.unwrap().windows_build.as_deref(),
        Some("26200.100")
    );
}
