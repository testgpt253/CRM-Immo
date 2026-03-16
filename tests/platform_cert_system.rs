use kernel::platform_cert;

#[test]
fn large_matrix_bios_uefi_and_oem_odm_program() {
    platform_cert::init_platform_cert_program().expect("init");

    for i in 1..=2_000u64 {
        let firmware = if i % 2 == 0 {
            platform_cert::FirmwareType::Uefi
        } else {
            platform_cert::FirmwareType::Bios
        };

        let result = platform_cert::MatrixRunResult {
            passed: true,
            sleep_resume_failures: 0,
            hotplug_failures: 0,
            power_state_failures: 0,
            driver_failures: 0,
        };

        platform_cert::run_hardware_compat_lab(
            platform_cert::HardwareMatrixTarget {
                machine_hash: i,
                firmware_hash: i.rotate_left(3),
                bios_uefi_version_hash: i.rotate_left(5),
                gpu_hash: i.rotate_left(7),
                nic_hash: i.rotate_left(11),
                storage_hash: i.rotate_left(13),
                dock_hash: i.rotate_left(17),
                firmware_type: firmware,
            },
            platform_cert::ValidationSuite {
                sleep_resume_cycles: 50,
                hotplug_cycles: 50,
                power_state_transitions: 75,
                include_gpu_stress: true,
                include_nic_stress: true,
                include_storage_stress: true,
            },
            result,
        )
        .expect("matrix run");
    }

    platform_cert::qualify_oem_odm(platform_cert::OemQualificationRecord {
        oem_hash: 0x100,
        odm_hash: 0x200,
        platform_hash: 0x300,
        tier: platform_cert::CertificationTier::OemPreload,
        waiver_hash: 1,
    })
    .expect("oem/odm");

    let status = platform_cert::platform_cert_status();
    assert_eq!(status.matrix_runs, 2_000);
    assert_eq!(status.matrix_passes, 2_000);
    assert_eq!(status.matrix_failures, 0);
    assert_eq!(status.certified_platforms, 1);
}
