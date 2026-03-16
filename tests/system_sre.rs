use kernel::{boot, sre, userland};

fn fake_handoff() -> boot::BootHandoff {
    boot::BootHandoff {
        magic: boot::MAGIC_HANDOFF,
        mode: boot::BootMode::Normal,
        kernel_base: 0x20_0000,
        kernel_size: 0x10_0000,
        cpu_count: 1,
        cpus_addr: 0,
        memory_regions_addr: 0x8000,
        memory_regions_len: 4,
        uefi: boot::UefiInfo {
            memory_map_addr: 0x10000,
            memory_map_len: 512,
            memory_map_desc_size: 48,
            framebuffer_addr: 0xE000_0000,
            framebuffer_size: 8 * 1024 * 1024,
            secure_boot_enabled: true,
            firmware_vendor_hash: 0xAABBCC,
        },
        acpi: boot::AcpiInfo {
            rsdp_addr: 0x9000,
            xsdt_addr: 0xA000,
            madt_addr: 0xB000,
            hpet_addr: 0xC000,
            rsdp_checksum: 0,
            xsdt_checksum: 0,
            madt_checksum: 0,
            rsdp_revision: 2,
        },
    }
}

#[test]
fn boot_to_login_with_release_controls() {
    let handoff = fake_handoff();
    let cpus = [boot::CpuInfo {
        lapic_id: 0,
        flags: boot::CpuInfo::FLAG_BSP | boot::CpuInfo::FLAG_ENABLED,
    }];

    let summary = boot::complete_kernel_boot(&handoff, &cpus, 4).expect("boot");
    assert_eq!(summary.stage, boot::BootStage::KernelServicesReady);

    userland::init_userland_plane().expect("userland");
    let _initd = userland::start_init_daemon(1, 0xABCD).expect("initd");
    let shell = userland::open_shell_session(0x1001, 0x2002, true).expect("login shell");
    let rc = userland::execute_shell_command(shell, 0x3333, 0x4444).expect("shell cmd");
    assert!(rc != 0);

    sre::init_sre_control_plane().expect("sre");
    sre::set_perf_baseline(500, 120).expect("baseline");
    sre::perf_regression_gate(540, 125, 10).expect("perf gate");

    let _r0 = sre::advance_release_ring(5, 10).expect("ring0");
    let _r1 = sre::advance_release_ring(6, 10).expect("ring1");
    assert!(sre::advance_release_ring(20, 10).is_err());

    // Compat matrix + basic chaos/fault injection profile.
    for i in 1..=64u64 {
        let _ = sre::record_compatibility_result(sre::CompatibilityTarget {
            hardware_hash: i,
            driver_hash: i.rotate_left(7),
            firmware_hash: i.rotate_left(13),
            passed: i % 11 != 0,
        });
    }

    // SRE rollback orchestration from canary rejection signal.
    sre::orchestrate_fleet_rollback(500, 30, 20).expect("rollback");
    let st = sre::release_train_status();
    assert_eq!(st.ring, sre::ReleaseRing::Canary);
    assert!(st.rollback_events >= 1);
}
