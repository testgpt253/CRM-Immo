use kernel::vm_lab;

#[test]
fn vm_box_preflight_profiles_artifacts_and_smoke() {
    vm_lab::init_vm_lab().expect("init");

    vm_lab::register_vm_profile(vm_lab::VmProfile {
        name_hash: 10,
        hypervisor: vm_lab::Hypervisor::VirtualBox,
        firmware: vm_lab::FirmwareMode::Uefi,
        cpus: 2,
        ram_mib: 2048,
        disk_gib: 32,
        serial_enabled: true,
    })
    .expect("vbox");

    vm_lab::register_vm_profile(vm_lab::VmProfile {
        name_hash: 11,
        hypervisor: vm_lab::Hypervisor::Qemu,
        firmware: vm_lab::FirmwareMode::Bios,
        cpus: 2,
        ram_mib: 1024,
        disk_gib: 16,
        serial_enabled: true,
    })
    .expect("qemu");

    vm_lab::validate_boot_artifact(vm_lab::BootArtifact {
        kernel_hash: 20,
        bootloader_hash: 21,
        iso_hash: 22,
        signed: true,
    })
    .expect("artifact");

    vm_lab::record_smoke_run(vm_lab::VmSmokeResult {
        boot_ok: true,
        login_prompt_ok: true,
        panic_free: true,
        serial_log_hash: 30,
    })
    .expect("smoke");

    let st = vm_lab::vm_lab_status();
    assert_eq!(st.profiles, 2);
    assert_eq!(st.artifacts_validated, 1);
    assert_eq!(st.smoke_runs, 1);
    assert_eq!(st.smoke_failures, 0);
}
