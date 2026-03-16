use kernel::devx;

#[test]
fn stable_sdk_to_public_portal_pipeline() {
    devx::init_devx_plane().expect("init");

    devx::publish_sdk_release(devx::SdkRelease {
        sdk_hash: 1,
        cli_hash: 2,
        runtime_hash: 3,
        channel: devx::SdkChannel::Stable,
        semver_major: 2,
        semver_minor: 1,
        semver_patch: 0,
    })
    .expect("sdk");

    for v in 1..=64u64 {
        devx::publish_stable_api_docs(devx::StableApiDoc {
            api_surface_hash: v,
            markdown_bundle_hash: v.rotate_left(3),
            schema_hash: v.rotate_left(7),
            examples_hash: v.rotate_left(11),
            version_tag_hash: v.rotate_left(13),
        })
        .expect("docs");
    }

    devx::enable_debug_tool(devx::DebugTool::UserspaceDebugger, 0x100).expect("dbg");
    devx::enable_debug_tool(devx::DebugTool::Profiler, 0x101).expect("prof");
    devx::record_profiling_session(devx::ProfilingSession {
        app_hash: 0x200,
        profile_hash: 0x201,
        samples: 50_000,
        flamegraph_hash: 0x202,
        symbolized: true,
    })
    .expect("session");

    for p in 1..=128u64 {
        devx::publish_public_package(devx::PublicPackage {
            package_hash: p,
            manifest_hash: p.rotate_left(5),
            artifact_hash: p.rotate_left(7),
            registry_hash: p.rotate_left(9),
            reproducible: true,
        })
        .expect("pkg");
    }

    devx::enforce_signature_review_policy(
        devx::ReviewAndSignaturePolicy {
            commit_sig_required: true,
            min_reviewers: 2,
            required_checks: 3,
            policy_hash: 0x300,
        },
        true,
        2,
        3,
    )
    .expect("policy");

    devx::register_developer_portal_event(devx::PortalEvent {
        page_hash: 0x400,
        account_hash: 0x401,
        api_key_hash: 0x402,
        docs_search_hash: 0x403,
    })
    .expect("portal");

    let st = devx::devx_status();
    assert_eq!(st.sdk_releases, 1);
    assert_eq!(st.stable_api_docs, 64);
    assert_eq!(st.public_packages, 128);
    assert_eq!(st.signed_merges, 1);
    assert_eq!(st.portal_events, 1);
}
