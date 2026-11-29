use relayup::{ErrorCode, Provider, UpdateManager, UpdateOptions};

#[test]
fn missing_manifest_reports_not_found() {
    let root = std::env::temp_dir().join(format!("relayup-rs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("feed")).unwrap();
    std::fs::create_dir_all(root.join("work")).unwrap();

    let options = UpdateOptions {
        product: "rust-smoke".into(),
        work_root: root.join("work"),
        install_root: root.join("install"),
        updater_exe: std::env::current_exe().unwrap(),
        relaunch_exe: "app".into(),
        ..Default::default()
    };
    let provider = Provider::FileSystem {
        root: root.join("feed"),
    };
    // 32 字节全零公钥的 base64；只用于让创建通过，不参与验签。
    let key = format!("{}=", "A".repeat(43));

    let mut manager = UpdateManager::new(options, provider, &key).expect("create manager");
    let error = manager.check("1.0.0", 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound, "unexpected error: {error}");

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cancel_token_outlives_manager() {
    fn assert_send_sync_static<T: Send + Sync + 'static>(_: &T) {}

    let root = std::env::temp_dir().join(format!("relayup-rs-cancel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("feed")).unwrap();
    std::fs::create_dir_all(root.join("work")).unwrap();

    let options = UpdateOptions {
        product: "rust-smoke".into(),
        work_root: root.join("work"),
        install_root: root.join("install"),
        updater_exe: std::env::current_exe().unwrap(),
        relaunch_exe: "app".into(),
        ..Default::default()
    };
    let provider = Provider::FileSystem {
        root: root.join("feed"),
    };
    let key = format!("{}=", "A".repeat(43));

    let manager = UpdateManager::new(options, provider, &key).expect("create manager");
    let token = manager.cancel_token();
    assert_send_sync_static(&token);

    drop(manager);
    // 管理器已 drop，token 仍持有句柄所有权，cancel 不应造成悬垂访问。
    token.clone().cancel();

    let _ = std::fs::remove_dir_all(root);
}
