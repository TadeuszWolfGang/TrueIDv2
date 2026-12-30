#[path = "../build/version.rs"]
mod version;

#[test]
fn resource_has_exact_release_and_product_fields() {
    let source = version::resource("1.2.65535").unwrap();
    for field in [
        "FILEVERSION 1,2,65535,0",
        "PRODUCTVERSION 1,2,65535,0",
        r#""FileVersion", "1.2.65535.0\0""#,
        r#""ProductVersion", "1.2.65535.0\0""#,
        r#""ProductName", "TrueID\0""#,
        r#""FileDescription", "TrueID Identity Agent\0""#,
        r#""InternalName", "net-identity-agent\0""#,
        r#""OriginalFilename", "net-identity-agent.exe\0""#,
        r#""CompanyName", "TadeuszWolfGang\0""#,
        r#""LegalCopyright", "Copyright (c) 2025-2026 TadeuszWolfGang\0""#,
    ] {
        assert!(source.contains(field), "missing {field}");
    }
    assert!(version::resource(env!("CARGO_PKG_VERSION")).is_ok());
}

#[test]
fn invalid_or_ambiguous_windows_release_numbers_are_rejected() {
    for version in [
        "",
        "1.2",
        "1.2.3.4",
        "1.2.3-rc1",
        "1.2.3+build",
        "1.2.65536",
        "1.2.03",
        "-1.0.0",
        "1.+2.0",
        "1..0",
        "1.2.3\n",
    ] {
        assert!(version::resource(version).is_err(), "{version:?}");
    }
}
