//! Numeric release coordinates are shared by both Windows resource compilers.
pub fn resource(version: &str) -> Result<String, &'static str> {
    let parts: Vec<_> = version.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|v| {
            !v.parse::<u16>()
                .is_ok_and(|number| number.to_string() == *v)
        })
    {
        return Err(
            "Windows resources require a canonical major.minor.patch with 16-bit components",
        );
    }
    let numeric = parts.join(",");
    Ok(format!(
        r#"1 VERSIONINFO
FILEVERSION {numeric},0
PRODUCTVERSION {numeric},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0
FILEOS 0x40004L
FILETYPE 1
FILESUBTYPE 0
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "TadeuszWolfGang\0"
            VALUE "FileDescription", "TrueID Identity Agent\0"
            VALUE "FileVersion", "{version}.0\0"
            VALUE "InternalName", "net-identity-agent\0"
            VALUE "LegalCopyright", "Copyright (c) 2025-2026 TadeuszWolfGang\0"
            VALUE "OriginalFilename", "net-identity-agent.exe\0"
            VALUE "ProductName", "TrueID\0"
            VALUE "ProductVersion", "{version}.0\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    ))
}
