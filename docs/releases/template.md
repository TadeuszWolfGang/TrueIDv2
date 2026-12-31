TrueID v@VERSION@ is an **unsigned** release. Neither Windows executable has an Authenticode signature. GitHub build provenance identifies the build workflow and source. It does not certify the publisher.

TrueID connects IP addresses to users and devices. The Windows agent reads selected Active Directory and DHCP events and sends observations over mutual TLS to the engine configured by the operator. SignPath Foundation signing is planned. Approval and onboarding have not been established.

[Code signing policy](@REPO@/blob/v@VERSION@/docs/CODE_SIGNING.md) · [Privacy policy](@REPO@/blob/v@VERSION@/docs/PRIVACY.md) · [Changes](@REPO@/blob/v@VERSION@/CHANGELOG.md) · [Technical evidence](@REPO@/blob/main/docs/releases/v@VERSION@/SIGNPATH.md)

## Downloads

| Platform | Packages |
| --- | --- |
| Windows Server x64 | [MSVC](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-agent-windows-x64-msvc.zip) · [MinGW](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-agent-windows-x64-mingw.zip) |
| Docker Compose | [AMD64](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-docker-linux-amd64.tar.gz) · [ARM64](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-docker-linux-arm64.tar.gz) |
| Linux systemd | [AMD64](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-systemd-linux-amd64.tar.gz) · [ARM64](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-systemd-linux-arm64.tar.gz) |
| Sycope connector | [Python 3.11](@REPO@/releases/download/v@VERSION@/trueid-@VERSION@-sycope.zip) |

The Windows packages include PE version information, license notices and installation instructions. Choose one agent. MSVC may require the Microsoft Visual C++ x64 runtime. Do not copy DLLs from another host. Installation registers an automatic LocalSystem service. Read the [agent guide](@REPO@/blob/v@VERSION@/docs/WINDOWS_AGENT.md) before installation.

Check [SHA256SUMS](@REPO@/releases/download/v@VERSION@/SHA256SUMS) with `Get-FileHash -Algorithm SHA256` or `sha256sum --ignore-missing -c SHA256SUMS`. Verify the Windows archive and extracted binary using the [release procedure](@REPO@/blob/v@VERSION@/docs/releases/PROCEDURE.md). Each Windows package has an accompanying receipt and CycloneDX SBOM. The verification JSON contains the attestation bundles.

The Linux archives include third-party notices. Before first start or upgrade, review DNS forwarding. Automatic server PTR enrichment now defaults to off, including on existing deployments without an explicit choice. Set `TRUEID_REVERSE_DNS=true` only with authorization. Recreate the engine container or restart the systemd engine after changes. For Sycope compare the ZIP to SHA256SUMS and the verification JSON's platforms map. Only Windows has build attestations.

Back up the configuration, keys and database before upgrading. Stop the agent before replacing its executable. Preserve its queue and configuration. If verification or upgrade fails, stop and restore the previous verified binaries and compatible data snapshot. Follow the [deployment guide](@REPO@/blob/v@VERSION@/docs/DEPLOYMENT.md).
