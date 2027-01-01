# Code signing policy

**The Windows agent is unsigned.** The [v0.8.1 download page](https://github.com/TadeuszWolfGang/TrueIDv2/releases/tag/v0.8.1)
identifies its Windows packages as unsigned. Version 0.8.2 is prepared for
unsigned distribution only. TrueID has no verified SignPath Foundation approval,
certificate or active signing service. Follow your organization's policy for
unsigned software. Do not ignore SmartScreen or lower execution controls.

We intend to request Authenticode signing for our own x64
`net-identity-agent.exe` built from this repository, separately for MSVC and
MinGW. The scope excludes other executables, upstream binaries, PowerShell,
Linux, the Sycope connector and third-party products. Review the
[Privacy policy](PRIVACY.md) and [installation instructions](WINDOWS_AGENT.md#installation-and-rollback)
before running the agent.

### Conditional future attribution

Activate the following text on the policy and download pages only once the
Foundation supplies the certificate and the project actually uses the service.
It does **not** describe today's releases.

> Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)

## Verify a download

1. Start at [official releases](https://github.com/TadeuszWolfGang/TrueIDv2/releases).
   Match the reviewed source commit, version, architecture and build variant.
   Obtain the checksums, release manifest and any attestation evidence for that
   specific release. A checksum beside a download detects changes only to the
   extent that the checksum itself can be trusted.
2. From a directory containing one ZIP, check its SHA-256. For an attested
   release, also verify the repository, workflow, source ref and commit against
   the reviewed release record. Verify separate attestations for the ZIP and
   the EXE using the [release procedure](releases/PROCEDURE.md). Compare
   SHA256SUMS, receipts, SBOMs and verification JSON with GitHub asset
   digests. These files have no individual attestations. An Actions artifact
   digest may cover a transport archive with different bytes.
   Treat missing required evidence, unexpected archive entries or mismatches
   as a reason to stop.
3. Inspect the member list before extracting into a new restricted directory.
   Compare the extracted EXE hash with the recorded hash for that variant.
   Check its version information and signature **before execution**.

```powershell
$zips = @(Get-ChildItem -File -Filter '*.zip')
if ($zips.Count -ne 1) { throw 'Select exactly one Windows ZIP' }
Get-FileHash -LiteralPath $zips[0].FullName -Algorithm SHA256

# After verification and extraction into a fresh .\agent folder
$exe = Get-Item -LiteralPath .\agent\net-identity-agent.exe -ErrorAction Stop
Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256
$exe.VersionInfo | Format-List ProductName,ProductVersion,FileVersion,OriginalFilename
$sig = Get-AuthenticodeSignature -LiteralPath $exe.FullName -ErrorAction Stop
$sig | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
if ($sig.Status -ne 'NotSigned') { throw 'Unexpected signature state for this unsigned build' }
```

For this unsigned release only, expect `NotSigned`. The status shows there is
no publisher signature. GitHub provenance attests to build origin separately.
For a future **signed** release, replace that last check with a requirement for
`Valid`, verify the published Foundation signer identity, certificate chain,
revocation and trusted time stamp, and compare the **post-signing** hash.
Validate both the EXE and package evidence even when a signature is valid.
Do not accept an unsigned fallback for a release advertised as signed.

## Team and review

The public repository owner is [TadeuszWolfGang](https://github.com/TadeuszWolfGang),
also the publisher of v0.8.1. That is the only confirmed public release
principal here. No SignPath team assignments or MFA coverage have been verified.
Record named members or verifiable public groups and confirm access before
onboarding. The following rules are prerequisites for signing.

| Role | Responsibility | Confirmed membership |
|---|---|---|
| **Authors** | Trusted committers authorized to modify source without additional review under the Foundation definition. The proposed project rules also require PR review on main. | Repository owner [TadeuszWolfGang](https://github.com/TadeuszWolfGang) appears in [public history](https://github.com/TadeuszWolfGang/TrueIDv2/commits/main/). The owner must confirm the complete trusted group. Commit history alone conveys no role. |
| **Reviewers** | Review changes and source provenance. A trusted committer must review every non-committer change. Give special scrutiny to workflow permissions, actions, build scripts, lockfiles, packaging and signing rules. | No dedicated reviewer roster confirmed. |
| **Approvers** | A human must manually review and approve **every** signing request, including retries, against the reviewed commit, build evidence, exact EXE and product/version metadata. Refuse unverifiable requests. | No active signing approvers confirmed. |

Require MFA for **all** team members on GitHub and SignPath, review the roster
and remove obsolete grants. Prefer an independent approver other than the
author or requester. Independence is an additional project safeguard.
Automation or an AI review cannot give human approval. A sole maintainer
must resolve reviewer availability before enabling gates that require a
second person. The [Foundation conditions and Code of Conduct](https://signpath.org/terms.html)
apply separately from project contribution rules.

## Repository controls proposed for owner approval

A policy file cannot enforce GitHub settings. Recheck live protections before
each release. Until verified, treat these controls as pending.

1. Export existing branch, tag, environment and Actions settings. Confirm plan
   support, recovery access, a reachable trusted reviewer and the effect on a
   sole maintainer. Check the exact job names and issuing app on a real PR,
   including documentation-only changes. Never require a job that may be
   skipped by a path filter without a mandatory aggregate check.
2. Protect `main` with a PR, a fresh independent review after the last push,
   resolved conversations and current required checks from GitHub Actions.
   Allow no force pushes or deletion. Start from the observed checks below.
   Review the replacement Windows jobs before retiring a required check.
   Assign real trusted reviewers for CI, toolchain, packaging and release
   changes once they agree to serve.
3. For `v*`, restrict creation to explicitly approved release principals
   through a dedicated rule. Use a separate rule forbidding updates and
   deletion without bypass. Verify the tag targets the exact reviewed
   commit reachable from protected `main`. Never move a published tag.
4. Limit repository write access and release creation to the minimum trusted
   principals. Default the workflow token to read, allow reviewed actions
   pinned to immutable commits and scope extra permissions to individual
   trusted jobs. Separate `trueid-stage` and `trueid-publish` environments,
   allow only release tags, require trusted human approval for each, prevent
   self-review and disable administrator bypass. Give untrusted PRs no
   deployment secrets or write path. Prohibit automatic signing approval.
   These gates do not cover manual writes
   by every repository administrator.
5. Before enforcement, verify the expected good path and rejected cases in a
   safe trial. Test missing checks, stale approval, unauthorized tag creation,
   tag mutation, unreviewed deployment and unexpected artifact changes.
   Inspect effective rules and audit events. If access or checks break, pause
   releases, restore the last approved settings from the export through the
   owner, verify again and record the rollback. Do not grant a hidden bypass.

Observed check names on the [v0.8.1 commit](https://github.com/TadeuszWolfGang/TrueIDv2/tree/a7126bb7d68a1e8c2a3561e4671e4551e98be664)
include `glibc-compat`, `integration`, `acceptance`, `audit`, `dependency-audit`,
`windows-agent-smoke`, `windows-web-jwt`, `sast`, `dast`, `container-scan`,
`sdk-image-scan`, `Analyze (rust)` and `live auth acceptance (producer-only)`.
For v0.8.2 also verify `windows-agent-mingw`, `release-contracts`,
`package-linux-amd64`, `package-linux-arm64` and `package-sycope`. Verify the
separate CodeQL comparison on each PR head. For a main push require the exact
successful Rust job, a matching SARIF upload ID bound to its first attempt,
and no open scanning alerts. Neither time proximity nor a later scheduled
scan identifies the push. Check the marker before its retention period ends.
Scheduled jobs count neither as push evidence nor as name-only duplicates.
Confirm actual issuing apps, triggers and branch rules. Require a short-lived
[signed owner statement](releases/PROCEDURE.md#signed-owner-statement) for
permission-redacted settings even in unsigned mode. This authorizes no product
signing and is not proof of continuous enforcement.
Apply the [review and recovery rules](releases/PROCEDURE.md#review-and-recovery-rules)
to each integration since v0.8.1. The owner must independently verify a
complete human reviewer roster. Neither repository write access, AI feedback
nor successful push checks establish independent approval.

See GitHub's [ruleset options](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
and [environment protections](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).

## Incidents and withdrawal

Report suspect artifacts, misuse, policy violations or compromised access
privately through the [security policy](../SECURITY.md). Stop deployment,
preserve redacted evidence and investigate with maintainers and the
Foundation. Suspend releases and any signing access during investigation.
The Foundation can suspend signing or revoke a certificate, affecting
previously distributed artifacts. Withdraw affected downloads, notify users,
rotate compromised credentials, coordinate revocation and release a reviewed
correction under a new version. For recovery use only an independently
verified, unaffected build compatible with the engine and stored queue.
