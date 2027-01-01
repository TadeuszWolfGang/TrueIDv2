# TrueID v0.8.2 · Windows release evidence

**PARTIAL · v0.8.2 Unreleased · unsigned · 2026-12-31 UTC**

### Public starting revision and local remediation

[PR #102](https://github.com/TadeuszWolfGang/TrueIDv2/pull/102) was open for review
on 2026-12-31 UTC. Its [starting head](https://github.com/TadeuszWolfGang/TrueIDv2/commit/48b0aa5aa033d0e14f767502df330d997c9b293b)
had tree `9a0df6fe01574df8becc73acc37647d7fe5e4135`. The 2026-12-30
[Windows pull-request run](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52854382050)
tested synthetic merge `455f08666025e7791c7770dca69ff5aa84093294`
on attempt 1 with the same tree. Its parents were the v0.8.1 main tip below
and that public head. Main did not advance. All nine workflows, fourteen
Actions jobs and the separate CodeQL check succeeded for that revision.
Two conditional private-report steps were skipped.

The original validation record reports 46 active tests per toolchain,
unsigned builds, extracted CLI tests and disposable stopped-service registration
and removal. It establishes neither a live service start nor graceful shutdown.
The following historical SHA-256 values identify temporary JSON evidence only.
Availability after retention is unknown.

| Job | Validation artifact ID | Evidence archive SHA-256 |
|---|---|---|
| [MSVC](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52854382050/job/163619761792) | 18282764842 | `ed345d0c98a10b8665c473ffaaaa5591d8b02d49be2ecdee3d36539ad4926af7` |
| [MinGW](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52854382050/job/163619762295) | 18283971163 | `990d81788ad12b2f3f541629e94a8bc05af8472e7e09b59cf466a12558921597` |

### Subsequent PR evidence and scope boundary

The [F1–F9 head](https://github.com/TadeuszWolfGang/TrueIDv2/commit/93cc40eadc4e0e2085472d0dbd97f6fa842fdaec)
had tree `ff4c72a3ee3b67b1e6136634c83b7b248f4314ef`. The synthetic merge
`f9529b0f4f7dbe34f0a3e7145ff2c16721f0536c` had the same tree. On 2026-12-31 UTC,
10 PR workflows completed successfully on attempt one: 18 Actions jobs including
[release contracts and packaging](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52952176090)
and [both Windows targets](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52952176031),
plus a separate [PR CodeQL verdict](https://github.com/TadeuszWolfGang/TrueIDv2/runs/163947686702).
These results belong to that revision only. Neither CI nor AI review is a human approval.

The scoped manifest below also includes local F10–F13 release-control changes.
They bind the CodeQL comparison to the PR number and corroborate it with the
synthetic merge's ordered parents and tree. Main push analysis requires a
run-bound SARIF upload ID rather than timestamp proximity. A single deadline
applies through final verification. The controls bind scheduled checks to their
own first attempts, verify short-lived [owner evidence](../PROCEDURE.md#signed-owner-statement)
and distinguish candidate validation from the dated release preflight. There is
no hosted claim for these additional bytes. Separate read-only verification
requires the original publication and trusted staging record. A new PR head,
resulting main push and final protected tag each need their own evidence.
No release hashes or SignPath approval are claimed.

On 2026-12-31 UTC the offline release tests used synthetic API responses,
PE files, attestation claims and runner evidence. Isolated Linux packaging exercised
ARM64 locally and AMD64 by cross-compilation and emulation. Both Docker
and systemd outputs were extracted and checked. Each inventory distinguished
274 production and 45 build-only registry components and excluded test-only
dependencies. Synthetic Sycope acceptance passed all 70 cases. No appliance,
Windows collecting service or publication workflow ran in this verification.

The local resolver test used synthetic loopback UDP with no forwarding. Each
case completed a forward lookup. The explicit opt-in produced one PTR query.
Fresh, legacy, false, empty, invalid and unreadable values produced zero.
Restarting with the same database after opt-out also produced zero.
See the [privacy settings](../../PRIVACY.md#automatic-reverse-dns) before starting
or upgrading. The operator must assess upstream DNS forwarding.

### Historical pre-commit observations, 2026-12-29 to 2026-12-30 UTC

The local results, diagnostic hashes, original test counts and implementation
assessments below describe the earlier pre-commit work unless explicitly dated
otherwise. Neither those builds nor the PR run establish release provenance.

| Area | Finding | Limit of the evidence |
|---|---|---|
| Implementation | PASS for local controls | Offline rehearsal and isolated tests below. Hosted integration is outstanding |
| Windows MSVC | PASS for local execution, BLOCKED for distribution | Native local package tested. No sealed release receipt or hosted proof |
| Windows MinGW | PASS for local execution, BLOCKED for distribution | Real GNU cross-build and Windows extraction and lifecycle tests passed. The native release runner must repeat the complete path |
| Public release provenance | NOT RUN | Needs reviewed source, protected tag, authorized run, both approvals and publication |
| Technical appendix | BLOCKED for submission | Draft below with measured scope and gaps |
| Owner controls | BLOCKED | No demonstrated required reviews, MFA or enforcement |
| SignPath onboarding | NOT RUN | The project has not established approval or a trusted connector |
| Actual signing | N/A | Explicitly unsigned mode. No fallback from a failed signing request |

## Technical appendix for SignPath Foundation

**DRAFT — NOT FOR SUBMISSION**

TrueID is an open source network identity project that helps operators connect IP addresses to users and devices. We seek signing only for the Windows x64 agent executable built from our Rust source with MSVC and MinGW. The agent reads selected Active Directory and DHCP events and sends observations over mutual TLS to the engine configured by the operator. Our draft privacy policy explains local storage, replay, retention and server integrations. The public repository and release history document development and previous unsigned Windows downloads. We have prepared a GitHub Actions workflow to check reviewed source, test each executable, inspect its metadata, package it with notices and verify separate provenance attestations for each executable and ZIP. In a disposable Windows Server environment, both unsigned executables passed local tests before and after ZIP extraction, including service registration and removal. We also checked both dependency inventories. A prior PR revision also passed hosted Windows validation. Verification of the final source and publication remain pending. Our proposed policy requires human approval for each signing request. SignPath onboarding has not been established and these builds remain unsigned.

Reviewer links available now are the [repository](https://github.com/TadeuszWolfGang/TrueIDv2),
[previous source](https://github.com/TadeuszWolfGang/TrueIDv2/tree/a7126bb7d68a1e8c2a3561e4671e4551e98be664)
and [previous distribution page](https://github.com/TadeuszWolfGang/TrueIDv2/releases/tag/v0.8.1).
Read the local [privacy policy](../../PRIVACY.md), [Code signing policy](../../CODE_SIGNING.md)
and [operator and verification instructions](../PROCEDURE.md). The local remediation has no
public permalink. See form-ready fields for the proposed public links.

## Baseline and scope

The common release base is the public v0.8.1 commit
`a7126bb7d68a1e8c2a3561e4671e4551e98be664`. The historical checks below
predate the public PR. The input manifest at the end covers the cumulative
local candidate against this base.

The [historical run](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52547621874)
ran the [earlier smoke workflow](https://github.com/TadeuszWolfGang/TrueIDv2/blob/a7126bb7d68a1e8c2a3561e4671e4551e98be664/.github/workflows/windows-agent-smoke.yml).
Its MSVC candidate does not prove which EXE was distributed. A transport digest
cannot establish either equality or inequality of two enclosed executables.
Historical Windows, Linux and Sycope filenames came from release metadata.
No historical release asset or expired candidate was downloaded. No counts
were used as evidence of adoption. Anonymous checks on 2026-12-29 UTC
returned 200 for the repository, base tree, release, historical run and
external homepage. The latest release listed eight assets and all nine
observed main push workflows reported success on the baseline. The v0.8.2
tag and public release endpoints both returned 404. A final anonymous
recheck on 2026-12-30 at 00:56 UTC reconfirmed all of these results.

## Historical pre-commit provenance record

The common intended tag is `v0.8.2`. Every local result below is a temporary
measurement. The release commit, tree and immutable workflow permalink are
unknown. The [proposed workflow](../../../.github/workflows/release.yml) is
local. Build jobs use separate clean `windows-2025` GitHub-hosted machines,
host `x86_64-pc-windows-msvc`. The lockfile SHA-256 is
`a758a378278728d4da8a46781d90188c524bfc16949b0a25209bd8f41941f611`.

| Variant and intended tag | Reviewed commit, tree and workflow | Run, job, attempt and transport | Host, target and actual test | EXE and ZIP, bytes and SHA-256 | PE, dependencies, SBOM, notices and signature | Attestation, release asset ID, digest and equality |
|---|---|---|---|---|---|---|
| MSVC v0.8.2 | Pre-commit measurement | No release run or distribution wrapper | Local emulated Windows Server build 26100, Rust 1.95.0, target `x86_64-pc-windows-msvc`. Native build passed | `net-identity-agent.exe` 8,586,240 bytes, `e61a83a5239a61c9b0ebc91d5ce96a940c64258cf2af438f8156d4ce591e51a9`. Diagnostic `trueid-0.8.2-agent-windows-x64-msvc.zip` 10,837,994 bytes, `383f1e7460a8d450f3c989f535e0a78945fe05f1100df9c40bd6b37dc6c05957`. No release seal | x64 PE32+, 0.8.2.0, 20 direct imports, 17 modules observed, Windows `NotSigned`. Source inventory M below | CLI lookups for the local EXE and ZIP returned HTTP 404. No verified subject, draft or public ID or digest. Equality NOT RUN |
| MinGW v0.8.2 | Pre-commit measurement | No release run or distribution wrapper | Linux ARM64 to `x86_64-pc-windows-gnu`. Local Windows Server checked the exact GNU file | `net-identity-agent.exe` 16,425,615 bytes, `20e14c41c42fd05cd7d7630c7be861f46dfd51d41f97209330df17befe2a6f55`. Diagnostic `trueid-0.8.2-agent-windows-x64-mingw.zip` 18,692,576 bytes, `e0619f6d306407d04e4dccdac589be4f3dff0e34d454a4f153c7e77d4e8d8850`. No release seal | x64 PE32+, 0.8.2.0, 12 direct imports, 17 modules observed, Windows `NotSigned`. Source inventory G below | CLI lookups for the local EXE and ZIP returned HTTP 404. No verified subject, draft or public ID or digest. Equality NOT RUN |

**Local package evidence.** Only a completed Windows job may create release
receipts. Inventory M and G below are source-only CycloneDX 1.6 documents,
not hashes for the later PE-bound bills of materials. Each describes 191
components including the agent, 159 normal dependencies and 29 build-only
dependencies. All 187 external crate archives were checked against the
locked checksums. The native coverage includes aws-lc-sys 0.44.0, AWS-LC
5.5.0 and SQLite 3.54.1 from libsqlite3-sys 0.39.1. See
[the inventory generator](../../../scripts/release/windows_sbom.py) and
[the package validator](../../../scripts/release/windows.py).

| Source inventory | CycloneDX SHA-256 | THIRD-PARTY-NOTICES.txt SHA-256 |
|---|---|---|
| M | `84425925d776f9252b547c2db0a48d9f82c844adf8d7082f75e62f134d26c137` | `f17ef58da899b31a9e0d949b8e8419b3c894a640eb564ad891e0d3700df0aeec` |
| G | `a7f134cdd18dc00841ede969315a98c2bf8de423b42546df5981b03194744432` | `ed41a60c84820cd15bd9f4c88f652759f2cf693e6f2d6ea797ded93c5572f1a7` |

Both inspected local files have ProductName **TrueID**, FileDescription **TrueID Identity Agent**,
OriginalFilename **net-identity-agent.exe**, InternalName **net-identity-agent**,
CompanyName **TadeuszWolfGang** and copyright 2025–2026. File and product
versions, both fixed and text, are `0.8.2.0`. The owner name is metadata,
not a verified certificate identity. The build rejects suffixes, ambiguous
or out-of-range components. No certificate directory or delayed imports
were present. The distinct GNU direct imports were `advapi32.dll`,
`api-ms-win-core-synch-l1-2-0.dll`, `api-ms-win-core-winrt-error-l1-1-0.dll`,
`bcrypt.dll`, `bcryptprimitives.dll`, `kernel32.dll`, `msvcrt.dll`, `ntdll.dll`,
`oleaut32.dll`, `userenv.dll`, `wevtapi.dll` and `ws2_32.dll`. No direct
libgcc, libstdc++ or winpthreads DLL import. Static compiler runtime
contributions still need review. The hosted GNU pin targets UCRT and
can have a different import set. Windows supplies system DLLs. Never add
an arbitrary missing DLL. See [runtime instructions](../../WINDOWS_AGENT.md).

**Local MSVC build and execution.** A disposable Windows Server x64
guest ran the offline, locked release command with Windows Rust 1.95.0,
NASM 2.16.03 and the SDK resource compiler. Cargo reported a successful
optimized build in 131 minutes 26 seconds on 2026-12-30 UTC.
The installed x64 tools measured in this guest were cl.exe 19.44.35230.0,
link.exe 14.44.35230.0 (SHA-256
`49a5df25c3182a22684375b1d62a025016deffccea247894fe5ca2c85610c6a6`)
and rc.exe 10.0.26100.9457. The 20 direct imports were advapi32, the
synchronization API set, bcrypt, bcryptprimitives, kernel32, ntdll,
oleaut32, vcruntime140, wevtapi, ws2_32 and ten Universal CRT API sets
(convert, environment, heap, locale, math, runtime, stdio, string, time,
utility). Require the x64 Visual C++ runtime and UCRT. The smoke process
observed 17 system modules, including vcruntime140, ucrtbase, msvcrt,
msvcp_win, sechost, combase, kernelbase, cryptbase and rpcrt4.
All 26 expected assembly object names were present with different hashes
from the supplier's prebuilt files. The object-name list SHA-256 was
`ece7d6eaccbfdd73081c4a1309032c8ad55c74064459fe9c109bc30b73c22ac2`.
The local MSVC experiment used a dedicated offline harness, without
the hosted adapter's per-invocation source trace. No local inference
replaces that release requirement.

The MSVC smoke checks ran with a clean system PATH, an executable path with spaces
and a synthetic configuration. Both the exact built file and the extracted
copy passed help, version, invalid configuration rejection, AD and DHCP
markers, dry-run completion, registration, inspection, removal and service
absence. All seven files matched the locally checked archive members.
The two Windows smoke reports had the same SHA-256
`6672b82220b329c154583204cf250cfed5fec104315a0b1057ace2d095c39e0c`.
They record `STOP_REQUESTED_SETTLED_SENTINEL`, native exit −1 and a
settled process, with no graceful termination claim. The diagnostic
harness built before executing the separate Rust test command. The
hosted producer must test before building release bytes. The locked MSVC
agent and wire test command completed successfully at 2026-12-30 00:56 UTC.
The test build took 38 minutes 59 seconds. All 46 named test cases passed,
0 failed, 0 ignored and 0 filtered out. The complete set of test names
matched the GNU run. The two documentation targets reported no cases.

The first external lab supervisor reported an incomplete check after
Cargo succeeded. A controlled repeat reproduced a null asynchronous
exit code for a successful process. Retaining the process handle and
waiting for termination in that supervisor returned the expected integer
codes 17 and 0 in separate negative and positive controls. The repository
smoke script already retains the native handle. At 01:06 UTC on 2026-12-30
the same guest repeated the locked MSVC test command with exit 0.
All 46 passing test names matched the first run. The check verified the
original test log, lockfile, both pairs of smoke reports and absence of
the service. The release executable was unchanged. The repeat used
the existing test limits and adds no new cases to the totals.

**Local GNU execution and extraction.** Six GNU test programs ran on Windows
Server x64 in a disposable, offline overlay with synthetic fixtures. Results
were 30 library tests, 1 CLI case, 13 parser tests and 2 resource version
tests. The wire harness and the non-Windows install notice harness each
reported zero cases on this target. Total 46 passed, 0 failed, 0 ignored,
0 filtered. An initial smoke invocation timed out on malformed config
rejection while the offline VM was under load. A separate timed help
probe returned in 4,695 ms. The current unmodified test script passed
with the same limits on both the staged binary and the file extracted
from the actual seven-member local diagnostic ZIP. No timeout was treated
as success. Both runs checked help, version, rejection of malformed input,
AD and DHCP dry-run output, completion, unsigned state, clean system PATH,
paths with spaces and service lifecycle. The agent did not start live
collection. Registration was verified as automatic, LocalSystem and stopped.
Uninstall and a separate absence check succeeded in both runs.

The Windows and host member hashes matched. The two smoke reports were
byte-identical with SHA-256
`d1bfa4c81e58fce29245de3f2871b24c9d59c2bfedfed76631c4c44892dfb223`.
Each reported `STOP_REQUESTED_SETTLED_SENTINEL`, native exit −1, closed
handle, no proof of graceful exit or termination cause. The dry run
observed 17 system modules, all under the system directory. Beyond direct
imports, loaded modules included combase, cryptbase, kernelbase, msvcp_win,
rpcrt4, sechost and ucrtbase. This sample cannot enumerate future load
paths. Both local diagnostic ZIPs use the release allowlist and locally generated
notices. They have no hosted build receipts or attestations. Neither is
eligible for promotion.

The local cross-check used Rust `1.95.0 (59807616e)` on
`aarch64-unknown-linux-gnu`, Debian MinGW GCC 12-posix, windres 2.40 and
NASM 2.16.01, with local build parallelism and code generation settings.
The same cached compiler layer returned the same EXE hash, 26 assembly
objects and 26 corresponding archive entries. The static crypto archive
hash was `9d524120acb8f34dc20e3e651bcfb8ed0fb4b4800c8a4800b729d481193f0612`.
The feature name `prebuilt-nasm` was present and the build explicitly set
`AWS_LC_SYS_PREBUILT_NASM=0`. A separate local adapter run assembled all
26 named sources and refused overwrite. Reassembly with the builder's exact
include paths and prefix definitions matched all 26 objects byte for byte
outside the COFF TimeDateStamp field. Only offsets 4 and 5 differed.
None of the 26 corresponding upstream prebuilt objects matched after
excluding that field. SHA-256 of the sorted local object checksum lines
was `d1a5ea5201485fa33f8388c9b07f4539ca40ab8ea5ae229b892ae7c573ec075a`. The release path requires actual
per-object source traces through the pinned NASM adapter.

The Windows jobs pin NASM 2.16.03 (ZIP SHA-256
`3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6`)
and WinLibs GCC 16.2.0 POSIX SEH MinGW-w64 14.0.0 UCRT r2
(`d5dbafc4a170e762ca6143151ec918fb9e2c72736fb14cd704abebc6bdd5276a`).
The [PowerShell producer](../../../scripts/windows/build_agent.ps1) checks
tool identities, records exact compiler and runner measurements and rejects
dirty or reused inputs. The complete hosted invocation remains unverified.

### Historical local Linux and Sycope diagnostic builds

These hashes describe the isolated local builds. Hosted bytes can differ.
There is no final SHA256SUMS. No local or synthetic archive can be promoted.

| Local archive | Bytes | SHA-256 |
|---|---:|---|
| trueid-0.8.2-docker-linux-amd64.tar.gz | 30747496 | `88e6adbcab644784ccc4e75cfe0a8cbc313899d2136eba94aab4e8c105e7a9fc` |
| trueid-0.8.2-docker-linux-arm64.tar.gz | 29289118 | `dc91b14d001a4514b7104cf7b6cecd1648a0b928c9dfa6e6172785c31410c95b` |
| trueid-0.8.2-systemd-linux-amd64.tar.gz | 25908045 | `5cffe37c04091394b3eeda7023e01bd6553c600969cdc0af2636a9598dcc5f92` |
| trueid-0.8.2-systemd-linux-arm64.tar.gz | 25055277 | `54dfff2606b20626687312b8eb4e46c5bb6b5bea395816461e2326a6676d45ef` |
| trueid-0.8.2-sycope.zip | 506050 | `39bdaf3dfb209c37850b4051cbe2a5ed9bf0bb258f0f5ce6d7c1ae242b630f83` |

## Foundation eligibility and evidence

**2026-12-29 UTC, pre-application review.** The [Code of Conduct](https://signpath.org/terms.html)
still identifies itself as **Draft**. No material conflict with the supplied
baseline requirements was found in the accessible text. This was a live
comparison with the brief, without a historical copy of the complete terms.
The [application](https://signpath.org/apply) and embedded form were readable.
No information was entered, consents given or application submitted. The
form asks for a distribution page mentioning Foundation use. Ask the
Foundation whether a clearly pending statement is acceptable before
approval. Do not claim current use. The form's question about project
reputation is separate from build integrity.

Sources reviewed on that date:

- [Free OSS subscription](https://signpath.org/terms.html#conditions-for-free-oss-signpathio-subscriptions),
  [additional certificate conditions](https://signpath.org/terms.html#conditions-for-free-code-signing-certificates-from-signpath-foundation),
  [eligible software](https://signpath.org/terms.html#conditions-for-what-can-be-signed),
  [end user interactions](https://signpath.org/terms.html#conditions-for-end-user-interactions),
  [team responsibilities](https://signpath.org/terms.html#conditions-for-oss-contributors),
  [website and repository](https://signpath.org/terms.html#conditions-for-the-website--repository),
  [configuration](https://signpath.org/terms.html#signpath-configuration-requirements)
  and [other obligations](https://signpath.org/terms.html#other-conditions).
- [Certificate assurances](https://signpath.org/terms.html#signpath-foundation-certificate-promises)
  and [eligibility discretion](https://signpath.org/terms.html#common-misunderstandings).
  The Foundation is the certificate subject and publisher. It evaluates
  reputation and control initially, checks build origin per request, and
  may decline, suspend or revoke, including retroactively. A signature
  would not warrant safety, adoption or fitness.
- GitHub trusted builds [prerequisites](https://docs.signpath.io/trusted-build-systems/github#prerequisites),
  [origin checks](https://docs.signpath.io/trusted-build-systems/github#checks-performed-by-signpath),
  [transport](https://docs.signpath.io/trusted-build-systems/github#usage),
  [inputs](https://docs.signpath.io/trusted-build-systems/github#action-input-parameters)
  and [pipeline policies](https://docs.signpath.io/trusted-build-systems/github#pipeline-policies-for-github).
  See [artifact restrictions](https://docs.signpath.io/artifact-configuration/reference)
  and [examples](https://docs.signpath.io/artifact-configuration/examples).

A PASS is limited to the evidence named in that row. FAIL identifies an
observed gap, BLOCKED requires external evidence or authority, and NOT RUN
means there is no execution result. The signing scope is the first-party
Windows x64 agent EXE in two builds. The project eligibility scope is wider.

| condition | applicable scope | Foundation / connector / project hardening | implementation | observed proof | status | owner or gap |
|---|---|---|---|---|---|---|
| Active maintenance | Whole project | Foundation, free OSS | Public development and releases | [History](https://github.com/TadeuszWolfGang/TrueIDv2/commits/main/) and [v0.8.1](https://github.com/TadeuszWolfGang/TrueIDv2/releases/tag/v0.8.1), published 2026-12-29 | PASS | No adoption inference |
| Released in requested form | Windows x64 | Foundation, free OSS | Separate MinGW and MSVC ZIPs | v0.8.1 lists both as unsigned. No old asset downloaded | PASS | Does not establish old EXE provenance |
| Function described where distributed | Current public download page | Foundation, free OSS | Add AD/DHCP collection, operator engine and purpose to next release text | v0.8.1 describes fixes and lists agents but gives no clear account of their function | FAIL | Verify on the next public release page |
| First-party open license | Project sources | Foundation, free OSS | [MIT](../../../LICENSE) | [OSI MIT](https://opensource.org/license/mit), public repository metadata and 12 workspace members | PASS | Does not cover every third-party input |
| No commercial dual licensing or proprietary components | All sources, dependencies, datasets and shipped files | Foundation, free OSS | Review first-party grants, affiliate rights, upstream notices and actual package inventories | Review below. No commercial dual offer identified. Public license metadata cannot exclude separate agreements | BLOCKED | Owner to confirm rights, close third-party and redistribution findings |
| System library exception | Runtime libraries | Foundation, free OSS | Distinguish OS imports from redistributed or statically linked material | Separate Windows import checks and Linux runtime scope below | BLOCKED | Classify actual inputs for both builds. Obtain clarification on exceptions where needed |
| Unwanted behavior | Project and packages | Foundation, free OSS | Explicit service install, documented destinations and removal | Agent service, transport and configuration review found no covert installer, bundled adware or vendor analytics endpoint | BLOCKED | Complete final package review and resolve server DNS scope. No malware-free warranty |
| Team controls its own project | Repository and signing access | Foundation, certificate | [Public owner](https://api.github.com/repos/TadeuszWolfGang/TrueIDv2) also published v0.8.1 | Owner type User. No matching SignPath team evidence | BLOCKED | Confirm source and build maintainers and signing role assignments |
| Only own executable | Windows signing boundary | Foundation, certificate | Only `net-identity-agent.exe` built from `crates/agent` | [Policy](../../CODE_SIGNING.md) excludes upstream files, helpers and other distributions | PASS | Scope definition only. Recheck exact Actions input |
| Modified upstream binary exception | Signing request | Foundation, certificate | No separate upstream or modified fork binary proposed | Upstream DLLs are outside the request | N/A | A future fork would need visible lineage to usually signed upstream branches, signed upstream builds and full change review |
| No prohibited scanner | Shipped application functionality | Foundation, certificate | Identity correlation, log collection, DNS and configured SNMP enrichment | Reviewed agent, engine features and CI. No active search for exploitable weaknesses identified. Artifact and API security tests are development checks | PASS | Source scope only. Reassess feature changes |
| Privacy and user-selected transfers | Agent | Foundation, certificate | [Privacy policy](../../PRIVACY.md), configured engine, mTLS and local queue | `config.rs`, `main.rs`, collectors, `heartbeat.rs`, spool and TLS sender | PASS | Source trace only. Verify each deployment's DNS, engine, ACLs and retention |
| Additional installation controls for unsolicited transfers | Windows agent application endpoints | Foundation, certificate | Operator must specify engine. Host DNS resolves names | No other agent application destination identified | N/A | Conditional on that scope. New unsolicited transfers require disclosure, policy display and installation-time disable option |
| Server DNS disclosure and control | Separate engine | Foundation, certificate | Automatic PTR requires explicit consent on fresh installs and upgrades | Local loopback tests on 2026-12-31 and both installer paths | PARTIAL | Verify operator consent and resolver routing on deployment |
| Warnings and removal | Agent installation | Foundation, certificate | Warning before SCM change, explicit stop and uninstall, retained-data cleanup | `crates/agent/src/main.rs`, `service.rs`, [guide](../../WINDOWS_AGENT.md#installation-and-rollback) | PASS | Source and operator instructions only. See native test record |
| MFA on both services for all members | GitHub and SignPath | Foundation, certificate | Mandatory in policy | No account-level confirmation | BLOCKED | Owner to verify privately, no recovery data in evidence |
| Authors, Reviewers, Approvers and human review | Team | Foundation, certificate | Policy requires team review of non-committer changes and scrutiny of build and CI changes | Public owner known. No complete public assignment or enforced review confirmed | BLOCKED | Confirm trusted membership and actual review evidence |
| Approval per signing request | Future signing | Foundation, certificate | Human checks exact source, build and metadata on every request | Policy only. No signing request made | NOT RUN | Configure trusted Approvers. Independent second person is an added safeguard |
| Complaint investigation and cooperation | Team | Foundation, certificate | [Private reporting, withdrawal and investigation](../../../SECURITY.md) | [Advisories](https://github.com/TadeuszWolfGang/TrueIDv2/security/advisories) shows private reporting. Owner API indicated enabled | PASS | Process documented only. Owner accepts terms personally |
| Code signing policy and privacy links | Repository homepage | Foundation, certificate | Local README directly links both policies | Anonymous main URLs returned 404 during review | FAIL | Publish authorized changes and recheck anonymously |
| Code signing policy and privacy links | [External homepage](https://www.sycope.com/trueid) | Foundation, certificate | Replacement copy below | Configured page responded, used access-control language and lacked the required links | FAIL | Owner updates external site or chooses repository as canonical homepage and resolves stale metadata |
| Foundation attribution and privacy | [Release page](https://github.com/TadeuszWolfGang/TrueIDv2/releases) | Foundation, form and certificate | Unsigned statement now. Conditional attribution in policy only | Public v0.8.1 lacks direct policy links and active attribution | BLOCKED | Publish both links. Clarify form conflict and activate attribution only when true |
| Enforce product metadata | Future signing | Foundation, certificate | Restrict product `TrueID`, version from verified tag and original filename | `crates/agent/build/version.rs` specifies `0.8.2.0` for this version. No SignPath server evidence | NOT RUN | Import reviewed configuration and test mismatches only after authorization |
| Verified build origin | Every future signing request | Connector | Link GitHub.com trusted build system at organization and project, scope App to this repo for audit-log evaluation | No verified onboarding, grant, connector result or service-side policy | BLOCKED | Foundation and owner. No personal token or local upload substitute |
| Hosted builds and artifact binding | Jobs leading to submission | Connector | GitHub-hosted jobs, stored Actions ZIP, upload artifact ID, version-bound policy and bounded result wait | Historical [MSVC run](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52547621874) proves neither release equality nor connector evaluation | NOT RUN | Recheck actual runners, IDs and signed return after onboarding |
| Possible stricter future conditions | Upstream coverage and SBOM | Foundation, future | Seek signed upstream dependencies from their authors. Maintain inventories now | Terms reserve tighter controls. No universal upstream signing rule identified today | N/A | Recheck terms before each submission. SBOM remains a project release gate |
| Branch, tags and environments | GitHub | Project hardening | [Least-privilege rollout, verification and rollback](../../CODE_SIGNING.md#repository-controls-proposed-for-owner-approval) | Read-only state below lacks intended controls | FAIL | Owner approval plus lockout and recovery trial |
| Integrity, tests and provenance | Coordinated v0.8.2 assets | Project hardening | Per-artifact checks, notices, SBOM, checksums and verified origin | See scoped test results and artifact record in this dossier | BLOCKED | No public v0.8.2 run, publication or download proof authorized |
| Verifiable reputation | Executable project | Foundation, discretionary | Provide maintenance and distribution links separately | No validated deployment or independent adoption evidence supplied | BLOCKED | Owner substantiates relevant use. Foundation assesses sufficiency |

### Project-wide scope and limitations

The MIT review includes Rust manifests, first-party web and CLI source,
agent, adapters, packaging scripts and connector source. The OIDC fixture
carries an upstream MIT notice. Review Git history for source provenance
and confirm any affiliated rights separately. Naming a proprietary firewall
or appliance as an endpoint does not include that product in TrueID.
The application must still account for SDK origins, notices, native build
inputs, embedded code and all files actually distributed. For the Sycope connector,
five universal Python wheels were fetched in memory from the exact PyPI
URLs in `integrations/sycope/uv.lock`. All five matched the locked SHA-256
and size, passed ZIP CRC checks and included license files. Their metadata
declared `certifi 2026.10.23` (MPL-2.0), `charset-normalizer 3.5.1` (MIT),
`idna 3.20` (BSD-3-Clause), `requests 2.34.2` (Apache-2.0 with NOTICE) and
`urllib3 2.8.0` (MIT). No native executable or library suffix was found
in those wheels. No wheel code was executed for this check. Compare actual
bundle contents and retain notices, including any source obligations. Inventory any optional OUI or GeoIP
data before inclusion. Treat unreviewed datasets as excluded. A Cargo
license allowlist alone cannot answer those questions.

Classify Windows OS interfaces separately from bundled libraries. Review
actual PE imports, CRT linkage, NASM inputs for AWS-LC, bundled SQLite
and any embedded library or runtime notices. Public-domain declarations
and multi-license choices require their own review against the Foundation
criteria. Check Linux package and container inventories, including libc,
libgcc, CA certificates and time zone data. Apply the narrow system-library
exception only to qualifying inputs, using the Foundation's reference to
GPLv3 section 1. Do not extend it to an arbitrary third-party DLL, SDK,
wheel or copied runtime. No blanket legal or safety conclusion follows.

The Windows validation workflow declares read-only repository
contents access. The coordinated release workflow requires
manual dispatch. Verify the proposed [review controls](../PROCEDURE.md#review-and-recovery-rules)
before release. An enforced rule, independent eligible reviewers, verified
no-bypass evidence and deployment approvals are still prerequisites.

The current Linux packaging gate checks compiler artifacts, target features,
locked sources and license text. Docker retains OS copyright material.
Review upstream source obligations, FreeRADIUS dictionary attribution,
qrcodegen-image attribution and MIT terms, SQLite, webpki-roots, runtime
libraries and MinGW with the owner. Technical inventory checks cannot determine
redistribution rights or Foundation classification.

## Form-ready fields

**DRAFT — NOT FOR SUBMISSION.** Recheck the public pages and form before use.

- **Project name** — TrueID (network identity correlation, repository TrueIDv2).
- **Tagline** — Connect network addresses to the users and devices behind them.
- **Description** — TrueID helps network and security teams understand which
  users and devices are associated with an IP address. It combines network
  observations and authentication records, keeps event history and shares
  context with tools selected by the operator.
- **Repository** — https://github.com/TadeuszWolfGang/TrueIDv2
- **Homepage** — https://github.com/TadeuszWolfGang/TrueIDv2 is the proposed
  repository homepage allowed by the form. GitHub currently points to
  https://www.sycope.com/trueid. Resolve the discrepancy before submission.
- **Public download page** — https://github.com/TadeuszWolfGang/TrueIDv2/releases
  (verified page, policy and attribution changes pending).
- **Privacy policy URL** — intended `https://github.com/TadeuszWolfGang/TrueIDv2/blob/main/docs/PRIVACY.md`,
  pending publication and anonymous verification. The companion policy is
  `https://github.com/TadeuszWolfGang/TrueIDv2/blob/main/docs/CODE_SIGNING.md`,
  also pending.
- **Build system** — GitHub Actions. No verified Foundation connector yet.
- **Suggested category** — Other (network identity correlation).
- **Maintainer type** — unconfirmed. Select “Individual maintainer(s)” only
  if accurate. The GitHub account type does not establish independence.
  Confirm any company backing and the form's business-email requirement.
- **Owner only** — applicant identity and contact details, affiliation,
  discoverability and referral fields, acceptance of conduct, revocation
  and data terms, and any optional marketing choice. No consent inferred.

**Reputation.** The [project history](https://github.com/TadeuszWolfGang/TrueIDv2/commits/main/)
and [published Windows packages](https://github.com/TadeuszWolfGang/TrueIDv2/releases/tag/v0.8.1)
document maintenance and availability. They establish no user count,
independent adoption or production deployment. Exclude similarly named
products, integration partners, examples and lab activity from such claims.

### Proposed external homepage copy

Owner action only, after both policy links return the approved content
anonymously. This copy has not been posted.

```markdown
TrueID helps network and security teams link IP addresses to users and
devices. Its Windows agent reads selected Active Directory and DHCP events
and sends observations over mutual TLS to the engine configured by the
operator. The Windows builds are unsigned. SignPath Foundation signing is
planned and has not been approved or activated.

[Source](https://github.com/TadeuszWolfGang/TrueIDv2)
[Downloads](https://github.com/TadeuszWolfGang/TrueIDv2/releases)
[Code signing policy](https://github.com/TadeuszWolfGang/TrueIDv2/blob/main/docs/CODE_SIGNING.md)
[Privacy policy](https://github.com/TadeuszWolfGang/TrueIDv2/blob/main/docs/PRIVACY.md)
```

## Assurance record

### Historical pre-commit test results and exceptions

Observed on an Apple Silicon Mac with Docker Linux ARM64, Python 3.12.16,
Python 3.11.14 for the connector, Linux Python 3.11.2 for supervision,
Rust 1.95.0 and an offline disposable Windows Server guest. PASS means
the named final command exited 0. Negative tests expect a refusal. Counts
overlap when a suite was rerun. They must not be added as independent cases.

| Check | Result and measured scope |
|---|---|
| `make lint` | PASS. Rust formatting and workspace Clippy with warnings denied |
| `make test` | PASS. 555 passed, 0 failed, 16 ignored, 0 filtered. Includes two version resource tests and the installation warning regression |
| `make test-integration` | PASS. The separate [inventory checker](../../../scripts/check_integration.py) ran its 4 gate cases. 13/13 live auth and 3/3 RBAC cases passed on synthetic isolated Docker services. These are the 16 ignored above |
| `make check-supervisors test-supervisors` | PASS. Four capture functions unchanged. macOS 3 passed and 3 Linux-only skipped. Linux 6/6 passed, no skips |
| `make release-rehearsal RELEASE_PYTHON=python3.12` | PASS. 45/45 tests, no skips. Two simulated Windows packages, separate verified-by-fixture identities, seven transport wrappers, 12 checksum entries and one checksum file. Remote APIs and cryptographic services simulated for this test |
| Additional regressions | PASS. 77 tests for readiness, recovery, restart, ZAP report checking, certificates, SDK, Sycope and live-auth policies. 21 dependency policy tests under Linux. 30 backup and 15 SQLite publication tests under unprivileged Linux. 5 real Docker Compose isolation tests with temporary data. 5 dashboard tests. No production service or customer data |
| `cargo audit` and `cargo deny --locked check all` | PASS under existing policy. cargo-audit 0.23.0, 1,709 advisories, 462 dependencies. cargo-deny 0.20.2, 19 duplicate-version warnings. No new exception. [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) for chrono 0.4.45 remains temporarily ignored, review by 2027-02-21. Only twelve local package versions changed in the lock, no external graph update |
| Windows scripts | PASS on PowerShell 7.7.1 under Linux and in the Windows Server guest for syntax of five scripts, synthetic SCM success, error cleanup, pre-existing service refusal, command mismatch, termination contracts and real GNU PE inspection. Live service tests reported separately |
| Local GNU | PASS for locked Cargo tree, test compilation with `--no-run` (six harnesses), one diagnostic release build, PE and direct imports. Windows execution PASS, 46/46 active tests and two completed smoke/lifecycle runs as detailed above |
| Local MSVC | PASS for locked native build, PE, smoke and lifecycle before and after extraction on Windows 10.0.26100, PowerShell 7.7.1. Rust tests 46/46 passed, no skips. Both real Windows smoke reports matched |
| Windows SBOMs and notices | PASS for both source graphs with [schema validator](../../../scripts/release/windows_schema.py), jsonschema 4.25.1 and pinned CycloneDX 1.6 schema. Repeated generation identical. Refused schema alteration, wrong native versions and changed license. Final sealed PE inventories still pending |
| [Inactive XML](../../../scripts/release/signpath.xml) | PASS for exact XML shape, numeric version binding, one-member allowlist and real local GNU EXE inside a test-only wrapper. No request or server enforcement |
| GitHub CLI 2.107.0 | PASS on official upstream test data for `actions/attest-demo` commit `a6c23b9806c593664f68637c8f9d45dfcf98b2db`. Modified copy refused. All four TrueID local subject lookups (two EXEs and two ZIPs) returned HTTP 404. No matching proof could be retrieved. No successful v0.8.2 verification |
| Linux packages | PASS. Local ARM64 builds and AMD64 cross-builds, direct Buildx export, config, manifest, layer and ELF validation, image CLI version, exact Docker/systemd parity, clean Compose startup and readiness 4/4 services. Both systemd packages passed 82/82 internal checksum checks. No system-wide installation |
| Sycope package | PASS. Two identical 26-file ZIPs, locked wheel hashes, fresh offline environment, dependency and import checks, disabled writes, 6/6 synthetic lookup checks, 68/68 tests against extracted code. No appliance or production connection |
| Release files and CI contracts | PASS locally. Ruff 0.14.13 checked and formatted 13 Python modules. Shell syntax, 94 relative Markdown paths, generated manifest consistency, scoped sensitive string scan, Gitleaks 8.30.0 with redacted output and `git diff --check` passed. Two DAST generation trials produced 12 distinct masked ephemeral values. Security scanners were not run against live systems |
| Workflow validation | actionlint 1.7.12 passed release and Windows validation. It did not recognize the existing Ubuntu 26.04 label in security-scan. The [baseline run](https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/52547621859) showed all five jobs succeeding under that label. A repeat with the observed label declared in a temporary linter config passed. No repository exception or runner change |
| Hosted builds, signing, public download comparison | NOT RUN. Explicitly outside current authorization |

**Failures and recovery.** An early Docker check compared a manifest ID to
a configuration hash. It now verifies OCI descriptors and layer bytes and
uses a single Buildx export for loading and delivery. A macOS run lacked Linux
process primitives, a first Linux image lacked sqlite3, and invoking a helper
as a standalone isolated Python file missed its sibling module. The supported
Linux suites were rerun with the requisite tools as non-root. A Linux-only
runtime image does not include bash and cannot serve as a build host.
A first isolated reassembly of the NASM objects omitted the library prefix
and generated includes and did not match. Using the source build options
gave the COFF comparison documented above.
A mismatched test trust root was rejected. Verification used the CLI's
standard trust roots for the matching official fixture. No policy exemption
was added to pass these tests.

### Trust boundaries and historical technical review

The [procedure](../PROCEDURE.md) contains exact PowerShell, GitHub CLI,
release, refusal, rollback and future signing steps. Use `make release-rehearsal`
and the following build commands on the isolated target jobs. Preserve the
graph and feature output as the build measurement inputs.

```sh
cargo tree --locked -p net-identity-agent --target "$TARGET" -e normal,build --prefix depth --format '{p}|{f}'
cargo metadata --locked --format-version 1
cargo test --locked --target "$TARGET" -p net-identity-agent -p trueid-agent-wire
cargo build --locked --release --target "$TARGET" -p net-identity-agent --bin net-identity-agent
```

The local [validation workflow](../../../.github/workflows/windows-agent-smoke.yml)
has read-only contents access. The release dispatch guard has no permissions.
Builds read contents. Control jobs read contents, Actions, checks, pull requests
and code scanning. Only two proof jobs add OIDC and attestation write rights.
Only approved staging and publication add contents write. The consumer
checks public metadata and attestations separately with read-only access. No signer credential is used. DAST now generates disposable
test values and reads no repository secret. Existing independent CodeQL
analysis still needs security report upload permissions. No repository-wide
claim about permission settings or pinned unrelated jobs is made.

Action references inspected on 2026-12-29 UTC include
[checkout v7.0.1](https://github.com/actions/checkout/tree/3d3c42e5aac5ba805825da76410c181273ba90b1),
[setup-python v7.1.0](https://github.com/actions/setup-python/tree/6d4fd22b20465ccc0f7354476588e8df7c9ca0e0),
[upload-artifact v7.0.2](https://github.com/actions/upload-artifact/tree/cf430e030ddbb5b0abf93d22962f4752f3646cd9),
[setup-buildx v4](https://github.com/docker/setup-buildx-action/tree/f87e5991a6d7451dcb8d9637bfbc97413f497069),
[attest v4.2.2](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6),
[CLI verification](https://cli.github.com/manual/gh_attestation_verify) and
[the signed workflow fields](https://github.com/actions/toolkit/blob/main/packages/attest/src/provenance.ts).
The pinned Linux x64 CLI archive was verified and its executable reported 2.107.0 in a Linux x64 container. The archive SHA-256 is
`3ff57ee1d323cf8ccb836f8fa4e59b9490aec0ebf596478e90f2ddd796bbb270`.

Independent read-only review of the producers and pipeline identified
ambiguous unsealed extraction, localized tool versions, missing checks and
attestation read permissions, weak native SBOM cross-checks, unknown DLLs,
duplicate variants, Docker export dialects, environment bypass, unrelated
DAST secrets and incomplete consumer verification. Corrections require
explicit pending state, numeric versions, reviewed import families, native
license and version reconciliation, two different EXE hashes, strict
Buildx export, real independent approval records and the same release
verifier on the consumer side. Malformed archives, substitutions, stale
wrappers, mismatched source, run and attempt, invalid certificate claims,
dangerous paths, absent platforms, changed drafts and attempted reuse now
have refusal cases. A final independent read-only review including untracked files reconciled
eleven hashes (lock, GNU EXE, four inventories and notices, five platform
archives), the two dependency counts, PE fields, imports and relative
links. A second independent read-only check confirmed both diagnostic
Windows ZIPs and all fourteen members, EXE and report hashes, 20 and
12 direct imports, 17 loaded modules per target, the GNU results and all
four observed service tests. The final MSVC Rust totals were separately
reconciled by case name after that review. The final producer checks compared all
seven files in each diagnostic ZIP against the measured inputs. Repeating
the Linux packaging from the same raw exports and the offline Sycope
build produced the same five hashes. Corrections added product purpose and pending status to the release
text, clarified the installed-service verification script, required the
exact 26 NASM object names downstream and documented separate schema
verification. The rehearsal was repeated after remediation. These
automated reviews cannot authorize a merge or a signature.

### Remaining gates

Review the new bytes independently before authorizing a local commit.
Any push and hosted validation require separate authorization. Repeat both
Windows variants and the Linux and Sycope package checks on the new revision.
Require independent human review and a verified main push. Outstanding prerequisites
include owner confirmation of role and MFA
coverage, licensing and DNS disposition, public policy updates, repository
protections and final anonymous verification. Resolve every matrix gap before
claiming readiness to submit. Signing needs separate onboarding, approvals,
trusted build linkage and a validated signed return.

Record the actual release tag, source commit and tree, pinned workflow URL,
run/job/attempt links, expiring transport IDs and digests, public asset IDs,
attestations and equality checks in a later documentation-only addition
to this same page. Never rewrite a release tag to add those observations.

## Scoped source snapshot

Run `python3.12 -IB scripts/release/rehearse.py --check v0.8.1` on this
candidate. After an intentional change review the diff before using `--update`.
This section is a content manifest for the local candidate and the exact
planned names. It cannot confer hosted provenance.

<!-- BEGIN checked inputs -->
Baseline `v0.8.1` commit `a7126bb7d68a1e8c2a3561e4671e4551e98be664`, tree `e4de707ece09ed8ca9c2747e2c7f8d3aab5e9cbc`.

Scoped changes excluding this page, 83 files. SHA-256 of the UTF-8 lines with LF below `9a8cd21eeeccd6503d705d033cde3365929531cba27166921acdd787ee5bba50`.

```text
4f34b751b166126aa7327f1fd1602541c47359e30af71348652955b613353041  .env.example
b48493469c00345f5442acc9e90015e2b8d534becdd76c2104b209dbc276a3b9  .gitattributes
6188e8b91bd433b24ab63f11de3dca3a48645c00bdd2d43a32fb4ba0644b60bb  .github/workflows/codeql.yml
31337384e1e2d88b793c6d5607b27e2857aa7a7a0d8917f74fa8f390c03aaa5d  .github/workflows/release-validation.yml
600e8bfa79378017ed4d7081eb330faef449440b7b1f62f3ffa716026500a73d  .github/workflows/release.yml
417cdc73579d68c8b0e3ecf45a1bd9c6b2dff93b371060cf8d899883ecbdb8e5  .github/workflows/security-scan.yml
ce9135bd32562221c01bfb845474355363936d959245822941b6b6595849add7  .github/workflows/windows-agent-smoke.yml
3611dbf16bc75f5fc5bdd923bc08fc151203b0ecfa03a988d70e84ed437d4178  CHANGELOG.md
2e3b54add8bdbc7db1316640ae9d529b135b8a9dfbc879dbf0319cccb10f3607  CONTRIBUTING.md
a758a378278728d4da8a46781d90188c524bfc16949b0a25209bd8f41941f611  Cargo.lock
a221dbd93d468c29d248ce6f3fa6483c78793a89e9043cb8ae20d42dc06fc303  Dockerfile
eab8ee1a3f8675fa2540ea12a2af3b5824889a66f60a20f3c79e18e8a5a307cb  Makefile
451109c37012682e61b009e7bb9ae0d737862085d3d71f6a82ac0523b2addefc  README.md
54a40c3c0dff8085637d7c91e3aecb0ea595559e5ef79bfb6a409624bc09278c  REPO_INFO.md
97facdf235c55a2767672201ab1066bd37b37bb7cfa8c39f2c671ea236617cec  SECURITY.md
d3751da9f3e3c68ca334edcba43fc2d5a802c2259c4ff20154971cf9be1cf666  apps/cli/Cargo.toml
a9d3426f801f89e35a34b32755fc0e88706674f80f422ea5a6437283e82f88a2  apps/engine/Cargo.toml
85aef8c55257e19f88ba7ec86a0c0820f7c550e0aa04a29b6785069149da0707  apps/engine/src/dns_privacy.rs
fbc8850b0652a7199a34309c47b8f296af245888aee66d37a720ddf2ef71b989  apps/engine/src/dns_resolver.rs
57f2916e5f31442c9ca36aa0d4dc153614cf9382eff4e0b249bf295150fc77cb  apps/engine/src/main.rs
7a7735c1f1e13cdccbb67b867394db6061e1c54f4e19ebed73b13fda9367fc34  apps/web/Cargo.toml
a6b442062fbc4602c0ab3206984cdd1d563b0a8e5b2d309a422a1a1917761a9e  crates/adapter-ad-logs/Cargo.toml
3b843b980fe447e8f5b07d217808b4e9a6f79589268c09b72e116bd31c447abe  crates/adapter-dhcp-logs/Cargo.toml
409551d4c713544340cb6a468a3080d10db644e545f23795f814e155e89d83bf  crates/adapter-radius/Cargo.toml
658a7356ad73373d2bbe8c0d6f1dd4b713975f2431c0f9e7d732623d0840630a  crates/agent-wire/Cargo.toml
0cc73eb442362f52a8aa031669d14c767d58c4e2f3df499486df1d2f60e3ac59  crates/agent/Cargo.toml
ff792b96fde8e4430fd30ff3cc113e13cbd54b2b3198d8ea2c25a8f2e3d5ae4e  crates/agent/build.rs
73ea0dc4bf45c92470143fad53dca94192596a741241e091c30f2005afd06761  crates/agent/build/version.rs
1f17c4454b3990549481112bd931acd24c9072f925966ccf833fc46e803c0cd6  crates/agent/src/main.rs
c1131b5fd7a3255bf5a3cb8e4303449abe36ebdeba9f9d1ceb5ebe69c0a0671e  crates/agent/tests/install_notice.rs
625c63e7317a9cde01f79e9a7e59116eca8f4ba41e2e13c4ef0a224065b12cd6  crates/agent/tests/windows_version.rs
173fd028ca98aa1f0ef3649f20b174dbfbfd283e727a987bdae2bad74e0398a8  crates/common/Cargo.toml
f9421e1e827dfd25e3b5ea983c90ac69f60050033243d53bdf9959176611a2cf  crates/ingest/Cargo.toml
8f2811291613d03850577d7f1b5d85a5a087f95605d99c6509dc3245cc401f2e  crates/utils/Cargo.toml
7b9f8e8a702df311e636f52ad1180345c8060dc4b1430d0400251104c87cf97f  deploy/systemd/trueid.env.example
4ee154e9618bbdbfea66c6aaabdbd3481704135a4136889bd68e826341e871c9  docker-compose.yml
e3825941131c81e6829f5b119b2fb08079bfc09c38365a2f33834704290ab56e  docs/CODE_SIGNING.md
ca9bbcfa84c20a8f67820af2d7af004d8fe92edde5a636a11bfe851e992b1af7  docs/DEPLOYMENT.md
ef2e3c1c515f2ecd2ad474a743527af3bdb4a57549fcc97cd011bd9edf9a74cb  docs/INTEGRATION_GUIDE.md
97002bf2a0c927f13ffcc11ef8cf18b95a7d09c71f10cb2cdc84cb90d71efe6e  docs/PRIVACY.md
ff2cd59f760f4f240a5cc44ce76893cf0d513612c6bc0f702b59884cbcfc7bf3  docs/WINDOWS_AGENT.md
33ae242a769c788481b81e110e7fdf5844d5df7cf4788823e862eec5cc7cde9a  docs/openapi.yaml
9cff519eeb52bba2d88dab83478008ccae060e225713fb469c7079c2a564ac7c  docs/releases/PROCEDURE.md
3c196e92ad8cff1dd6488167b5221ddb7ec84f79f23b121d0ac00966f7071362  docs/releases/template.md
2e652021c589650b8f45e5d6e7ec24adf96f03faf520ec694c44fddebab39630  docs/windows/MinGW-w64-runtime.txt
63263614cdd29f2f93cba85e992f041b31f9fc7b4033692f31269489a8a1b177  docs/windows/winpthreads.txt
cb385b6840d79b60bb3766a28e726eb845221a1615ccae21c5b169c57425b4bc  scripts/generate-secrets.sh
c6cab83cbbbecf9e10c1992eda5fc2d1f65531751bf6cf8c94c3be52c5de4c08  scripts/install.sh
47fc1134f65e4a0335b2492de8379c8b3b8344f5fb75b9d7cbbb8768dd26da4a  scripts/package-systemd.sh
8ab85b7dc23733cfffc806560e6b8c3903d2c092a4851709b424f2a503925cbf  scripts/release/checks.py
8700e6253796e4cb3890963bc2a2a3fa9c86451bb69bce344d14275f59fb9672  scripts/release/linux_notices.py
47a23159044f54c63c36280c6c5c26900f3533060f79d9d1313494e84d63b6b5  scripts/release/pin-gh.sh
932533147b7c61a6248d869e35ef923c8b246899210365cc70369fb235ab9e2e  scripts/release/platforms.py
cbaa37525cae16279d627e8ff7c882e8fe38f01b7b0c5dfc0b6a98ba094261cf  scripts/release/policy.py
f9775941fec1fc4ffe4672a1bf5d713f7d175b86041b40d29af3c77b0942a674  scripts/release/radius.LICENSE
1f913f3366b99e1aca606974b9dff78a2df4d1108ab73acb4e63cab904e60d7d  scripts/release/rehearse.py
0815cdb1c3198d4ffd634f958375a758e5a07a5aa005f78ff053034964cbfdd6  scripts/release/release.py
26aa7d2de9a1a8887b332589ef9c586889a995a4e2bdd9af93406f0f8943a956  scripts/release/reviews.py
b77f0581790dbe066a2d78cfde1b9ca9c0d84815a68160187c5c18d42287a3fd  scripts/release/signpath.xml
061c68a0842e51c759884a4be86972c2d4c4aa45d12fbb9ad2b85150f7d3eb31  scripts/release/sycope_package.py
8f9216f7c56572a9436b8ff02610dbee8545e2c2032bb8455a602e22f04e6b75  scripts/release/templates/Docker.mk
8a8aeabb89810e475848bb1f1e831827e36a1fefc0f39c50bebed0f939cc9bb2  scripts/release/templates/docker.md.in
ed36c4c32f0678d8e7951b3dbfe8985c652fb1b2f2a9472db38c7ce6e3986b9e  scripts/release/templates/systemd.md.in
321dd9cf9e4f38baf992405f5fea4872c999463aff3eacfa307f46452e37b2ce  scripts/release/test_gate.py
2ddf8aa56386c4a698afcd903b4783d496d6882fe99af1fa9e09374360493b96  scripts/release/test_platforms.py
aae3f09643fbfba6b736c51b2dc430dc0297d3324521bbcfb413b764533a6a9d  scripts/release/test_policy.py
eccc54294df389f2643cd087ace05dad21a25115dd3ece59ccb054a6add13d58  scripts/release/test_rehearsal.py
2338eedeab07f112640e77d966824814bfc7074eeee5a131e7d5bafd7be0cea3  scripts/release/test_release.py
c30e41fb7f200a00f10948fdb25c4b7d873a820351e832875d42840010f5fd8a  scripts/release/test_reverse_dns.py
1ba400c07d25ac135658fd8e5287aef5010a9e53e877865ae4566540ef48673c  scripts/release/test_reviews.py
2fc9d78ed243172f2c0a3eb959170b77552a2a4463d20f2aa2bf620f012f8411  scripts/release/test_sycope_package.py
1ddef7eda2fb45e2efd766e33c4f36a2ae770dfe97d9ed512cfada735005aa1f  scripts/release/test_windows_package.py
87df027d3decaa8fb3321b4358df337e648ea859a2e2db8a3ce5c1b935ea93e9  scripts/release/windows.py
4824b17f5455ac47fa89b70bcca6a6a21bec10caf91a020c48eb449824ee787a  scripts/release/windows_pe.py
bc559174f38ba64ebe8e396ca23d4dd9c3145917407361b113ab8953fb76cbcd  scripts/release/windows_sbom.py
50613744ee09349a5566b3f4d55d5526426ae93dd9bf014d25cdbe31dc8ec5a9  scripts/release/windows_schema.py
e29b614021644672b4d0a77789223d7f0b4fc833e463f0d4670c38693634b440  scripts/test_systemd_install.py
121ae2c0606102492a9326d75d2a26952a1a7ae6b6eb92ba87b0802bf27c9789  scripts/windows/agent_checks.ps1
0328e3ad522f06a8a01c4d2e3c8a5ba106c9cae8c4d933904b867257ae1626f1  scripts/windows/build_agent.ps1
1727bd1cb66dcd59ec03f786e92d575f60b9d2ac02b6a5726e0412062f495887  scripts/windows/check_contract.ps1
d4d76277494d92dd611277328cb8f12aa4f80ab7965eb57b4fb37b07f02f1765  scripts/windows/nasm_audit.rs
cb4b2848d19dbdb9cfb351716485fe1bb195745e1ceb41053cbbb4a0f5edd0e5  scripts/windows/test_agent.ps1
9fe0b3230184f459cefe8d6df387398f459d77b99fb4c6c23e503b4ae6013421  tests/Cargo.toml
```

Intended release inventory (names only)

```text
SHA256SUMS
trueid-0.8.2-agent-windows-x64-mingw.cdx.json
trueid-0.8.2-agent-windows-x64-mingw.receipt.json
trueid-0.8.2-agent-windows-x64-mingw.zip
trueid-0.8.2-agent-windows-x64-msvc.cdx.json
trueid-0.8.2-agent-windows-x64-msvc.receipt.json
trueid-0.8.2-agent-windows-x64-msvc.zip
trueid-0.8.2-docker-linux-amd64.tar.gz
trueid-0.8.2-docker-linux-arm64.tar.gz
trueid-0.8.2-sycope.zip
trueid-0.8.2-systemd-linux-amd64.tar.gz
trueid-0.8.2-systemd-linux-arm64.tar.gz
trueid-0.8.2-verification.json
```
<!-- END checked inputs -->
