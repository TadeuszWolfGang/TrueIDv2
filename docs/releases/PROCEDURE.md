# Coordinated release procedure

[Code signing policy](../CODE_SIGNING.md) · [Privacy policy](../PRIVACY.md) · [Release text](template.md)

There is one publisher, [coordinated-release](../../.github/workflows/release.yml).
It accepts only explicitly unsigned builds. A signature error cannot select this mode.
This procedure does not grant authorization. Keep a single human operator for a release
and freeze edits to the release, tag and main while it is under review.

## Rehearse without publishing

Use Python 3.11 or newer from the project root. No GitHub token, network or signing
credentials are necessary for the rehearsal. Use the same reviewed changes on all systems.

```sh
make release-rehearsal RELEASE_PYTHON=python3.12
python3.12 -IB scripts/release/release.py inventory
make lint
make test
make test-integration
make check-supervisors test-supervisors
cargo audit
cargo deny --locked check all
actionlint .github/workflows/windows-agent-smoke.yml .github/workflows/release.yml .github/workflows/release-validation.yml
```

Run the supervisor lifecycle tests on Linux. For a version change update the workspace
members, local lock entries, OpenAPI version, changelog, evidence directory and coordinated
notes together. Keep the toolchain at the exact version in `rust-toolchain.toml`.
Use `python3.12 -IB scripts/release/rehearse.py --update "$PREVIOUS_TAG"` to regenerate
the marked input list in the new evidence page after reviewing the diff. Replace
`--update` with `--check` to verify it. This compares the working files to the previous
release commit. Review untracked scope separately. It deliberately omits the dossier
itself and unrelated untracked files. Once released, check the snapshot at the
reviewed revision. Append later observations without rewriting historical evidence.

The offline rehearsal uses simulated GitHub services, PE fixtures, controlled dependency
archives and synthetic Windows reports. It exercises packaging, extraction, sealing,
artifact identity, the aggregate inventory, draft creation, publication and observation
without executing a remote operation. A passing rehearsal grants no promotion rights.
The validation workflow builds both candidates on fresh GitHub-hosted Windows machines.
The v0.8.1 workflow produced a candidate-only receipt. Validation receipts are
never release inputs. The [service verifier](../../scripts/windows/verify_trueid_agent.ps1)
inspects an installed service. Its optional restart changes operational state.

## Candidate checks and historical evidence

[Validation](../../.github/workflows/release-validation.yml) runs on every PR to main and
push to main. It adds four required main-push jobs, with read-only contents access.
The job names are `release-contracts`, `package-linux-amd64`, `package-linux-arm64`
and `package-sycope`. The two Linux jobs check Docker and systemd for their native
architecture. The Sycope job installs locked wheels from its extracted ZIP offline.
The jobs have no production environment or upload step. PR tests use the synthetic
merge checkout. Record its tree and the PR head separately. A new push to main
must establish its own successful checks for the exact resulting commit.
Do not require the path-filtered devcontainer build on every change.

The rehearsal checks the v0.8.2 snapshot against the pinned v0.8.1 commit while
the workspace version is 0.8.2. Include new inputs in the reviewed scope before
regeneration. A release-only change to the changelog also requires regeneration.
The dispatch gate requires the first version heading to be unique for the target
and dated YYYY-MM-DD in UTC, no later than today. Ordinary tests allow Unreleased.
For a later development version the offline tests continue without comparing new
work to the frozen v0.8.2 page. Review a new baseline, snapshot mapping, reviewer
roster and release-range policy for that cycle before promotion.

## Review and recovery rules

For v0.8.2, start at v0.8.1 peeled to
`a7126bb7d68a1e8c2a3561e4671e4551e98be664`. Require full history.
Each first-parent integration must be a two-parent merge of one same-repository
PR into main. The approved head must include the preceding main tip. Both its
tree and the merge tree must agree exactly. Resolve conflicts on the PR branch,
then obtain fresh review. Direct pushes, squash, rebase-only integration,
unattributed contributions and incomplete PR history stop this release.

Before review, the owner must establish and freeze the exhaustive set of
eligible independent human reviewers for this cycle. Verify authority, MFA,
identities, aliases, contributor conflicts, protection history and eligibility
at review time. Record the roster in the repository variable
`TRUEID_V082_REVIEWER_IDS` as comma-separated positive numeric GitHub IDs.
This is a proposed owner prerequisite. No credentials or example roster are
provided. The gate excludes the author and commit participants. Comments have
no vote. A trusted change request requires that reviewer's later valid approval
on the final head before merge. Outside objections remain visible for triage.
Never clear real feedback or override repository enforcement. AI review cannot vote.

The release token must see the active main PR rule, required count, stale-review
dismissal and an explicitly empty bypass list. A protected flag alone is insufficient.
GitHub can [omit bypass actors](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset).
Missing proof blocks dispatch progression even after a manual settings review.
Do not add an administrative token. If necessary, obtain separate approval for
a verifiable policy evidence source. Independently confirm environment and
tag restrictions, no bypasses, emergency recovery and availability of reviewers.

The check gate compares the full run inventory, workflow definitions, first-attempt
jobs, their issuing app and suite, all check runs and separate CodeQL evidence.
It reads `filter=all` to retain the full result history. Legacy commit statuses
use anonymous public reads bound to repository and SHA. Access denial or rate
limits stop the gate. The 120-second observation budget includes read time and
bounded backoff. A result arriving after the deadline cannot authorize promotion.
A lost page, denied read, failure or unknown promotion state stops the run.
A prior first-attempt release refusal can be reconciled only at dispatch or
gate, before any producer executed, with no artifacts, conflicting release or
unexplained checks. Examine prior attempts and the tag independently. Even a
clean refusal requires fresh owner authorization for a new run.

For each Linux archive inspect the application notices and target features,
native code and retained system copyright files. Compare them with locked
sources and compiler output. Review redistribution and source obligations
before publishing. Retain the notices on installation. For Sycope compare
the ZIP digest to both SHA256SUMS and the verification record's platforms map.
Only Windows has the four proposed attestation subjects.

## Operator gates

1. Recheck the public repository, active release, tags, changes and effective access.
   Stop on an allocated version, an unknown draft or a changed release line.
   Require owner confirmation for each commit, push, PR operation, merge, settings
   change, tag operation, workflow dispatch, draft and publication separately.
   A branch push can run matching push checks. PR creation and updates can run
   pull request workflows. Merging triggers main checks including Windows build,
   security, SDK, Sycope and integration jobs. Check billing and the live trigger
   filters before any push. The proposed publisher has no push or tag trigger.
   Recheck all workflows before creating a tag, including inherited rules.
2. Before enabling releases, apply and independently verify the [protection proposal](../CODE_SIGNING.md#repository-controls-proposed-for-owner-approval).
   No bypass or force updates. Restrict changes to workflows, the packaging and
   attestation scripts and all tags matching `v*`. Restrict dispatch and writes to
   trusted maintainers. Require an independent authorized reviewer for the final
   PR head, successful exact-commit checks and a protected main. Limit the two
   environments `trueid-stage` and `trueid-publish` to release tags, with human
   named user reviewers, no administrator bypass and self-review disabled. Test recovery and reviewer
   availability first. Verify environment read access for the workflow token and
   all other permissions in the workflow. Missing permission stops the run.
   No one should approve an unreviewed deployment or create an environment by dispatch.
3. For each new PR, confirm both named Windows checks including `windows-agent-mingw`
   before adding it to the required set. Confirm exact names and issuing app of
   all other gates listed in `release.py`. Inspect the merge result including any
   conflict resolution. Record the full reviewed main SHA and tree independently.
   Verify the merged PR, latest main push jobs, all separate checks and security
   results including unresolved or dismissed alerts. The workflow rejects missing
   results, open code scanning alerts and incomplete evidence. No rerun or
   force-push to erase a failure. Resolve the cause and review the fix first.
4. Only with tag authorization, create an immutable annotated `vX.Y.Z` on that exact
   commit. Verify the peeled tag, workflow revision and tree independently.
   With separate dispatch authorization select **coordinated-release**, choose
   that protected **tag** as the workflow ref and set mode to **unsigned**.
   Never dispatch from main with a text tag input. Check the actual run is on
   that tag. Monitor every job. The first attempt alone is eligible. A different
   attempt, expired wrapper, missing check, old main SHA or identity mismatch
   must stop promotion. The workflow uses 7-day immutable artifact retention,
   rejects artifacts over 6 days old and reserves at least 15 minutes of validity.
5. The two Windows producers use fresh isolated target directories. Each tests,
   compiles the release executable once, verifies metadata and `NotSigned`,
   runs the exact bytes, packages once, inspects the archive, tests extraction
   and service registration without starting collection, then seals its receipt.
   A `.receipt.pending` is usable only with explicit producer flag `--pending`.
   Retain each host, toolchain, NASM trace, graph, import list, test result and
   target from the receipt, inventory and logs. Inspect any unfamiliar runtime.
   Observe actual module loads on a clean PATH. Delay-loaded or unused paths
   are not exhaustively proven by smoke tests.
6. Only the two proof jobs receive OIDC and attestation write rights. Inspect
   all four independent subjects and their signed run identities. The project is
   personally owned. Organization storage records are disabled. Attestations stay
   enabled. Linux amd64 and arm64 each supply Docker and systemd exports from
   the same build inputs. The Sycope producer uses locked Python wheels. Reconcile
   all seven archives, two receipts, two SBOMs and one verification JSON.
   `SHA256SUMS` covers these 12 files exactly, sorted by name, and excludes itself.
   Before approval, check the two PE-bound inventories independently in an
   isolated Python 3.12 environment with jsonschema 4.25.1 and referencing.
   Set SCHEMAS to a local copy of the three [CycloneDX 1.6 schemas](https://github.com/CycloneDX/specification/tree/1.6/schema)
   pinned in [windows_schema.py](../../scripts/release/windows_schema.py).
   Run `python3.12 -IB scripts/release/windows_schema.py --schemas "$SCHEMAS" --sbom "$ASSETS"/*.cdx.json`.
   This manual check complements automated semantic validation.
   The verification JSON includes the seven upstream wrapper IDs and hashes,
   platform hashes and four bundles. The final transport ID and hash come from
   the assembly job output. Record them separately to avoid hashing recursively.
7. Only with specific draft approval, authorize the staging environment for
   this run. The job checks the [actual review history](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run) for a separate, named human decision. Check the proposed release text, release ID, tag, reviewed commit,
   all 13 filenames, byte lengths, asset IDs, state and GitHub asset digests.
   Confirm that the draft and the reviewed assembly agree. The publisher never
   executes packaged code, reconstructs the ZIP or accepts a replacement upload.
   Only with new authorization for that draft ID and exactly those assets approve
   the publication environment. Re-read all controls. The final job checks the
   complete draft again, including its set of IDs, immediately before publication.
   GitHub has no atomic draft-wide compare-and-publish. Enforce the single-writer
   freeze until observation completes.
8. Check the anonymous public release metadata, the public tag, rendered links,
   policy pages, run and attestation access. Record asset IDs, sizes and digests.
   Compare the asset digest to the **distribution** ZIP, not the Actions transport.
   Check the executable subject separately. Only with specific permission download
   public binaries for a fresh byte comparison. Record those downloads separately.
   Append results, including the public verification record, to the same dossier
   in a later documentation-only change. Never move a tag.

If approvals lapse, the API fails or a draft is partial, stop. Record the run,
attempt, object IDs and latest verified hashes. Never blindly repeat a mutation.
Investigate stale state with read-only requests. Do not delete, overwrite, retag
or auto-resume. A new approved run requires an available version and a new review
of any changed inputs. For a released mismatch, pause downloads and rollout through
the incident process, notify the owner privately, preserve evidence and prepare a
new reviewed patch version. Restore compatible backed-up data and known-good
software as documented in the [deployment guide](../DEPLOYMENT.md).

## Verify both downloads

### Independent read-only recovery

Publication ends the original workflow. Observation runs separately and cannot
change that workflow's conclusion. Before approving publication, preserve the
stage record outside the draft. It contains run ID, commit, tree, release ID,
asset-ID digest and SHA-256 of SHA256SUMS. Check each value against the reviewed
assembly and draft. For the ID digest, sort the (filename, numeric asset ID)
pairs and SHA-256 the UTF-8 bytes of Python's default `json.dumps` representation.
Do not reconstruct these expectations from the public response.

The consumer requires the complete successful attempt 1, every producer,
both proof jobs and their four attestation steps, the stage and publish
operations, exact reviewed source, annotated tag and local bytes from the
independently verified assembly. It checks metadata and proofs without
downloading public binaries. A timeout means UNVERIFIED. Repeat only the
read-only verification command with the same trusted inputs. Never repeat a
write, rerun the producer or touch a draft to recover an observation.
A failed or ambiguous publication, mismatched digest, absent staging record,
unavailable original job evidence or failed proof requires investigation.
Older callers must supply all three new staging arguments.


Use [GitHub CLI verification](https://cli.github.com/manual/gh_attestation_verify)
with the pinned CLI in [pin-gh.sh](../../scripts/release/pin-gh.sh). Its installer
is for hosted Linux x64. On other platforms verify the same CLI version from its
official release. Get the commit, tag and workflow run independently from the PR,
protected tag and Actions UI. Start with that reviewed source and separately obtained
authorized files in a clean directory. Do not derive expected identity from the
unverified download. Keep a separate destination for each extracted executable.

```sh
set -eu
: "$TAG" "$RELEASE_COMMIT" "$RUN_ID" "$ASSETS" "$RELEASE_ID" "$ASSET_IDS_SHA256" "$SUMS_SHA256"
repo=TadeuszWolfGang/TrueIDv2
workflow=$repo/.github/workflows/release.yml
test "$(git rev-parse "$TAG^{commit}")" = "$RELEASE_COMMIT"
test "$(git rev-parse HEAD)" = "$RELEASE_COMMIT"
test -z "$(git status --porcelain --untracked-files=all)"
test "$(gh version | head -1 | cut -d' ' -f3)" = 2.107.0
gh run view "$RUN_ID" --repo "$repo" --attempt 1 --json headSha,event,jobs,conclusion,url
python3.12 -IB scripts/release/release.py verify --directory "$ASSETS" \
    --tag "$TAG" --commit "$RELEASE_COMMIT" --run-id "$RUN_ID" \
    --release-id "$RELEASE_ID" --asset-ids-sha256 "$ASSET_IDS_SHA256" --sums-sha256 "$SUMS_SHA256"
for variant in msvc mingw; do
  name="trueid-${TAG#v}-agent-windows-x64-$variant"
  output="$ASSETS-extracted-$variant"
  python3.12 -IB scripts/release/windows.py verify --directory "$ASSETS" \
      --variant "$variant" --extract "$output"
  for subject in "$ASSETS/$name.zip" "$output/net-identity-agent.exe"; do
    gh attestation verify "$subject" --repo "$repo" --signer-workflow "$workflow" \
      --source-ref "refs/tags/$TAG" --source-digest "$RELEASE_COMMIT" \
      --signer-digest "$RELEASE_COMMIT" --deny-self-hosted-runners \
      --predicate-type https://slsa.dev/provenance/v1 --format json
  done
done
```

For all four results require a single expected SHA-256 subject, repository,
workflow, hosted runner, signed configuration and signer digest, source ref
and source commit. The certificate `runInvocationURI` and signed SLSA
`invocationId` must both equal
`https://github.com/TadeuszWolfGang/TrueIDv2/actions/runs/<RUN_ID>/attempts/1`.
Match the run and its jobs with GitHub. The automated verifier also checks the
supplied bundles, the Git tree, the workflow trigger and the live release context.
Missing verifier output is a stop condition.

PowerShell 7 on a clean Windows x64 test host, after identity and archive checks,
using values recorded independently from the verified release. Repeat for each variant.

```powershell
$ErrorActionPreference = 'Stop'
foreach ($name in 'VerifiedZip','ExpectedZipSHA','VerifiedExe','ExpectedExeSHA','ReviewedVersion') {
    if (-not (Get-Item "Env:$name").Value) { throw "Missing $name" }
}
if ((Get-FileHash $env:VerifiedZip -Algorithm SHA256).Hash -ine $env:ExpectedZipSHA) { throw 'ZIP' }
if ((Get-FileHash $env:VerifiedExe -Algorithm SHA256).Hash -ine $env:ExpectedExeSHA) { throw 'EXE' }
$pe = (Get-Item -LiteralPath $env:VerifiedExe).VersionInfo
if ($pe.ProductName -cne 'TrueID' -or $pe.OriginalFilename -cne 'net-identity-agent.exe' -or
    $pe.FileVersion -cne "$env:ReviewedVersion.0" -or $pe.ProductVersion -cne "$env:ReviewedVersion.0") {
    throw 'PE version'
}
if ((Get-AuthenticodeSignature -LiteralPath $env:VerifiedExe).Status -ne 'NotSigned') { throw 'Signature' }
```

Use `scripts/windows/test_agent.ps1` for synthetic testing. Its registration test
requires an explicitly disposable Windows host with no existing `TrueIDAgent`.
Never run it against an installed service. The process result
`STOP_REQUESTED_SETTLED_SENTINEL` confirms a settled handle after a stop request.
It does not prove a graceful exit or identify the cause. `NATURAL_ZERO` is
recorded separately. Keep AD, DHCP, real credentials and real destinations out of tests.

## Future signing boundary, disabled

Read the [trusted build instructions](https://docs.signpath.io/trusted-build-systems/github)
and the [artifact configuration reference](https://docs.signpath.io/artifact-configuration/reference)
again before any onboarding. Confirm eligibility, responsibilities, MFA, App access
limited to this repository, approved workflow and pipeline policies with the Foundation.
Configure a distinct, reviewed signed mode only after explicit authorization.
Everything leading to a request must run on GitHub-hosted machines. No PR promotion.

* Keep one exact `net-identity-agent.exe` inside the ordinary Actions ZIP transport
  for each variant. Proposed unique names use `sign-input-<variant>-<run>-<attempt>`.
  Use an empty directory and compare its only member with the measured unsigned
  hash, PE metadata and `NotSigned` state. Reject any other member or nested path.
  Feed only the immutable `artifact-id` output from that upload to `github-artifact-id`.
  The user download ZIP, DLLs and runtimes stay outside signing.
* Review [signpath.xml](../../scripts/release/signpath.xml) against the current service.
  The local XML check enforces structure and exact attributes. Require version
  `X.Y.Z.0` from the verified tag `vX.Y.Z`, three canonical decimal integers from
  0 through 65535. No suffixes or arbitrary parameter values. Confirm the
  service and server-side version policy independently.
* Re-review the official `SignPath/github-action-submit-signing-request` v2 revision
  `c92b958760219087e01f8d67a1669ed57afe2627` and its provenance before selecting
  an immutable pin. The observed revision did not have a verified GitHub signature.
  Configure organization, project, signing-policy and artifact-configuration IDs
  plus a least-privilege submission credential only in a protected signing context.
  Require manual human approval of **each** request and a bounded wait, such as
  20 minutes within a 30-minute job. Denial, timeout, wrong input, missing
  credentials or any error stops that signed release. Never fall back to unsigned.
* Record request ID and before/after hashes. Require exactly one corresponding
  returned EXE, unchanged PE identity, authorized payload correspondence
  (including comparing Authenticode image digests), the agreed publisher, trusted
  code-signing certificate chain, valid timestamp, revocation checks and successful
  `signtool verify /pa /all /v` plus `Get-AuthenticodeSignature` status `Valid`.
  Review the certificate details against independently approved identities.
  Re-run all smoke and extraction checks on the returned bytes, then package
  and attest those exact bytes. Update the policy and attribution only when true.
