"""Owner-signed release policy. Read-only preparation; no private key or signing API in CI."""

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.release import release as r, reviews

OWNER = 202495824
NAMESPACE = "trueid.release-policy.v1"
LIFETIME = 4 * 60 * 60
DISPATCH_WINDOW = 600
ENVS = ("trueid-stage", "trueid-publish")
TAGS = "rulesets?targets=tag&includes_parents=true"
_ACTOR_TYPES = {"Integration", "OrganizationAdmin", "RepositoryRole", "Team"}
_HTTP_DATE = re.compile(
    r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), (0[1-9]|[12][0-9]|3[01]) "
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"([0-9]{4}) ([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9]) GMT"
)
_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}
# upper GitHub second and the monotonic instant it was sampled. Never a wall clock.
_BASIS = None


def now():
    """Upper bound of GitHub time on the basis last sampled by prepare() or authorize().

    HTTP Date is only precise to a second and is older than the byte we just read by the
    transport time. Callers, including later release checks and writes, must use this
    value. Tests may replace the function; production must not consult the local wall clock.
    """
    r.require(_BASIS is not None, "GitHub time source missing")
    upper, sampled = _BASIS
    later = time.monotonic() - sampled
    r.require(type(later) in (int, float) and math.isfinite(later) and later >= 0,
              "GitHub time source went backwards")
    return upper + math.ceil(later)


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def stamp(rule):
    # Exclude permission-dependent fields and links, never the rule version or parameters.
    fields = ("id", "source_type", "source", "target", "enforcement", "rules", "conditions", "updated_at")
    result = {k: rule[k] for k in fields}
    r.require(isinstance(result["updated_at"], str) and result["updated_at"].endswith("Z"), "ruleset version")
    dt.datetime.fromisoformat(result["updated_at"])
    return result


def _principals_digest(actors):
    """Canonical digest of the exact creation-bypass principals the owner inspected."""
    r.require(isinstance(actors, list) and 1 <= len(actors) <= 20, "inspect the authorized tag creators")
    rows, seen = [], set()
    for actor in actors:
        r.require(isinstance(actor, dict), "tag creator")
        keys = set(actor)
        r.require(keys == {"actor_id", "actor_type", "bypass_mode"} or keys == {"actor_id", "actor_type"},
                  "tag creator")
        actor_id = actor["actor_id"]
        r.require(type(actor_id) is int and actor_id > 0, "tag creator")
        r.require(actor["actor_type"] in _ACTOR_TYPES, "tag creator")
        mode = actor.get("bypass_mode", "always")
        r.require(mode == "always", "tag creator must have an auditable tag-compatible mode")
        row = {"actor_id": actor_id, "actor_type": actor["actor_type"], "bypass_mode": mode}
        identity = (row["actor_type"], row["actor_id"], row["bypass_mode"])
        r.require(identity not in seen, "duplicate tag creator")
        seen.add(identity)
        rows.append(row)
    rows.sort(key=lambda row: (row["actor_type"], row["actor_id"], row["bypass_mode"]))
    return hashlib.sha256(canonical(rows)).hexdigest()


def _main_detail(rid):
    detail = r.api(f"rulesets/{rid}")
    r.require(isinstance(detail, dict) and reviews._id(detail.get("id")) == rid, "branch policy ID")
    r.require(isinstance(detail.get("rules"), list) and all(
        isinstance(row, dict) and isinstance(row.get("type"), str) for row in detail["rules"]
    ), "mandatory main review or status checks unavailable")
    return detail


def _main_reviews(branch_rules, *, collecting):
    """Bind every effective PR rule to one exact, mandatory repository rule."""
    details = {}
    error = "mandatory main review or no-bypass evidence unavailable"
    for item in branch_rules:
        r.require(isinstance(item, dict) and isinstance(item.get("type"), str), error)
        if item["type"] != "pull_request":
            continue
        rid = reviews._id(item.get("ruleset_id"))
        r.require(str(rid) not in details, error)
        detail = _main_detail(rid)
        _no_bypass(detail, collecting)
        params = item.get("parameters")
        r.require(isinstance(params, dict), error)
        count = params.get("required_approving_review_count")
        matches = [row.get("parameters") for row in detail["rules"] if row["type"] == "pull_request"]
        r.require(
            item.get("ruleset_source_type") == detail.get("source_type") == "Repository"
            and item.get("ruleset_source") == detail.get("source") == r.REPO
            and detail.get("target") == "branch" and detail.get("enforcement") == "active"
            and type(count) is int and count > 0 and params.get("dismiss_stale_reviews_on_push") is True
            and len(matches) == 1 and canonical(matches[0]) == canonical(params),
            error,
        )
        details[str(rid)] = detail
    r.require(details, "no active mandatory PR rule on main")
    return details


def _main_controls(branch_rules, *, collecting):
    """Build both signed projections from a single detail read per ruleset."""
    details = _main_reviews(branch_rules, collecting=collecting)
    branch = {key: stamp(detail) for key, detail in details.items()}

    def detail_for(rid):
        key = str(rid)
        if key not in details:
            detail = _main_detail(rid)
            r.require(not any(row["type"] == "pull_request" for row in detail["rules"]),
                      "mandatory main review missing from effective rules")
            details[key] = detail
        return details[key]

    status = []
    for item in branch_rules:
        if not isinstance(item, dict) or item.get("type") != "required_status_checks":
            continue
        rid = reviews._id(item.get("ruleset_id"))
        detail = detail_for(rid)
        r.require(
            item.get("ruleset_source_type") == detail.get("source_type") == "Repository"
            and item.get("ruleset_source") == detail.get("source") == r.REPO
            and detail.get("target") == "branch" and detail.get("enforcement") == "active",
            "status checks ruleset",
        )
        _no_bypass(detail, collecting)
        params = item.get("parameters")
        r.require(isinstance(params, dict) and params, "redacted status checks")
        checks = params.get("required_status_checks")
        r.require(isinstance(checks, list) and checks, "redacted status checks")
        contexts = []
        for check in checks:
            context = check.get("context") if isinstance(check, dict) else None
            r.require(isinstance(context, str) and context and context.strip() == context, "redacted status checks")
            contexts.append(context)
        r.require(len(contexts) == len(set(contexts)), "status checks drift")
        matches = [
            row.get("parameters") for row in detail.get("rules", [])
            if isinstance(row, dict) and row.get("type") == "required_status_checks"
        ]
        r.require([canonical(match) for match in matches].count(canonical(params)) == 1, "status checks drift")
        updated = detail.get("updated_at")
        r.require(isinstance(updated, str) and updated.endswith("Z"), "ruleset version")
        dt.datetime.fromisoformat(updated)
        status.append(dict(
            ruleset_id=rid, updated_at=updated, source_type="Repository", source=r.REPO, parameters=params,
        ))
    grouped = {}
    for entry in status:
        grouped.setdefault(entry["ruleset_id"], []).append(entry["parameters"])
    for key, detail in details.items():
        if detail.get("target") != "branch":
            continue
        expected = [
            row.get("parameters") for row in detail.get("rules", [])
            if isinstance(row, dict) and row.get("type") == "required_status_checks"
        ]
        got = grouped.get(int(key), [])
        r.require(sorted(map(canonical, got)) == sorted(map(canonical, expected)), "redacted status checks")
    r.require(status, "missing required status checks on main")
    status.sort(key=lambda entry: (entry["ruleset_id"], canonical(entry["parameters"])))
    return branch, status, details


def _main_projection(branch, status):
    return canonical(dict(branch=branch, main_required_status_checks=status))


def _controls(collecting, creators_sha256):
    branch, status, _ = _main_controls(r.pages("rules/branches/main"), collecting=collecting)
    tags, creation_digest = {}, None
    for info in r.pages(TAGS):
        if info["target"] != "tag" or info["enforcement"] != "active":
            continue
        rid = reviews._id(info["id"])
        rule = r.api(f"rulesets/{rid}")
        r.require(rule["source_type"] == "Repository" and rule["source"] == r.REPO
                  and rule["id"] == rid and rule["target"] == "tag" and rule["enforcement"] == "active",
                  "foreign tag ruleset")
        kinds = sorted(v["type"] for v in rule["rules"])
        if kinds not in (["creation"], ["deletion", "update"]):
            continue
        refs = rule["conditions"]["ref_name"]
        if "refs/tags/v*" not in refs["include"] or refs["exclude"]:
            continue
        key = kinds[0]
        r.require(key not in tags, "ambiguous tag policy")
        if key == "deletion":
            _no_bypass(rule, collecting)
        else:
            # Creation principals are measured. A missing list is redaction, not an empty allow-list.
            if "bypass_actors" not in rule:
                r.require(not collecting and isinstance(creators_sha256, str)
                          and re.fullmatch(r"[0-9a-f]{64}", creators_sha256) is not None,
                          "redacted tag creators")
                digest = creators_sha256
            else:
                digest = _principals_digest(rule["bypass_actors"])
                r.require(collecting or digest == creators_sha256, "contradictory tag creators")
            creation_digest = digest
        tags[key] = stamp(rule)
    r.require(set(tags) == {"creation", "deletion"} and tags["creation"]["id"] != tags["deletion"]["id"],
              "separate creation and immutable release tag rules required")
    r.require(creation_digest is not None, "inspect the authorized tag creators")
    return branch, tags, creation_digest, status


def _no_bypass(rule, collecting):
    # Only the owner's collection requires unredacted fields. Missing fields on a CI read
    # are covered exclusively by a valid signature over the same versioned controls.
    r.require(rule.get("bypass_actors") == [] or (not collecting and "bypass_actors" not in rule),
              "unverified policy bypass")


def _load_controls(path):
    """Strict owner-inspected environment file. Never synthesized from the API."""
    file = Path(path)
    r.require(file.is_file() and not file.is_symlink(), "environment controls")
    with file.open("rb") as stream:
        raw = stream.read(2049)
    r.require(0 < len(raw) <= 2048 and raw.endswith(b"\n") and b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf"),
              "environment controls")

    def reject_constant(_name):
        raise ValueError("environment controls")

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=r.unique, parse_constant=reject_constant)
    except (UnicodeError, ValueError, json.JSONDecodeError):
        raise ValueError("environment controls") from None
    r.require(isinstance(data, dict) and set(data) == set(ENVS), "environment controls must name both environments")
    parsed = {}
    for name in ENVS:
        row = data[name]
        r.require(isinstance(row, dict) and set(row) == {"id", "updated_at", "can_admins_bypass"},
                  "environment controls")
        r.require(type(row["id"]) is int and row["id"] > 0, "environment controls")
        r.require(isinstance(row["updated_at"], str) and row["updated_at"].endswith("Z"), "environment controls")
        dt.datetime.fromisoformat(row["updated_at"])
        r.require(row["can_admins_bypass"] is False, "administrator bypass must be false")
        parsed[name] = {"id": row["id"], "updated_at": row["updated_at"], "can_admins_bypass": False}
    r.require(parsed[ENVS[0]]["id"] != parsed[ENVS[1]]["id"], "environment controls")
    return parsed


def _deployment_policy(name):
    rows = r.pages(f"environments/{name}/deployment-branch-policies", key="branch_policies")
    r.require(len(rows) == 1, "deployment branch policy")
    row = rows[0]
    r.require(isinstance(row, dict) and {"id", "name", "type"} <= set(row) <= {"id", "name", "type", "node_id"},
              "deployment branch policy")
    if "node_id" in row:
        r.require(isinstance(row["node_id"], str) and 1 <= len(row["node_id"]) <= 128, "deployment branch policy")
    r.require(row["type"] == "tag" and row["name"] == "v*", "deployment branch policy tag")
    return {"id": reviews._id(row["id"]), "name": "v*", "type": "tag"}


def _environment(name, roster, *, collecting, attested):
    env = r.api("environments/" + name)
    r.require(isinstance(env, dict) and env.get("name") == name and reviews._id(env.get("id")),
              "environment drift or bypass")
    updated = env.get("updated_at")
    r.require(isinstance(updated, str) and updated.endswith("Z"), "environment drift or bypass")
    dt.datetime.fromisoformat(updated)
    # Missing can_admins_bypass is redaction, not a measurement of false. null and true never pass.
    if "can_admins_bypass" in env:
        r.require(env["can_admins_bypass"] is False, "administrator bypass")
    summary = env.get("deployment_branch_policy")
    r.require(isinstance(summary, dict), "null deployment branch policy")
    r.require(summary.get("protected_branches") is False and summary.get("custom_branch_policies") is True,
              "environment deployment branch policy")
    deployment = _deployment_policy(name)
    rules = [x for x in env["protection_rules"] if x["type"] == "required_reviewers"]
    r.require(len(rules) == 1 and rules[0].get("prevent_self_review") is True, "missing protected environment")
    people = rules[0]["reviewers"]
    ids = sorted(reviews._id(x["reviewer"]["id"]) for x in people if x["type"] == "User")
    r.require(ids and len(set(ids)) == len(people) and set(ids) <= roster, "environment reviewers")
    if collecting:
        row = attested[name]
        r.require(row["id"] == env["id"] and row["updated_at"] == updated and row["can_admins_bypass"] is False,
                  "environment controls do not match the live environment")
    # The signed false is the owner attestation, not the API value (which CI may redact).
    approved = dict(
        id=env["id"], updated_at=updated, reviewers=ids, prevent_self_review=True,
        deployment_branch_policy=deployment,
        administrator_bypass={"source": "owner_attestation", "can_admins_bypass": False},
    )
    return env, approved


def statement(s, issued, key_id, *, collecting, exclude_run=None, controls=None, manual=False, creators_sha256=None):
    """Recreate the same canonical public projection for local review and every CI decision."""
    if collecting:
        r.require(manual is True, "manual reviewer eligibility and MFA confirmation required")
        attested = _load_controls(controls)
    else:
        r.require(controls is None and manual is False, "environment controls are owner-only")
        attested = None
    roster = reviews.roster()
    r.require(OWNER not in roster, "owner cannot be an independent reviewer")
    branch, tags, creation_digest, status = _controls(collecting, creators_sha256)
    envs, approved = [], {}
    for name in ENVS:
        env, approved[name] = _environment(name, roster, collecting=collecting, attested=attested)
        envs.append(env)
    r.require(envs[0]["id"] != envs[1]["id"], "same approval environment")
    r.require(
        approved[ENVS[0]]["deployment_branch_policy"]["id"] != approved[ENVS[1]]["deployment_branch_policy"]["id"],
        "deployment branch policy",
    )
    runs = r.pages("actions/runs?head_sha=" + s["commit"], "workflow_runs")
    ids = sorted(reviews._id(x["id"]) for x in runs if x["path"] == r.WORKFLOW)
    if exclude_run is not None:
        r.require(exclude_run in ids, "current release not visible")
        ids.remove(exclude_run)
    tag = r.git("rev-parse", "--verify", s["ref"])
    document = dict(
        namespace=NAMESPACE, repo=r.REPO, repo_id=r.REPO_ID, owner=OWNER, mode="unsigned", key_id=key_id,
        issued=issued, expires=issued + LIFETIME, ref=s["ref"], tag_object=tag, commit=s["commit"],
        tree=s["tree"], workflow=r.WORKFLOW, previous_release_runs=ids, reviewers=sorted(roster),
        branch=branch, tags=tags, environments=approved, main_required_status_checks=status,
        creation_principals_sha256=creation_digest, no_review_or_immutability_bypass=True,
        manual_assertions={"reviewer_eligibility_and_mfa_verified": True},
    )
    return canonical(document), branch, envs


def _key(key_id):
    # A repository writer must not be able to replace the trust anchor through Actions variables.
    user = "users/" + r.REPO.split("/")[0]
    who = r.cli("api", user)
    r.require(who["type"] == "User" and who["id"] == OWNER, "owner identity changed")
    keys = r.cli("api", user + "/ssh_signing_keys?per_page=100")
    matches = [k["key"] for k in keys if k["id"] == key_id]
    r.require(len(matches) == 1 and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+=*(?: [^\r\n]*)?", matches[0]),
              "no registered owner signing key")
    return " ".join(matches[0].split()[:2])


def _verify(data, signature, key_id):
    key = _key(key_id)
    with tempfile.TemporaryDirectory() as tmp:
        allowed, sig = Path(tmp) / "allowed", Path(tmp) / "signature"
        allowed.write_text("owner " + key + "\n", encoding="ascii")
        sig.write_bytes(signature)
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", "owner", "-n", NAMESPACE, "-s", str(sig)],
            input=data, capture_output=True, timeout=r.read_timeout(15),
        )
        r.require(result.returncode == 0, "owner policy signature rejected")


def _http_date(value):
    match = _HTTP_DATE.fullmatch(value)
    r.require(match, "GitHub Date header")
    weekday, day, month, year, hour, minute, second = match.groups()
    try:
        parsed = dt.datetime(
            int(year), _MONTHS[month], int(day), int(hour), int(minute), int(second), tzinfo=dt.timezone.utc,
        )
    except ValueError:
        raise ValueError("GitHub Date header") from None
    r.require(_WEEKDAYS[parsed.weekday()] == weekday, "GitHub Date header")
    return int(parsed.timestamp())


def _github_time_source():
    """Sample GitHub's clock from the Date header of the authenticated repository GET.

    Return the original server second for issuance. Apply transport and rounding only
    to the upper bound used for expiry, never to the start of the dispatch window.
    """
    global _BASIS
    _BASIS = None
    started = time.monotonic()
    raw = r.cli("api", "--include", "-H", "Cache-Control: no-cache", "repos/" + r.REPO, json_output=False)
    received = time.monotonic()
    elapsed = received - started
    r.require(type(elapsed) in (int, float) and math.isfinite(elapsed) and 0 <= elapsed <= 30,
              "GitHub Date freshness")
    r.require(isinstance(raw, (bytes, bytearray)) and len(raw) <= 1_000_000, "GitHub time source")
    head, separator, body = bytes(raw).replace(b"\r\n", b"\n").partition(b"\n\n")
    r.require(separator, "GitHub time source")
    lines = head.split(b"\n")
    r.require(re.fullmatch(rb"HTTP/\d(?:\.\d)? 200(?: [A-Za-z0-9 -]+)?", lines[0]), "GitHub time source")
    dates, request_ids = [], []
    for line in lines[1:]:
        r.require(line and b":" in line and not line[:1].isspace(), "GitHub time source")
        name, value = line.split(b":", 1)
        r.require(re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name), "GitHub time source")
        lowered = name.lower()
        r.require(lowered != b"age", "GitHub Date freshness")
        if lowered == b"date":
            dates.append(value.strip())
        elif lowered == b"x-github-request-id":
            request_ids.append(value.strip())
    r.require(len(dates) == 1 and len(request_ids) == 1 and request_ids[0], "GitHub Date freshness")
    r.require(re.fullmatch(rb"[A-Za-z0-9_.:-]{1,128}", request_ids[0]), "GitHub time source")
    try:
        unix = _http_date(dates[0].decode("ascii"))
    except UnicodeError:
        raise ValueError("GitHub Date header") from None
    try:
        repo = r.loads(body)
    except (UnicodeError, ValueError, json.JSONDecodeError):
        raise ValueError("GitHub time source") from None
    r.require(
        isinstance(repo, dict) and repo.get("id") == r.REPO_ID and repo.get("full_name") == r.REPO
        and isinstance(repo.get("owner"), dict) and repo["owner"].get("id") == OWNER
        and repo.get("visibility") == "public",
        "GitHub time source",
    )
    upper = unix + math.ceil(elapsed) + 1
    _BASIS = (upper, received)
    return unix


def pack(data, signature):
    record = r.loads(data.decode("ascii"))
    r.require(canonical(record) == data and record["namespace"] == NAMESPACE, "noncanonical policy")
    digest = record["creation_principals_sha256"]
    r.require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "creation principals")
    return f"{record['issued']}.{record['key_id']}.{digest}." + base64.b64encode(signature).decode("ascii")


def _proof(raw):
    match = re.fullmatch(
        r"([1-9][0-9]{9})\.([1-9][0-9]{0,18})\.([0-9a-f]{64})\.([A-Za-z0-9+/]{1,2048}={0,2})",
        raw or "",
    )
    r.require(match, "missing or invalid owner policy")
    return int(match[1]), int(match[2]), match[3], base64.b64decode(match[4], validate=True)


def authorize(s, run):
    _github_time_source()
    r.require(run["head_sha"] == s["commit"] and run["id"] == int(s["run"])
              and s["ref"] == "refs/tags/" + run["head_branch"], "current release identity")
    issued, key_id, digest, signature = _proof(os.environ.get("TRUEID_POLICY", ""))
    expires = issued + LIFETIME
    current = now()
    r.require(issued <= current < expires and run["actor"]["id"] == OWNER
              and run["actor"]["type"] == "User" and isinstance(run.get("created_at"), str)
              and run["created_at"].endswith("Z"), "policy actor or time")
    created = dt.datetime.fromisoformat(run["created_at"]).timestamp()
    r.require(issued <= created <= min(issued + DISPATCH_WINDOW, current), "policy dispatch window")
    data, _, envs = statement(
        s, issued, key_id, collecting=False, exclude_run=run["id"], creators_sha256=digest,
    )
    _verify(data, signature, key_id)
    record = r.loads(data)
    signed = _main_projection(record["branch"], record["main_required_status_checks"])
    r.require(issued <= now() < expires, "expired policy")
    return signed, envs, expires


def prepare(key_id, controls=None, *, manual=False):
    r.require(manual is True, "manual reviewer eligibility and MFA confirmation required")
    r.require(controls is not None, "environment controls")
    issued = _github_time_source()
    r.require(r.cli("api", "user")["id"] == OWNER, "owner login required")
    _key(key_id)
    version = r.versions(release=True)
    r.require(version == reviews.CYCLE and not r.git("status", "--porcelain", "--untracked-files=all"),
              "clean release checkout required")
    s = dict(ref="refs/tags/v" + version, commit=r.git("rev-parse", "HEAD"), tree=r.git("rev-parse", "HEAD^{tree}"))
    r.tag_identity(s, r.api)
    r.require(r.api("git/ref/heads/main")["object"]["sha"] == s["commit"], "wrong main")
    details = _main_reviews(r.pages("rules/branches/main"), collecting=True)
    initial = canonical({key: stamp(detail) for key, detail in details.items()})
    document, branch, _ = statement(s, issued, key_id, collecting=True, controls=controls, manual=True)
    r.require(initial == canonical(branch), "mandatory main review changed during preparation")
    r.require(issued <= now() < issued + DISPATCH_WINDOW, "policy preparation exceeded dispatch window")
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("prepare")
    collect.add_argument("--key-id", type=int, required=True)
    collect.add_argument("--confirm-manual-controls", action="store_true", required=True)
    collect.add_argument("--environment-controls", type=Path, required=True)
    package = commands.add_parser("pack")
    package.add_argument("document", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        sys.stdout.buffer.write(prepare(reviews._id(args.key_id), args.environment_controls, manual=True))
    else:
        data = args.document.read_bytes()
        sig = Path(str(args.document) + ".sig").read_bytes()
        proof = pack(data, sig)
        _verify(data, sig, r.loads(data)["key_id"])
        print(proof)


if __name__ == "__main__":
    main()
