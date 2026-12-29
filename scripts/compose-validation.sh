# Shared by the two local validators. Call validation_init from a set -euo
# pipefail shell. Never use the caller's Compose project, env file or ports.
validation_init() {
    local kind="$1" report_root="$2" ids
    cd "$ROOT_DIR"
    ids="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(12), secrets.token_hex(16))')"
    read -r project_id TRUEID_RUN_ID <<< "$ids"
    [[ "$project_id" =~ ^[0-9a-f]{24}$ && "$TRUEID_RUN_ID" =~ ^[0-9a-f]{32}$ ]] || return 1
    PROJECT="trueid-${kind}-${project_id}"
    REPORT_DIR="${ROOT_DIR}/${report_root}/${PROJECT}"
    mkdir -p "${ROOT_DIR}/${report_root}"
    mkdir -m 700 "$REPORT_DIR"
    printf 'Validation project: %s\nReports: %s\n' "$PROJECT" "$REPORT_DIR"

    read -r -a compose_cmd <<< "${DOCKER_COMPOSE_CMD:-docker compose}"
    unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_ENV_FILES COMPOSE_PROFILES COMPOSE_COMPATIBILITY
    unset WEB_PORT RADIUS_PORT AD_SYSLOG_PORT DHCP_SYSLOG_PORT VPN_SYSLOG_PORT
    unset TLS_CA_CERT TLS_SERVER_CERT TLS_SERVER_KEY TLS_CERT_DIR WEB_TLS_CERT WEB_TLS_KEY
    unset WEB_TLS_DIR WEB_TLS_HOST TRUEID_CA_CERT WEB_BIND_IP WEB_HTTPS_PORT PROXY_HTTP_PORT
    unset AGENT_BIND_IP AD_TLS_PORT DHCP_TLS_PORT TRUEID_HOST ACME_EMAIL
    TRUEID_RUN_PORT="${3:-0}"
    if ! [[ "$TRUEID_RUN_PORT" =~ ^(0|[1-9][0-9]{0,4})$ ]] || (( TRUEID_RUN_PORT > 65535 )); then
        echo "Invalid validation web port" >&2
        return 1
    fi
    export TRUEID_RUN_ID TRUEID_RUN_PORT
    VALIDATION_STARTED=false
    VALIDATION_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${PROJECT}.XXXXXXXX")"
    trap validation_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
}

validation_compose() {
    "${compose_cmd[@]}" --env-file /dev/null --project-directory "$ROOT_DIR" \
        -p "$PROJECT" -f "$ROOT_DIR/docker-compose.yml" \
        -f "$ROOT_DIR/docker-compose.validation.yml" "$@"
}

# Refuse even a partially created stack if the expected volume already exists.
validation_up() {
    local volumes bound
    volumes="$(docker volume ls --format '{{.Name}}')" || return 1
    if grep -Fxq "${PROJECT}_trueid-data" <<< "$volumes"; then
        echo "Volume already exists for $PROJECT, refusing to start" >&2
        return 1
    fi
    VALIDATION_STARTED=true
    validation_compose up -d --wait --wait-timeout 120 "$@" || return 1
    validation_compose ps --all --format json engine web |
        "$PYTHON_BIN" -I scripts/check_readiness.py || return 1
    bound="$(validation_compose port web 3000)" || return 1
    if ! [[ "$bound" =~ ^127\.0\.0\.1:[1-9][0-9]{0,4}$ ]]; then
        echo "Missing isolated loopback binding for $PROJECT" >&2
        return 1
    fi
    BASE_URL="http://$bound"
    export BASE_URL
    echo "$BASE_URL" > "$REPORT_DIR/web-url.txt"
}

# Delete only objects of this project bearing our independent per-run label.
# Do not use 'down -v': it can remove a volume by name without checking ownership.
validation_remove() {
    local kind="$1" refs ref owner format filter
    filter="label=com.docker.compose.project=$PROJECT"
    format='{{index .Labels "io.trueid.validation-run"}}'
    case "$kind" in
        container)
            refs="$(docker container ls -aq --no-trunc --filter "$filter")" || return 1
            format='{{index .Config.Labels "io.trueid.validation-run"}}' ;;
        network|volume)
            refs="$(docker "$kind" ls -q --filter "$filter")" || return 1 ;;
        image)
            # Remove exact project tags, never the ID of a shared image.
            refs="$(docker image ls --format '{{.Repository}}:{{.Tag}}' \
                --filter "reference=${PROJECT}-*:latest")" || return 1
            format='{{index .Config.Labels "io.trueid.validation-run"}}' ;;
        *) return 1 ;;
    esac
    while IFS= read -r ref; do
        [ -n "$ref" ] || continue
        owner="$(docker "$kind" inspect --format "$format" "$ref")" || return 1
        if [ -z "$TRUEID_RUN_ID" ] || [ "$owner" != "$TRUEID_RUN_ID" ]; then
            echo "Refusing to remove unowned $kind $ref" >&2
            return 1
        fi
        if [ "$kind" = container ]; then
            docker container rm -f "$ref" || return 1
        else
            docker "$kind" rm "$ref" || return 1
        fi
    done <<< "$refs"
}

validation_exit() {
    local status=$? kind
    trap - EXIT
    trap '' INT TERM HUP
    rm -rf -- "$VALIDATION_TMP" || status=1
    if [ "$VALIDATION_STARTED" = true ]; then
        if [ "$KEEP_STACK" = true ]; then
            echo "Kept project $PROJECT (${BASE_URL:-startup incomplete})"
        else
            for kind in container network volume image; do
                if ! validation_remove "$kind" >> "$REPORT_DIR/cleanup.log" 2>&1; then
                    echo "Incomplete cleanup of $PROJECT. See $REPORT_DIR/cleanup.log" >&2
                    exit 1
                fi
            done
        fi
    fi
    exit "$status"
}
