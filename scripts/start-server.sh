#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/dev-env.sh"

# 云凭证密文依赖 ARGUS_ENCRYPT_KEY。本地 lab 若未显式导出相关环境，则加载 runtime/lab/server.env。
# 要求 env 文件里含空格的值（尤其 ARGUS_DB_DSN）必须加引号，否则 source 会截断。
if [[ -z "${ARGUS_ENCRYPT_KEY:-}" || -z "${ARGUS_DB_DSN:-}" ]]; then
    _argus_env_file="${ARGUS_ENV_FILE:-${ARGUS_ROOT_DIR}/runtime/lab/server.env}"
    if [[ -f "${_argus_env_file}" ]]; then
        echo "[argus-dev] loading env file: ${_argus_env_file}"
        set -a
        # shellcheck disable=SC1090
        source "${_argus_env_file}"
        set +a
    fi
    unset _argus_env_file
fi


server_bin="$(argus_require_binary argus-server server)"

server_args=(--dev)
if [[ -n "${ARGUS_DB_DSN:-}" ]]; then
    server_args+=(--db "${ARGUS_DB_DSN}")
fi
if [[ -n "${ARGUS_AMQP_URL:-}" ]]; then
    server_args+=(--amqp "${ARGUS_AMQP_URL}")
fi
if [[ -n "${ARGUS_AGENT_PSK:-}" ]]; then
    server_args+=(--agent-psk "${ARGUS_AGENT_PSK}")
fi
if [[ -n "${ARGUS_SERVER_EXTRA_ARGS:-}" ]]; then
    # shellcheck disable=SC2206
    extra_args=(${ARGUS_SERVER_EXTRA_ARGS})
    # bash 4.4 之前，set -u 会把空数组视为未绑定变量；
    # ARGUS_SERVER_EXTRA_ARGS 只含空白时 extra_args 会是空数组。
    server_args+=(${extra_args[@]+"${extra_args[@]}"})
fi

argus_start_process server "${server_bin}" "${server_args[@]}"

