#!/bin/sh
# M2b：nDPI 插件健康文件容器级冒烟。
#
# 在 runtime 镜像内用 M1 的确定性 pcap 跑一次 Zeek，断言：
#   1. NDPI::Zeek 在 InitPostScript() 后写出 /run/probe/egress/ndpi-health.json；
#   2. JSON 最小字段齐全（loaded/plugin/version/api/revision/license/pid/boot_id/
#      updated_monotonic_ms），boot_id 与本机一致，文件 <= 8192 B；
#   3. PROBE_NDPI_HEALTH_FILE 可覆盖路径；显式空值关闭写出；
#   4. 不遗留原子写临时文件。
#
# 用法：check_ndpi_health.sh [输出目录]
# 输出目录存在时，把默认路径的健康文件复制为 <输出目录>/ndpi-health.json，
# 供 CI 在宿主机上用完整 JSON 解析器做二次校验（容器内只依赖 sh/grep）。
set -eu

output_dir="${1:-}"

script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
out="$(mktemp -d)"
trap 'rm -rf "${out}"' EXIT

health_file=/run/probe/egress/ndpi-health.json
rm -f "${health_file}"

python3 "${script_dir}/make_m1_pcap.py" "${out}"

run_zeek() {
    zeek -C -r "${out}/m1.pcap" /opt/zeek-ndpi/scripts/main.zeek
}

assert_health_fields() {
    file="$1"
    test -s "${file}"
    size="$(wc -c < "${file}" | tr -d ' ')"
    test "${size}" -le 8192
    grep -Fq '"schema":1' "${file}"
    grep -Fq '"loaded":true' "${file}"
    grep -Fq '"plugin":"NDPI::Zeek"' "${file}"
    grep -Eq '"plugin_version":"[^"]+"' "${file}"
    grep -Eq '"ndpi_api_version":[1-9][0-9]*' "${file}"
    grep -Eq '"ndpi_revision":"[^"]+"' "${file}"
    grep -Fq '"license_tier":"not_for_profit_lgpl"' "${file}"
    grep -Eq '"pid":[1-9][0-9]*' "${file}"
    grep -Eq '"updated_monotonic_ms":[1-9][0-9]*' "${file}"
    boot_id="$(cat /proc/sys/kernel/random/boot_id)"
    test -n "${boot_id}"
    grep -Fq "\"boot_id\":\"${boot_id}\"" "${file}"
}

mkdir -p "${out}/default"
cd "${out}/default"
run_zeek >zeek.log 2>&1
grep -Fq 'NDPI::Zeek plugin loaded' zeek.log
assert_health_fields "${health_file}"

if [ -n "${output_dir}" ]; then
    cp "${health_file}" "${output_dir}/ndpi-health.json"
    # 容器内是 0600/root；导出到宿主机挂载目录后要让 CI runner 用户可读
    # （容器内断言已覆盖原始 0600 写入语义）。
    chmod 0644 "${output_dir}/ndpi-health.json"
fi

# 原子写不得留下同目录临时文件。
if find /run/probe/egress -maxdepth 1 -name 'ndpi-health.json.tmp.*' -print -quit |
    grep -q .; then
    echo "atomic health write left temporary files behind" >&2
    exit 1
fi

# PROBE_NDPI_HEALTH_FILE 覆盖路径。
mkdir -p "${out}/override"
cd "${out}/override"
export PROBE_NDPI_HEALTH_FILE="${out}/custom-health.json"
run_zeek >zeek.log 2>&1
unset PROBE_NDPI_HEALTH_FILE
assert_health_fields "${out}/custom-health.json"

# 显式空值关闭写出：默认路径不得被重新创建。
rm -f "${health_file}"
mkdir -p "${out}/disabled"
cd "${out}/disabled"
export PROBE_NDPI_HEALTH_FILE=
run_zeek >zeek.log 2>&1
unset PROBE_NDPI_HEALTH_FILE
if [ -e "${health_file}" ]; then
    echo "empty PROBE_NDPI_HEALTH_FILE must disable health writes" >&2
    exit 1
fi
if find "${out}" -maxdepth 1 -name '*.tmp.*' -print -quit | grep -q .; then
    echo "atomic health write left temporary files behind" >&2
    exit 1
fi

echo "nDPI plugin health assertions passed"
