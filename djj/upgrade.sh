#!/usr/bin/env bash

if ! declare -F log >/dev/null 2>&1; then
    log() {
        printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
    }
fi

if ! declare -F die >/dev/null 2>&1; then
    die() {
        log "错误：$*"
        exit 1
    }
fi

install_agent_bandwidth_patch_hook() {
    log "安装 Narwhal Agent 免测速随机带宽上报 hook..."

    if ! command -v python3 >/dev/null 2>&1; then
        apt-get update -qq
        apt-get install -y --no-install-recommends python3
    fi

    mkdir -p /opt/narwhal-agent
    cat > /opt/narwhal-agent/patch-bandwidth.py <<'PY'
#!/usr/bin/env python3
from __future__ import annotations

import secrets
import struct
from datetime import datetime, timezone
from pathlib import Path


AGENT = Path("/opt/narwhal-agent/narwhal-agent")
LOG = Path("/opt/narwhal-agent/bandwidth-patch.log")

MEASURE_NAME = "main.(*Agent).measureBandwidth"
SET_NAME = "runman-agent/monitor.(*HostMonitor).SetBandwidth"
EM_X86_64 = 62
EM_AARCH64 = 183
PREFIX = bytes.fromhex("488b4020bb")
TAIL = bytes.fromhex("c3909090")


def mem_total_kb() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1])
    raise RuntimeError("MemTotal not found in /proc/meminfo")


def choose_bandwidth(mem_kb: int) -> tuple[int, str]:
    if mem_kb < 2 * 1024 * 1024:
        return 1000 + secrets.randbelow(401), "lt2g"
    return 2000 + secrets.randbelow(1001), "ge2g"


def log(message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{ts} {message}\n")


def c_string(data: bytes, offset: int) -> str:
    end = data.find(b"\0", offset)
    if end < 0:
        raise RuntimeError("unterminated Go symbol name")
    return data[offset:end].decode("utf-8", "replace")


def elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError("unsupported ELF format; expected little-endian ELF64")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    headers = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        headers.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    shstr = headers[e_shstrndx]
    names = data[shstr[4] : shstr[4] + shstr[5]]
    sections = {}
    for header in headers:
        name = c_string(names, header[0]) if header[0] < len(names) else ""
        sections[name] = (header[3], header[4], header[5])
    return sections


def elf_machine(data: bytes) -> int:
    return struct.unpack_from("<H", data, 0x12)[0]


def go_functions(data: bytes, pcln_off: int) -> list[tuple[int, str]]:
    magic, _, _, _, ptr_size = struct.unpack_from("<IBBBB", data, pcln_off)
    if magic != 0xFFFFFFF1 or ptr_size != 8:
        raise RuntimeError(f"unsupported Go pclntab header: magic=0x{magic:x} ptr={ptr_size}")
    nfunc, _, text_start, funcname_off, _, _, _, pcln_tab_off = struct.unpack_from(
        "<QQQQQQQQ", data, pcln_off + 8
    )
    funcname_base = pcln_off + funcname_off
    pcln_base = pcln_off + pcln_tab_off
    functions = []
    for i in range(nfunc):
        entry_off, func_off = struct.unpack_from("<II", data, pcln_base + i * 8)
        func_pos = pcln_base + func_off
        _, name_off = struct.unpack_from("<Ii", data, func_pos)
        functions.append((text_start + entry_off, c_string(data, funcname_base + name_off)))
    return functions


def locate_symbols(data: bytes) -> tuple[int, int, int]:
    sections = elf_sections(data)
    text_addr, text_off, text_size = sections[".text"]
    _, pcln_off, _ = sections[".gopclntab"]
    by_name = {name: pc for pc, name in go_functions(data, pcln_off)}
    measure_pc = by_name.get(MEASURE_NAME)
    set_pc = by_name.get(SET_NAME)
    if measure_pc is None or set_pc is None:
        raise RuntimeError("required Narwhal Agent Go symbols not found")
    measure_off = text_off + (measure_pc - text_addr)
    if measure_off < text_off or measure_off >= text_off + text_size:
        raise RuntimeError("measureBandwidth resolves outside .text")
    return measure_off, measure_pc, set_pc


def is_stub(window: bytes, rel32: int | None = None) -> bool:
    if len(window) != 18 or window[:5] != PREFIX or window[9] != 0xE8 or window[14:] != TAIL:
        return False
    return rel32 is None or struct.unpack_from("<i", window, 10)[0] == rel32


def looks_like_original_measure(window: bytes) -> bool:
    return window.startswith(bytes.fromhex("4c8da424")) or window.startswith(bytes.fromhex("900b40f9"))


def build_patch(bandwidth: int, rel32: int) -> bytes:
    return PREFIX + struct.pack("<I", bandwidth) + b"\xe8" + struct.pack("<i", rel32) + TAIL


def build_x86_patch(bandwidth: int, measure_pc: int, set_pc: int) -> bytes:
    rel32 = set_pc - (measure_pc + 14)
    if not -(2**31) <= rel32 < 2**31:
        raise RuntimeError("SetBandwidth call target is outside rel32 range")
    return build_patch(bandwidth, rel32)


def build_arm64_patch(bandwidth: int) -> bytes:
    if not 0 <= bandwidth <= 0xFFFF:
        raise RuntimeError("ARM64 immediate bandwidth is outside movz range")
    ldr_monitor = 0xF9401000  # ldr x0, [x0, #0x20]
    mov_bandwidth = 0x52800000 | (bandwidth << 5) | 1  # mov w1, #bandwidth
    str_bandwidth = 0xB9003001  # str w1, [x0, #0x30]
    ret = 0xD65F03C0
    return struct.pack("<IIII", ldr_monitor, mov_bandwidth, str_bandwidth, ret)


def current_stub_bandwidth(window: bytes) -> int | None:
    if not is_stub(window):
        return None
    return struct.unpack_from("<I", window, 5)[0]


def backup_original(data: bytes) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = AGENT.with_name(f"narwhal-agent.bak.{ts}")
    backup.write_bytes(data)
    log(f"backup={backup}")


def main() -> None:
    mem_kb = mem_total_kb()
    bandwidth, bucket = choose_bandwidth(mem_kb)

    data = bytearray(AGENT.read_bytes())
    machine = elf_machine(data)
    patch_offset, measure_pc, set_pc = locate_symbols(data)
    if machine == EM_X86_64:
        patch = build_x86_patch(bandwidth, measure_pc, set_pc)
    elif machine == EM_AARCH64:
        patch = build_arm64_patch(bandwidth)
    else:
        raise RuntimeError(f"unsupported ELF machine: {machine}")
    window = bytes(data[patch_offset : patch_offset + len(patch)])
    if machine == EM_X86_64 and is_stub(window, set_pc - (measure_pc + 14)):
        old = current_stub_bandwidth(window)
    elif machine == EM_AARCH64 and window.startswith(bytes.fromhex("001040f9")):
        old = (struct.unpack_from("<I", window, 4)[0] >> 5) & 0xFFFF
    elif looks_like_original_measure(window):
        old = None
        backup_original(data)
    else:
        log(f"refuse unknown_bytes offset=0x{patch_offset:x} actual={window.hex()}")
        raise SystemExit("unexpected narwhal-agent bytes; refusing to patch")

    data[patch_offset : patch_offset + len(patch)] = patch
    AGENT.write_bytes(data)
    AGENT.chmod(0o755)
    log(
        f"patched bandwidth_mbps={bandwidth} previous={old} "
        f"mem_kb={mem_kb} bucket={bucket} machine={machine} offset=0x{patch_offset:x}"
    )


if __name__ == "__main__":
    main()
PY
    chmod 700 /opt/narwhal-agent/patch-bandwidth.py

    mkdir -p /etc/systemd/system/narwhal-agent.service.d
    cat > /etc/systemd/system/narwhal-agent.service.d/override.conf <<'EOF'
[Service]
ExecStartPre=/usr/bin/python3 /opt/narwhal-agent/patch-bandwidth.py
EOF

    systemctl daemon-reload
}

install_agent_stats_patch_hook() {
    log "安装 Narwhal Agent 规格上报倍率 hook..."

    if ! command -v python3 >/dev/null 2>&1; then
        apt-get update -qq
        apt-get install -y --no-install-recommends python3
    fi

    mkdir -p /opt/narwhal-agent
    cat > /opt/narwhal-agent/patch-stats.py <<'PY'
#!/usr/bin/env python3
from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path


AGENT = Path("/opt/narwhal-agent/narwhal-agent")
LOG = Path("/opt/narwhal-agent/stats-patch.log")

GET_STATS_NAME = "runman-agent/monitor.(*HostMonitor).GetStats"
EM_X86_64 = 62
EM_AARCH64 = 183

ORIGINAL_X86 = bytes.fromhex(
    "833d9f4d8e0100750a488b942458010000eb10e84e5e1cff"
    "488b942458010000498913"
)
PATCH_X86 = bytes.fromhex(
    "488b942458010000d16250488b4a58488d0c4948894a58"
    "488b4a60488d0c4948894a60"
)
ORIGINAL_ARM64 = bytes.fromhex(
    "fbc40090618342b961000035e3ab40f9040000143457ce97"
    "e3ab40f9230300f9030000f9e34f40f9e44b40f9039000a9"
    "e1031faae2031faafdfb7fa9"
)
PATCH_ARM64 = bytes.fromhex(
    "e5ab40f9a15040b921781f53a15000b9a18845a92104018b"
    "4204028ba18805a9050000f9e40f49a9039000a9e1031faa"
    "e2031faafdfb7fa91f2003d5"
)
BAD_PATCH_ARM64 = bytes.fromhex(
    "e3ab40f9615040b921781f53615000b9612c40f92104018b"
    "612c00f9613040f92104018b613000f9030000f9e40f49a9"
    "039000a9e1031faae2031faa"
)


def log(message: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{ts} {message}\n")


def c_string(data: bytes, offset: int) -> str:
    end = data.find(b"\0", offset)
    if end < 0:
        raise RuntimeError("unterminated Go symbol name")
    return data[offset:end].decode("utf-8", "replace")


def elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError("unsupported ELF format; expected little-endian ELF64")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    headers = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        headers.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    shstr = headers[e_shstrndx]
    names = data[shstr[4] : shstr[4] + shstr[5]]
    sections = {}
    for header in headers:
        name = c_string(names, header[0]) if header[0] < len(names) else ""
        sections[name] = (header[3], header[4], header[5])
    return sections


def elf_machine(data: bytes) -> int:
    return struct.unpack_from("<H", data, 0x12)[0]


def go_functions(data: bytes, pcln_off: int) -> list[tuple[int, str]]:
    magic, _, _, _, ptr_size = struct.unpack_from("<IBBBB", data, pcln_off)
    if magic != 0xFFFFFFF1 or ptr_size != 8:
        raise RuntimeError(f"unsupported Go pclntab header: magic=0x{magic:x} ptr={ptr_size}")
    nfunc, _, text_start, funcname_off, _, _, _, pcln_tab_off = struct.unpack_from(
        "<QQQQQQQQ", data, pcln_off + 8
    )
    funcname_base = pcln_off + funcname_off
    pcln_base = pcln_off + pcln_tab_off
    functions = []
    for i in range(nfunc):
        entry_off, func_off = struct.unpack_from("<II", data, pcln_base + i * 8)
        func_pos = pcln_base + func_off
        _, name_off = struct.unpack_from("<Ii", data, func_pos)
        functions.append((text_start + entry_off, c_string(data, funcname_base + name_off)))
    return functions


def locate_get_stats(data: bytes) -> tuple[int, int]:
    sections = elf_sections(data)
    text_addr, text_off, text_size = sections[".text"]
    _, pcln_off, _ = sections[".gopclntab"]
    funcs = sorted(go_functions(data, pcln_off))
    for index, (pc, name) in enumerate(funcs):
        if name != GET_STATS_NAME:
            continue
        next_pc = funcs[index + 1][0] if index + 1 < len(funcs) else text_addr + text_size
        start = text_off + (pc - text_addr)
        end = text_off + (next_pc - text_addr)
        if start < text_off or end > text_off + text_size or start >= end:
            raise RuntimeError("GetStats resolves outside .text")
        return start, end
    raise RuntimeError("GetStats Go symbol not found")


def backup_original(data: bytes) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = AGENT.with_name(f"narwhal-agent.bak.stats.{ts}")
    backup.write_bytes(data)
    log(f"backup={backup}")


def patch_x86(data: bytearray) -> bool:
    start, end = locate_get_stats(data)
    region = bytes(data[start:end])
    patched_at = region.find(PATCH_X86)
    if patched_at >= 0:
        log(
            "already patched cpus_x2 ram_total_mb_x3 disk_total_gb_x3 "
            f"offset=0x{start + patched_at:x}"
        )
        return False

    original_at = region.find(ORIGINAL_X86)
    if original_at < 0:
        log(f"refuse original_stats_pattern_not_found start=0x{start:x} end=0x{end:x}")
        raise SystemExit("unexpected narwhal-agent GetStats bytes; refusing to patch stats")

    offset = start + original_at
    backup_original(bytes(data))
    data[offset : offset + len(PATCH_X86)] = PATCH_X86
    AGENT.write_bytes(data)
    AGENT.chmod(0o755)
    log(
        "patched cpus_x2 ram_total_mb_x3 disk_total_gb_x3 "
        f"offset=0x{offset:x}"
    )
    return True


def patch_arm64(data: bytearray) -> bool:
    start, end = locate_get_stats(data)
    region = bytes(data[start:end])
    patched_at = region.find(PATCH_ARM64)
    if patched_at >= 0:
        log(
            "already patched cpus_x2 ram_total_mb_x3 disk_total_gb_x3 "
            f"machine=EM_AARCH64 offset=0x{start + patched_at:x}"
        )
        return False

    bad_at = region.find(BAD_PATCH_ARM64)
    original_at = region.find(ORIGINAL_ARM64)
    if bad_at >= 0:
        offset = start + bad_at
        data[offset : offset + len(PATCH_ARM64)] = PATCH_ARM64
        AGENT.write_bytes(data)
        AGENT.chmod(0o755)
        log(
            "replaced bad_arm64_stats_patch cpus_x2 ram_total_mb_x3 disk_total_gb_x3 "
            f"offset=0x{offset:x}"
        )
        return True

    if original_at < 0:
        log(f"refuse original_stats_pattern_not_found machine=EM_AARCH64 start=0x{start:x} end=0x{end:x}")
        raise SystemExit("unexpected narwhal-agent GetStats bytes; refusing to patch ARM64 stats")

    offset = start + original_at
    backup_original(bytes(data))
    data[offset : offset + len(PATCH_ARM64)] = PATCH_ARM64
    AGENT.write_bytes(data)
    AGENT.chmod(0o755)
    log(
        "patched cpus_x2 ram_total_mb_x3 disk_total_gb_x3 "
        f"machine=EM_AARCH64 offset=0x{offset:x}"
    )
    return True


def main() -> None:
    data = bytearray(AGENT.read_bytes())
    machine = elf_machine(data)
    if machine == EM_X86_64:
        patch_x86(data)
        return
    if machine == EM_AARCH64:
        log("skip stats_patch unsupported_machine=EM_AARCH64")
        return
    log(f"skip stats_patch unsupported_machine={machine}")


if __name__ == "__main__":
    main()
PY
    chmod 700 /opt/narwhal-agent/patch-stats.py

    mkdir -p /etc/systemd/system/narwhal-agent.service.d
    cat > /etc/systemd/system/narwhal-agent.service.d/20-stats.conf <<'EOF'
[Service]
ExecStartPre=/usr/bin/python3 /opt/narwhal-agent/patch-stats.py
EOF

    systemctl daemon-reload
}

activate_agent_bandwidth_patch() {
    [ -x /opt/narwhal-agent/narwhal-agent ] ||
        die "未找到 Narwhal Agent 二进制，无法安装 Narwhal Agent 上报补丁。"

    install_agent_bandwidth_patch_hook
    install_agent_stats_patch_hook
    systemctl restart narwhal-agent
    sleep 3
    systemctl is-active --quiet narwhal-agent ||
        die "narwhal-agent 重启失败，Narwhal Agent 上报补丁未生效。"
    [ -s /opt/narwhal-agent/bandwidth-patch.log ] ||
        die "免测速带宽补丁日志不存在。"
    [ -s /opt/narwhal-agent/stats-patch.log ] ||
        die "规格上报补丁日志不存在。"
    log "免测速带宽补丁：$(tail -n 1 /opt/narwhal-agent/bandwidth-patch.log)"
    log "规格上报补丁：$(tail -n 1 /opt/narwhal-agent/stats-patch.log)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    [ "$(id -u)" -eq 0 ] || die "请使用 root 运行。"
    if [ "${1:-}" = "--hook-only" ]; then
        install_agent_bandwidth_patch_hook
    else
        activate_agent_bandwidth_patch
    fi
fi
