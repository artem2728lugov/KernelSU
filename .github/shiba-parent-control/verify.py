#!/usr/bin/env python3
"""Verify the static shiba parent control init_boot packaging.

This script is intentionally specific to the one-off control image for
Pixel 8 shiba, build BP4A.260205.001/14624666, KernelSU parent
098be426479dcb58261375eea31f44457af74586.  It does not build or flash
anything and it does not claim that the image was booted on a device.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
import os
import stat
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PAGE_SIZE = 4096
BOOT_HEADER_SIZE = 1584
BOOT_HEADER_VERSION = 4

FACTORY_BOOT_SHA256 = "36fcd54122933ec82727f5f7a59cf4bf0b34d0146e53c0f02449c6001cbc996b"
FACTORY_BOOT_KERNEL_SHA256 = "2be4a595a21371800d989059ae2bb2085ca8df45d44fa86f0d9ab79629ca2ceb"
FACTORY_INIT_BOOT_SHA256 = "3a2906ef0339ee400c6cada0c9431f478acc66950457a83775e27d39c651be9f"
PARENT_LKM_SHA256 = "5626a6c4b617b5d759d845af1736d1731e8db99dbf1f235314687179e635e242"
PARENT_KSUINIT_SHA256 = "dc9379368be1c79517e79100239282dd631af190fb870fb4d7671fc228f481d8"
PARENT_KSUD_SHA256 = "7f064f07472690ff22e6a2eaad349d66d0673f4b5dc1ca34f34ea70ccbd6bf2a"
PARENT_KSUD_VERSION = "ksud 3.3.1-49-g098be426"
PARENT_COMMIT = "098be426479dcb58261375eea31f44457af74586"
PR_COMMIT_EXCLUDED = "64833c005eca6a8dc3d73ec2d37d84c37e0d9ad2"
FACTORY_URL = (
    "https://dl.google.com/dl/android/aosp/"
    "shiba-bp4a.260205.001-factory-35b8480d.zip"
)
FACTORY_ZIP_SHA256 = "35b8480d70480bbef52e99837f18beb539a8894807d1b02696f206d035c70282"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def align(value: int, alignment: int = PAGE_SIZE) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_boot_image(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < PAGE_SIZE:
        raise ValueError(f"{path}: too small for a boot image")
    magic, kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from(
        "<8sIIII", data, 0
    )
    if magic != b"ANDROID!":
        raise ValueError(f"{path}: bad boot image magic {magic!r}")
    header_version, = struct.unpack_from("<I", data, 40)
    if header_version != BOOT_HEADER_VERSION:
        raise ValueError(f"{path}: header version {header_version}, expected 4")
    if header_size != BOOT_HEADER_SIZE:
        raise ValueError(f"{path}: header size {header_size}, expected 1584")

    kernel_offset = PAGE_SIZE
    ramdisk_offset = kernel_offset + align(kernel_size)
    if ramdisk_offset + ramdisk_size > len(data):
        raise ValueError(f"{path}: ramdisk extends past the image")
    kernel = data[kernel_offset : kernel_offset + kernel_size]
    ramdisk = data[ramdisk_offset : ramdisk_offset + ramdisk_size]

    footer = data[-64:]
    avb_footer = None
    if footer[:4] == b"AVBf":
        # AVB structures use big-endian fields.
        version_major, version_minor = struct.unpack_from(">II", footer, 4)
        image_size, vbmeta_offset, vbmeta_size = struct.unpack_from(">QQQ", footer, 12)
        blob = b""
        if 0 <= vbmeta_offset <= len(data) and 0 <= vbmeta_size:
            blob = data[vbmeta_offset : vbmeta_offset + vbmeta_size]
        avb_footer = {
            "present": True,
            "version_major": version_major,
            "version_minor": version_minor,
            "original_image_size": image_size,
            "vbmeta_offset": vbmeta_offset,
            "vbmeta_size": vbmeta_size,
            "vbmeta_blob_size": len(blob),
            "vbmeta_blob_sha256": sha256_bytes(blob),
            "resigned_by_this_run": False,
        }
    else:
        avb_footer = {"present": False, "resigned_by_this_run": False}

    return {
        "path": str(path),
        "size": len(data),
        "sha256": sha256_bytes(data),
        "header_version": header_version,
        "header_size": header_size,
        "os_version": os_version,
        "kernel_size": kernel_size,
        "kernel_sha256": sha256_bytes(kernel),
        "ramdisk_offset": ramdisk_offset,
        "ramdisk_size": ramdisk_size,
        "ramdisk_sha256": sha256_bytes(ramdisk),
        "ramdisk": ramdisk,
        "avb_footer": avb_footer,
    }


def decompress_ramdisk(raw: bytes) -> bytes:
    if raw.startswith(b"\x02\x21\x4c\x18") or raw.startswith(b"\x04\x22\x4d\x18"):
        result = subprocess.run(
            ["lz4", "-d", "-c"],
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if result.returncode != 0:
            raise ValueError(
                "lz4 decompression failed: "
                + result.stderr.decode("utf-8", "replace")[:500]
            )
        return result.stdout
    if raw.startswith(b"\x1f\x8b"):
        return gzip.decompress(raw)
    if raw.startswith(b"\xfd7zXZ\x00"):
        return lzma.decompress(raw)
    if raw.startswith(b"070701") or raw.startswith(b"070702"):
        return raw
    raise ValueError(f"unsupported ramdisk encoding: {raw[:8].hex()}")


def parse_newc(data: bytes) -> tuple[dict[str, dict], list[str]]:
    entries: dict[str, dict] = {}
    order: list[str] = []
    offset = 0
    while offset + 110 <= len(data):
        header = data[offset : offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            raise ValueError(f"bad newc magic at {offset}: {header[:6]!r}")
        fields = [
            int(header[6 + i * 8 : 14 + i * 8].decode("ascii"), 16) for i in range(13)
        ]
        mode = fields[1]
        file_size = fields[6]
        name_size = fields[11]
        offset += 110
        if name_size == 0 or offset + name_size > len(data):
            raise ValueError(f"bad newc name size at {offset}")
        name = data[offset : offset + name_size - 1].decode("utf-8", "replace")
        offset += name_size
        offset = align(offset, 4)
        file_data = data[offset : offset + file_size]
        offset += file_size
        offset = align(offset, 4)
        if name == "TRAILER!!!":
            break
        entries[name] = {
            "mode": mode,
            "type": stat.S_IFMT(mode),
            "perm": stat.S_IMODE(mode),
            "size": file_size,
            "data": file_data,
            "sha256": sha256_bytes(file_data),
        }
        order.append(name)
    if not order:
        raise ValueError("empty cpio archive")
    return entries, order


def require(condition: bool, message: str, checks: list[str]) -> None:
    if not condition:
        raise ValueError(message)
    checks.append(message)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--factory-boot", type=Path, required=True)
    parser.add_argument("--factory-init-boot", type=Path, required=True)
    parser.add_argument("--patched-init-boot", type=Path, required=True)
    parser.add_argument("--output-boot", type=Path, required=True)
    parser.add_argument("--lkm", type=Path, required=True)
    parser.add_argument("--ksuinit", type=Path, required=True)
    parser.add_argument("--ksud", type=Path, required=True)
    parser.add_argument("--ksud-version", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()

    checks: list[str] = []
    warnings: list[str] = []

    factory_boot = parse_boot_image(args.factory_boot)
    factory_init = parse_boot_image(args.factory_init_boot)
    patched_init = parse_boot_image(args.patched_init_boot)
    output_boot = parse_boot_image(args.output_boot)

    lkm = args.lkm.read_bytes()
    ksuinit = args.ksuinit.read_bytes()
    ksud = args.ksud.read_bytes()

    require(factory_boot["sha256"] == FACTORY_BOOT_SHA256,
            "factory boot.img SHA-256 matches the pinned factory image", checks)
    require(factory_boot["kernel_sha256"] == FACTORY_BOOT_KERNEL_SHA256,
            "factory boot.img carries the pinned GKI kernel block", checks)
    require(factory_boot["ramdisk_size"] == 0,
            "factory boot.img has no ramdisk (GKI kernel only)", checks)
    require(factory_init["sha256"] == FACTORY_INIT_BOOT_SHA256,
            "factory init_boot.img SHA-256 matches the pinned factory image", checks)
    require(factory_init["kernel_size"] == 0,
            "factory init_boot.img contains no kernel", checks)
    require(patched_init["kernel_size"] == 0,
            "patched init_boot.img still contains no kernel", checks)
    require(output_boot["sha256"] == factory_boot["sha256"],
            "output boot.img is byte-identical to the factory boot.img", checks)

    require(sha256_bytes(lkm) == PARENT_LKM_SHA256,
            "parent kernelsu.ko SHA-256 matches the pinned parent artifact", checks)
    require(sha256_bytes(ksuinit) == PARENT_KSUINIT_SHA256,
            "parent ksuinit SHA-256 matches the pinned parent artifact", checks)
    require(sha256_bytes(ksud) == PARENT_KSUD_SHA256,
            "parent ksud SHA-256 matches the pinned parent artifact", checks)
    require(args.ksud_version.strip() == PARENT_KSUD_VERSION,
            "parent ksud reports the pinned parent version", checks)

    factory_entries, factory_order = parse_newc(decompress_ramdisk(factory_init["ramdisk"]))
    patched_entries, patched_order = parse_newc(decompress_ramdisk(patched_init["ramdisk"]))

    require("init" in factory_entries,
            "factory init_boot ramdisk contains init", checks)
    require("kernelsu.ko" not in factory_entries,
            "factory init_boot ramdisk does not contain kernelsu.ko", checks)
    require("init.real" not in factory_entries,
            "factory init_boot ramdisk does not contain init.real", checks)
    require("ksu_config" not in factory_entries,
            "factory init_boot ramdisk does not contain ksu_config", checks)

    require("init" in patched_entries,
            "patched init_boot ramdisk contains the replacement init", checks)
    require("init.real" in patched_entries,
            "patched init_boot ramdisk contains the original init as init.real", checks)
    require("kernelsu.ko" in patched_entries,
            "patched init_boot ramdisk contains kernelsu.ko", checks)
    require("ksu_config" in patched_entries,
            "patched init_boot ramdisk contains ksu_config", checks)

    require(patched_entries["init"]["data"] == ksuinit,
            "patched init equals the parent ksuinit binary", checks)
    require(patched_entries["init"]["perm"] == 0o755,
            "patched init is mode 0755", checks)
    require(patched_entries["init.real"]["data"] == factory_entries["init"]["data"],
            "patched init.real equals the factory init", checks)
    require(patched_entries["init.real"]["perm"] == factory_entries["init"]["perm"],
            "patched init.real preserves the factory init mode", checks)
    require(patched_entries["kernelsu.ko"]["data"] == lkm,
            "patched kernelsu.ko equals the parent LKM", checks)
    require(patched_entries["kernelsu.ko"]["perm"] == 0o755,
            "patched kernelsu.ko is mode 0755", checks)
    require(patched_entries["kernelsu.ko"]["size"] == len(lkm),
            "patched kernelsu.ko size equals the parent LKM size", checks)
    require(patched_entries["ksu_config"]["data"] == b"bundled=1",
            "patched ksu_config is exactly bundled=1", checks)
    require(patched_entries["ksu_config"]["perm"] == 0o644,
            "patched ksu_config is mode 0644", checks)

    missing = sorted(set(factory_entries) - set(patched_entries))
    require(not missing,
            "patched ramdisk keeps every factory entry", checks)
    changed = sorted(
        name
        for name in factory_entries
        if name != "init" and factory_entries[name]["data"] != patched_entries[name]["data"]
    )
    require(not changed,
            "patched ramdisk preserves every non-init factory entry byte-for-byte", checks)
    added = sorted(set(patched_entries) - set(factory_entries))
    require(added == ["init.real", "kernelsu.ko", "ksu_config"],
            "patched ramdisk adds only init.real, kernelsu.ko and ksu_config", checks)

    require(patched_init["header_version"] == factory_init["header_version"],
            "patched init_boot keeps the factory header version", checks)
    require(patched_init["header_size"] == factory_init["header_size"],
            "patched init_boot keeps the factory header size", checks)
    require(patched_init["os_version"] == factory_init["os_version"],
            "patched init_boot keeps the factory os_version", checks)
    require(patched_init["ramdisk_size"] > factory_init["ramdisk_size"],
            "patched init_boot ramdisk is larger than the factory ramdisk", checks)

    if patched_init["avb_footer"]["present"]:
        require(
            factory_init["avb_footer"]["present"],
            "both factory and patched init_boot carry an AVB footer", checks
        )
        require(
            factory_init["avb_footer"]["vbmeta_blob_sha256"]
            == patched_init["avb_footer"]["vbmeta_blob_sha256"],
            "patched init_boot keeps the factory AVB vbmeta blob unchanged", checks,
        )
        require(
            patched_init["avb_footer"]["original_image_size"]
            > factory_init["avb_footer"]["original_image_size"],
            "patched init_boot AVB footer points past the larger ramdisk", checks,
        )
        warnings.append(
            "AVB footer is present (version "
            f"{patched_init['avb_footer']['version_major']}."
            f"{patched_init['avb_footer']['version_minor']}), but the vbmeta blob "
            "is byte-identical to the factory blob while the image size changed. "
            "The signature therefore does not cover the patched ramdisk; no AVB key "
            "was used or uploaded. The lab bootloader is unlocked and the image is "
            "for static packaging only."
        )
    else:
        warnings.append(
            "No AVB footer is present in the patched init_boot; "
            "the lab bootloader is unlocked and the image is for static packaging only."
        )

    factory_boot_out = {
        "sha256": factory_boot["sha256"],
        "size": factory_boot["size"],
        "kernel_size": factory_boot["kernel_size"],
        "kernel_sha256": factory_boot["kernel_sha256"],
        "ramdisk_size": factory_boot["ramdisk_size"],
        "role": "factory GKI boot image, unchanged; contains the stock kernel",
    }
    patched_init_out = {
        "sha256": patched_init["sha256"],
        "size": patched_init["size"],
        "kernel_size": patched_init["kernel_size"],
        "ramdisk_size": patched_init["ramdisk_size"],
        "ramdisk_sha256": patched_init["ramdisk_sha256"],
        "role": "patched init_boot; contains the parent KernelSU LKM in the ramdisk",
        "entries": {
            name: {
                "mode": oct(patched_entries[name]["mode"]),
                "size": patched_entries[name]["size"],
                "sha256": patched_entries[name]["sha256"],
            }
            for name in ("init", "init.real", "kernelsu.ko", "ksu_config")
        },
        "ksu_config": patched_entries["ksu_config"]["data"].decode("ascii"),
        "avb_footer": patched_init["avb_footer"],
    }
    factory_init_out = {
        "sha256": factory_init["sha256"],
        "size": factory_init["size"],
        "kernel_size": factory_init["kernel_size"],
        "ramdisk_size": factory_init["ramdisk_size"],
        "ramdisk_sha256": factory_init["ramdisk_sha256"],
        "role": "factory init_boot, unchanged reference",
    }

    manifest = {
        "schema": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "device": {
            "codename": "shiba",
            "build_id": "BP4A.260205.001",
            "build_incremental": "14624666",
        },
        "parent": {
            "repository": "tiann/KernelSU",
            "commit": PARENT_COMMIT,
            "ci_run": "https://github.com/tiann/KernelSU/actions/runs/43581724064",
            "ksud_version": PARENT_KSUD_VERSION,
        },
        "excluded": {
            "pr": "#3996",
            "commit": PR_COMMIT_EXCLUDED,
            "reason": "control half only; no PR #3996 hiding change is included",
        },
        "factory": {
            "url": FACTORY_URL,
            "zip_sha256": FACTORY_ZIP_SHA256,
            "boot": factory_boot_out,
            "init_boot": factory_init_out,
        },
        "output": {
            "boot": factory_boot_out,
            "init_boot": patched_init_out,
            "parent_lkm_sha256": PARENT_LKM_SHA256,
            "parent_ksuinit_sha256": PARENT_KSUINIT_SHA256,
            "parent_ksud_sha256": PARENT_KSUD_SHA256,
        },
        "verification": {
            "passed": True,
            "checks": checks,
            "device_boot_verified": False,
            "flashed": False,
            "avb_resigned": False,
            "requires_unlocked_bootloader": True,
            "warnings": warnings,
        },
    }

    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")

    verification = args.manifest.with_name("verification.txt")
    lines = [
        "shiba parent control init_boot - static packaging",
        "=" * 54,
        f"Device/build: shiba / BP4A.260205.001 / 14624666",
        f"Parent: {PARENT_COMMIT}",
        f"Tool: {PARENT_KSUD_VERSION}",
        f"ksud SHA-256: {PARENT_KSUD_SHA256}",
        f"ksuinit SHA-256: {PARENT_KSUINIT_SHA256}",
        f"kernelsu.ko SHA-256: {PARENT_LKM_SHA256}",
        "",
        "Factory boot.img (unchanged):",
        f"  SHA-256: {factory_boot['sha256']}",
        f"  size: {factory_boot['size']} bytes",
        f"  kernel block: {factory_boot['kernel_size']} bytes, SHA-256 {factory_boot['kernel_sha256']}",
        f"  ramdisk: {factory_boot['ramdisk_size']} bytes",
        "",
        "Factory init_boot.img (reference):",
        f"  SHA-256: {factory_init['sha256']}",
        f"  size: {factory_init['size']} bytes",
        f"  kernel: {factory_init['kernel_size']} bytes",
        f"  ramdisk: {factory_init['ramdisk_size']} bytes",
        "",
        "Patched init_boot.img (the component that contains the parent):",
        f"  SHA-256: {patched_init['sha256']}",
        f"  size: {patched_init['size']} bytes",
        f"  kernel: {patched_init['kernel_size']} bytes",
        f"  ramdisk: {patched_init['ramdisk_size']} bytes",
        f"  ramdisk SHA-256: {patched_init['ramdisk_sha256']}",
        f"  init: {patched_entries['init']['size']} bytes, SHA-256 {patched_entries['init']['sha256']}",
        f"  init.real: {patched_entries['init.real']['size']} bytes, SHA-256 {patched_entries['init.real']['sha256']}",
        f"  kernelsu.ko: {patched_entries['kernelsu.ko']['size']} bytes, SHA-256 {patched_entries['kernelsu.ko']['sha256']}",
        f"  ksu_config: {patched_entries['ksu_config']['data'].decode('ascii')}",
        f"  AVB footer: version {patched_init['avb_footer'].get('version_major')}."
        f"{patched_init['avb_footer'].get('version_minor')}, "
        f"original_image_size {patched_init['avb_footer'].get('original_image_size')}, "
        f"vbmeta_offset {patched_init['avb_footer'].get('vbmeta_offset')}, "
        f"vbmeta_size {patched_init['avb_footer'].get('vbmeta_size')}",
        f"  AVB vbmeta blob: {patched_init['avb_footer'].get('vbmeta_blob_size')} bytes, "
        f"SHA-256 {patched_init['avb_footer'].get('vbmeta_blob_sha256')}",
        "",
        f"Checks passed: {len(checks)}/{len(checks)}",
        "Device boot verified: NO",
        "Flashed: NO",
        "AVB re-signed: NO; the lab bootloader is unlocked.",
        "",
        "Warnings:",
    ]
    lines += [f"  - {warning}" for warning in warnings]
    lines.append("")
    verification.write_text("\n".join(lines))

    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    print(f"\nWrote {args.manifest} and {verification}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 - the workflow needs a readable failure
        print(f"VERIFICATION FAILED: {exc}", file=sys.stderr)
        raise
