#!/usr/bin/env python3
"""Derive the exact 23A341 CC volume speaker-policy dispatch redirect.

This tool is offline and read-only. It proves the Objective-C method metadata,
preoptimized dispatch entry, and exact-ABI Apple return-zero implementation
used by the physical probe. It contains no device transport or writer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from derive_flat_icon_imp_redirect import (  # noqa: E402
    CacheReader,
    compact_methods,
    decoded_qwords,
    signed_38,
    subcache_member,
)
from derive_flat_icon_patch import cache_header, require  # noqa: E402
from derive_special_icon_class_dispatch_redirect import (  # noqa: E402
    cache_paths,
)


BUILD = "23A341"
PRODUCT = "iPhone17,2"
IMAGE = "/System/Library/PrivateFrameworks/MediaControls.framework/MediaControls"
MAIN_UUID = "DC5F2F67-1FC8-3905-873B-35D17D1A44E8"
READONLY_SUFFIX = ".34.dyldreadonly"
READONLY_UUID = "CEEB0D68-9BA9-3CC8-AEB1-8F23BAC92B58"
TEXT_SUFFIX = ".11"
TEXT_UUID = "2EA3F78A-6C33-3914-AF15-C4FF1B5A38FD"
SELECTOR_BASE = 0x1FAC21900
FAST_DATA_MASK = 0x00007FFFFFFFFFF8
RAW_IMP_MASK = (1 << 38) - 1
PAGE_SIZE = 0x4000
GUARD_SIZE = 32

TARGET_CLASS = "MRUOutputDeviceAsset"
TARGET_CLASS_VM = 0x1EDB60978
TARGET_CLASS_RO_VM = 0x1F16AEF70
TARGET_METHODS_VM = 0x1A1DAD860
TARGET_PREOPT_CACHE_VM = 0x1FFAB3638
TARGET_SELECTOR = "outputDeviceAssetTypeForOutputDeviceRoute:"
TARGET_TYPES = "q24@0:8@16"
TARGET_METHOD_ENTRY_VM = 0x1A1DAD8C8
TARGET_SELECTOR_OFFSET = 0xA2B797
TARGET_IMP_VM = 0x1A1BF6BFC

REPLACEMENT_CLASS = "_TtC13MediaControls25AbsoluteVolumeControlView"
REPLACEMENT_CLASS_VM = 0x1EE879BC8
REPLACEMENT_CLASS_RO_VM = 0x1EE879B60
REPLACEMENT_METHODS_VM = 0x1A1DA4150
REPLACEMENT_SELECTOR = "minimumTrackStyleForSlider:"
REPLACEMENT_METHOD_ENTRY_VM = 0x1A1DA41C4
REPLACEMENT_IMP_VM = 0x1A1D4099C
REPLACEMENT_BYTES = bytes.fromhex("000080d2c0035fd6")

DISPATCH_SLOT = 15
DISPATCH_ENTRY_VM = 0x1FFAB36C0
DISPATCH_FILE_OFFSET = 0x775F6C0
ORIGINAL_WORD = 0x28ADE5C012FDA75F
REDIRECTED_WORD = 0x28ADE5C012F87FF7


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, text=True, capture_output=True)
    require(
        result.returncode == 0,
        f"command failed: {' '.join(command)}\n{result.stderr}",
    )
    return result


def one_method(methods: list[dict], selector: str) -> dict:
    matches = [method for method in methods if method["selector"] == selector]
    require(len(matches) == 1, f"method is not unique: {selector}")
    return matches[0]


def prove_objc_inventory(ipsw_tool: str, cache: Path) -> int:
    result = run([
        ipsw_tool,
        "dyld",
        "macho",
        str(cache),
        IMAGE,
        "--objc",
        "--verbose",
        "--no-color",
    ])
    target = re.findall(
        rf"@interface {TARGET_CLASS}\b.*?@end", result.stdout, re.DOTALL
    )
    replacement = re.findall(
        rf"@interface {REPLACEMENT_CLASS}\b.*?@end",
        result.stdout,
        re.DOTALL,
    )
    require(len(target) == len(replacement) == 1,
            "Objective-C classes were not uniquely reported")
    require(hex(TARGET_CLASS_VM) in target[0] and
            hex(TARGET_IMP_VM) in target[0] and
            TARGET_SELECTOR in target[0],
            "target Objective-C inventory changed")
    require(hex(REPLACEMENT_CLASS_VM) in replacement[0] and
            hex(REPLACEMENT_IMP_VM) in replacement[0] and
            REPLACEMENT_SELECTOR in replacement[0],
            "replacement Objective-C inventory changed")
    offsets = re.findall(
        r"rel method sel base off\s*:\s*(0x[0-9a-f]+)", result.stderr
    )
    require(len(offsets) == 1,
            "relative-method selector base was not reported exactly once")
    selector_base = cache_header(cache)["sharedRegionStart"] + int(
        offsets[0], 16
    )
    require(selector_base == SELECTOR_BASE, "selector base changed")
    return selector_base


def prove_class(
    reader: CacheReader,
    cache: Path,
    ipsw_tool: str,
    class_name: str,
    class_vm: int,
    class_ro_vm: int,
    methods_vm: int,
    selector_base: int,
) -> tuple[dict, list[dict], int]:
    isa, superclass, buckets, preopt_cache, data_bits = decoded_qwords(
        ipsw_tool, cache, class_vm, 5
    )
    class_ro = data_bits & FAST_DATA_MASK
    require(class_ro == class_ro_vm, f"{class_name} class_ro_t changed")
    ro_words = decoded_qwords(ipsw_tool, cache, class_ro, 9)
    require(reader.cstring(ro_words[3]) == class_name,
            f"{class_name} identity changed")
    require(ro_words[4] == methods_vm, f"{class_name} method list changed")
    header, methods = compact_methods(reader, selector_base, methods_vm)
    return ({
        "isa": isa,
        "superclass": superclass,
        "initialCacheBuckets": buckets,
        "preoptimizedCache": preopt_cache,
        "classRO": class_ro,
        "methodList": methods_vm,
        "methodHeader": header,
    }, methods, preopt_cache)


def encode_redirect(class_vm: int, selector_offset: int, imp_vm: int) -> int:
    delta = class_vm - imp_vm
    require(delta % 4 == 0, "replacement IMP is not word aligned")
    raw = delta // 4
    require(-(1 << 37) <= raw < (1 << 37),
            "replacement IMP does not fit the signed 38-bit field")
    return (selector_offset << 38) | (raw & RAW_IMP_MASK)


def derive(cache: Path, ipsw_tool: str) -> dict:
    require(cache.is_file(), f"missing shared cache: {cache}")
    require(cache_header(cache)["uuid"] == MAIN_UUID,
            "main shared-cache UUID changed")
    readonly = subcache_member(cache, READONLY_SUFFIX, READONLY_UUID)
    text = cache.with_name(cache.name + TEXT_SUFFIX)
    require(text.is_file() and cache_header(text)["uuid"] == TEXT_UUID,
            "MediaControls text subcache identity changed")
    reader = CacheReader(cache_paths(cache))
    selector_base = prove_objc_inventory(ipsw_tool, cache)

    target_meta, target_methods, target_preopt = prove_class(
        reader,
        cache,
        ipsw_tool,
        TARGET_CLASS,
        TARGET_CLASS_VM,
        TARGET_CLASS_RO_VM,
        TARGET_METHODS_VM,
        selector_base,
    )
    replacement_meta, replacement_methods, _ = prove_class(
        reader,
        cache,
        ipsw_tool,
        REPLACEMENT_CLASS,
        REPLACEMENT_CLASS_VM,
        REPLACEMENT_CLASS_RO_VM,
        REPLACEMENT_METHODS_VM,
        selector_base,
    )
    require(target_preopt == TARGET_PREOPT_CACHE_VM,
            "target preoptimized cache changed")
    target = one_method(target_methods, TARGET_SELECTOR)
    replacement = one_method(replacement_methods, REPLACEMENT_SELECTOR)
    require(target["entry"] == TARGET_METHOD_ENTRY_VM and
            target["selectorOffset"] == TARGET_SELECTOR_OFFSET and
            target["types"] == TARGET_TYPES and
            target["imp"] == TARGET_IMP_VM,
            "target method identity or ABI changed")
    require(replacement["entry"] == REPLACEMENT_METHOD_ENTRY_VM and
            replacement["types"] == TARGET_TYPES and
            replacement["imp"] == REPLACEMENT_IMP_VM,
            "replacement method identity or ABI changed")
    require(reader.read(REPLACEMENT_IMP_VM, 8) == REPLACEMENT_BYTES,
            "replacement is no longer mov x0, #0; ret")

    fallback, hash_params, occupied_flags, unused = struct.unpack(
        "<qHHI", reader.read(target_preopt, 16)
    )
    shift = hash_params & 0x1F
    mask = hash_params >> 5
    occupied = occupied_flags & 0x3FFF
    has_inlines = (occupied_flags >> 14) & 1
    slot = (TARGET_SELECTOR_OFFSET >> shift) & mask
    entry = target_preopt + 16 + slot * 8
    require(slot == DISPATCH_SLOT and entry == DISPATCH_ENTRY_VM,
            "target dispatch entry moved")
    original_word = int.from_bytes(reader.read(entry, 8), "little")
    original_imp = TARGET_CLASS_VM - signed_38(original_word) * 4
    require(original_word == ORIGINAL_WORD and
            original_word >> 38 == TARGET_SELECTOR_OFFSET and
            original_imp == TARGET_IMP_VM,
            "original dispatch entry changed")
    redirected_word = encode_redirect(
        TARGET_CLASS_VM, TARGET_SELECTOR_OFFSET, REPLACEMENT_IMP_VM
    )
    require(redirected_word == REDIRECTED_WORD,
            "redirected dispatch entry changed")
    require(original_word >> 32 == redirected_word >> 32,
            "redirect is not low-word-only")

    original_guard = reader.read(entry, GUARD_SIZE)
    redirected_guard = bytearray(original_guard)
    struct.pack_into("<Q", redirected_guard, 0, redirected_word)
    redirected_guard = bytes(redirected_guard)
    entry_mapping = reader.mapping_for(entry, GUARD_SIZE)
    target_mapping = reader.mapping_for(TARGET_IMP_VM, 8)
    replacement_mapping = reader.mapping_for(REPLACEMENT_IMP_VM, 8)
    require(entry_mapping["path"] == readonly and
            entry_mapping["uuid"] == READONLY_UUID and
            entry_mapping["initProt"] == entry_mapping["maxProt"] == 1,
            "dispatch entry is outside the exact read-only subcache")
    require(reader.file_offset(entry, GUARD_SIZE) == DISPATCH_FILE_OFFSET,
            "dispatch subcache file offset changed")
    require(target_mapping["path"] == text and
            replacement_mapping["path"] == text and
            target_mapping["uuid"] == replacement_mapping["uuid"] ==
                TEXT_UUID and
            target_mapping["initProt"] == target_mapping["maxProt"] == 5 and
            replacement_mapping["initProt"] ==
                replacement_mapping["maxProt"] == 5,
            "target or replacement left the exact signed RX subcache")

    return {
        "schemaVersion": 1,
        "purpose": (
            "Offline Ghidra-backed derivation of the Control Center volume "
            "speaker-policy dispatch redirect; no writer included"
        ),
        "runtimeVerified": False,
        "appearanceVerified": False,
        "os": {
            "productVersion": "26.0",
            "productBuildVersion": BUILD,
            "productType": PRODUCT,
            "architecture": "arm64e",
            "identitySource": (
                "local exact shared-cache image; device not queried"
            ),
        },
        "analysis": {
            "tool": "Ghidra 12.1.4",
            "binary": "MediaControls",
            "binarySHA256": (
                "2f3d5e4d8022f71e661b5a7173b44c292b4cc86d46a42cbec22d0ffd154f9630"
            ),
            "hopperUsed": False,
        },
        "cache": {
            "mainUUID": MAIN_UUID,
            "readOnlySubcache": {
                "fileName": readonly.name,
                "uuid": READONLY_UUID,
                "initProt": 1,
                "maxProt": 1,
            },
            "implementationSubcache": {
                "fileName": text.name,
                "uuid": TEXT_UUID,
                "initProt": 5,
                "maxProt": 5,
            },
        },
        "encoding": {
            "kind": (
                "preopt_cache_entry_t packed 26-bit selector offset plus "
                "signed 38-bit class-relative IMP"
            ),
            "semanticWriteWidth": 4,
            "guardByteLength": GUARD_SIZE,
            "lowWordOnly": True,
            "storesPointerOrPAC": False,
        },
        "redirect": {
            "label": "cc-volume-output-device-speaker-policy",
            "target": {
                "class": TARGET_CLASS,
                "classUnslidVMAddress": hex(TARGET_CLASS_VM),
                "classROUnslidVMAddress": hex(target_meta["classRO"]),
                "baseMethodsUnslidVMAddress": hex(
                    target_meta["methodList"]
                ),
                "preoptimizedCacheUnslidVMAddress": hex(target_preopt),
                "selector": TARGET_SELECTOR,
                "types": target["types"],
                "methodEntryIndex": target["index"],
                "methodEntryUnslidVMAddress": hex(target["entry"]),
                "selectorOffset": hex(target["selectorOffset"]),
                "impUnslidVMAddress": hex(target["imp"]),
            },
            "replacement": {
                "class": REPLACEMENT_CLASS,
                "classUnslidVMAddress": hex(REPLACEMENT_CLASS_VM),
                "classROUnslidVMAddress": hex(replacement_meta["classRO"]),
                "baseMethodsUnslidVMAddress": hex(
                    replacement_meta["methodList"]
                ),
                "selector": REPLACEMENT_SELECTOR,
                "types": replacement["types"],
                "methodEntryIndex": replacement["index"],
                "methodEntryUnslidVMAddress": hex(replacement["entry"]),
                "impUnslidVMAddress": hex(replacement["imp"]),
                "implementation": "mov x0, #0; ret",
                "bytesHex": REPLACEMENT_BYTES.hex(),
            },
            "dispatch": {
                "cacheFallbackClassOffset": hex(
                    fallback & ((1 << 64) - 1)
                ),
                "cacheShift": shift,
                "cacheMask": mask,
                "cacheOccupied": occupied,
                "cacheHasInlines": bool(has_inlines),
                "cacheUnusedHighBit": bool(unused >> 31),
                "slot": slot,
                "entryUnslidVMAddress": hex(entry),
                "frameUnslidVMAddress": hex(entry & ~(PAGE_SIZE - 1)),
                "offsetWithin16KFrame": hex(entry & (PAGE_SIZE - 1)),
                "subcacheFileOffset": hex(reader.file_offset(entry, 8)),
                "originalPackedWord": f"0x{original_word:016x}",
                "redirectedPackedWord": f"0x{redirected_word:016x}",
                "highWordUnchanged": True,
                "originalGuardHex": original_guard.hex(),
                "originalGuardSHA256": hashlib.sha256(
                    original_guard
                ).hexdigest(),
                "redirectedGuardHex": redirected_guard.hex(),
                "redirectedGuardSHA256": hashlib.sha256(
                    redirected_guard
                ).hexdigest(),
            },
        },
        "ghidraBehavioralRoute": {
            "routeUpdate": (
                "-[MRUSystemOutputDeviceRouteController updateOutputDevices] "
                "replaces the route and notifies observers"
            ),
            "assetRebuild": (
                "-[MRUSystemOutputDeviceRouteController "
                "systemOutputDeviceAsset] creates a fresh "
                "MRUOutputDeviceAsset for a non-split route"
            ),
            "classification": (
                "-[MRUOutputDeviceAsset initWithOutputDeviceRoute:] chooses "
                "+speakerAsset only when the classifier returns zero"
            ),
            "speakerFactory": (
                "+[MRUOutputDeviceAsset speakerAsset] loads Volume, "
                "VolumeRTL, VolumeSemibold, or VolumeSemiboldRTL through "
                "MRUCAPackageAsset"
            ),
        },
        "claim": {
            "implemented": (
                "bounded exact-entry dispatch redirect selecting the stock "
                "speaker CA-package branch for future volume asset rebuilds"
            ),
            "notYetProved": (
                "rendered themed volume persistence after disconnecting an "
                "external audio route on the physical device"
            ),
            "requires": (
                "matching same-boot identical-write permission ticket, "
                "normal SpringBoard restart, and connect/disconnect test"
            ),
            "tradeoff": (
                "route-specific AirPods and CarPlay volume glyphs are "
                "suppressed while the redirect is active"
            ),
            "doesNotUse": [
                "RemoteCall",
                "process injection",
                "route enumeration",
                "new executable memory",
            ],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--ipsw-tool", default="ipsw")
    args = parser.parse_args()
    print(json.dumps(derive(args.cache, args.ipsw_tool), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
