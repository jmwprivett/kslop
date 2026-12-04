#!/usr/bin/env python3
"""Capture the original Cylinder dylib as a bounded SpringBoard VM oracle."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import socket
import sys
import time
from pathlib import Path
from typing import Any, Iterable

import frida
import frida_tools


REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_PATH = REPO_ROOT / "scripts/lab/cnd_cylinder_oracle_agent.js"
OBJC_BRIDGE_PATH = Path(frida_tools.__file__).resolve().parent / \
    "bridges/objc.js"
DEFAULT_SOCKET = (
    Path.home() / "Library/CyanideVPhoneLab/VMs/cyanide-ios26-base/"
    "vphone.sock"
)
DEFAULT_PACKAGE = Path(
    "/tmp/cylinder-remade.3hltTW/packages/"
    "com.ryannair05.cylinderremade_0.0.4-beta_iphoneos-arm64.deb"
)

EFFECTS = [
    ("Ant Lines (Horizontal)", "horizontalAntLines"),
    ("Ant Lines (Vertical)", "verticalAntLines"),
    ("Backwards", "backwards"),
    ("Card (Horizontal)", "cardHorizontal"),
    ("Card (Vertical)", "cardVertical"),
    ("Checkerboard Scatter", "scatter"),
    ("Chomp", "chomp"),
    ("Cube Inside", "cubeInside"),
    ("Cube Outside", "cubeOutside"),
    ("Double Door", "doubleDoor"),
    ("Helix", "doubleHelix"),
    ("Hinge", "hinge"),
    ("Hyperspace", "hyperspace"),
    ("Icon Collection", "iconCollection"),
    ("Left Stairs", "leftStairs"),
    ("Right Stairs", "rightStairs"),
    ("Page Fade", "pageFade"),
    ("Page Flip", "pageFlip"),
    ("Page Twist", "pageTwist"),
    ("Psychospiral", "psychospiral"),
    ("Shrink", "shrink"),
    ("Spin", "spin"),
    ("Suck", "suck"),
    ("Vertical Scrolling", "verticalScrolling"),
    ("Vortex", "vortex"),
    ("Wave", "wave"),
    ("Wheel", "wheel"),
]


class OracleError(RuntimeError):
    """A bounded oracle capture failed."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def slug(value: str) -> str:
    return "".join(
        character if character.isalnum() else "-"
        for character in value.lower()
    ).strip("-")


def parse_points(value: str) -> list[float]:
    points = [float(item.strip()) for item in value.split(",") if item.strip()]
    if not points or any(abs(point) > 1.5 for point in points):
        raise argparse.ArgumentTypeError(
            "points must contain values in the closed interval [-1.5, 1.5]"
        )
    return points


def select_effects(value: str) -> list[tuple[str, str]]:
    if value == "all":
        return EFFECTS.copy()
    requested = {item.strip() for item in value.split(",") if item.strip()}
    selected = [item for item in EFFECTS if item[1] in requested]
    missing = requested - {selector for _, selector in selected}
    if missing:
        raise argparse.ArgumentTypeError(
            "unknown effect selector(s): " + ", ".join(sorted(missing))
        )
    if not selected:
        raise argparse.ArgumentTypeError("at least one effect is required")
    return selected


def request_screenshot(control_socket: Path, destination: Path) -> None:
    destination = destination.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = json.dumps({
        "t": "screenshot",
        "path": str(destination),
    }).encode() + b"\n"
    last_error = "unknown failure"
    for attempt in range(1, 6):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(15)
            client.connect(str(control_socket))
            client.sendall(request)
            response = bytearray()
            while b"\n" not in response:
                chunk = client.recv(1024 * 1024)
                if not chunk:
                    break
                response.extend(chunk)
        if not response:
            last_error = "control returned no response"
        else:
            payload = json.loads(bytes(response).splitlines()[0])
            if payload.get("ok"):
                encoded = payload.get("image")
                if not isinstance(encoded, str):
                    raise OracleError(
                        "vPhone screenshot response omitted image data"
                    )
                destination.write_bytes(
                    base64.b64decode(encoded, validate=True)
                )
                if destination.stat().st_size < 1024:
                    raise OracleError(
                        "vPhone screenshot artifact is too small"
                    )
                return
            last_error = repr(payload)
        if attempt < 5:
            time.sleep(0.15 * attempt)
    raise OracleError(
        f"vPhone screenshot failed after five attempts: {last_error}"
    )


def scenario_points(points: list[float]) -> Iterable[tuple[str, int, float]]:
    positive = sorted({abs(point) for point in points})
    negative = sorted({-abs(point) for point in points}, reverse=True)
    for progress in positive:
        yield "first-forward", 0, progress
    for progress in positive:
        yield "later-forward", 1, progress
    for progress in negative:
        yield "later-reverse", 1, progress
    for progress in positive:
        yield "repeat-forward", 0, progress


def validate_identity(identity: dict[str, Any], target_pid: int) -> None:
    if identity.get("schema") != \
            "com.zeroxjf.cyanide.cylinder-oracle-agent.identity":
        raise OracleError("agent returned the wrong identity schema")
    if identity.get("pid") != target_pid:
        raise OracleError("agent PID does not match the attached SpringBoard")
    if identity.get("osBuild") != "23A341":
        raise OracleError(
            f"refusing unexpected VM build {identity.get('osBuild')!r}"
        )
    if identity.get("product") != "VPHONE600AP":
        raise OracleError(
            f"refusing unexpected VM product {identity.get('product')!r}"
        )
    if identity.get("pageCount", 0) < 3:
        raise OracleError("oracle requires at least three SpringBoard pages")
    module = identity.get("cylinderModule") or {}
    if module.get("name") != "Cylinder.dylib" or not module.get("path"):
        raise OracleError("original Cylinder.dylib identity is incomplete")


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def attach_agent(
    device: Any,
    pid: int,
    agent_source: str,
) -> tuple[Any, Any, Any]:
    session = device.attach(pid)
    script = session.create_script(agent_source)
    errors: list[dict[str, Any]] = []

    def on_message(message: dict[str, Any], data: bytes | None) -> None:
        if message.get("type") == "error":
            errors.append(message)

    script.on("message", on_message)
    script.load()
    return session, script, errors


def detach_agent(session: Any, script: Any) -> None:
    try:
        script.unload()
    finally:
        session.detach()


def capture_visual_evidence(
    args: argparse.Namespace,
    device: Any,
    pid: int,
    agent_source: str,
    initial_preferences: dict[str, Any],
    initial_offset: list[float],
) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    primary_error: BaseException | None = None
    try:
        request_screenshot(
            args.control_socket,
            args.output / "screenshots" / "initial.png",
        )
        for name, selector in args.effects:
            for scenario, anchor in (
                ("first-forward", 0),
                ("later-forward", 1),
            ):
                session, script, errors = attach_agent(
                    device, pid, agent_source
                )
                try:
                    exports = script.exports_sync
                    identity = exports.prepare()
                    validate_identity(identity, pid)
                    configured = exports.configure(name, selector)
                    exports.settle(anchor)
                    label = (
                        f"{selector}:{scenario}:"
                        f"{args.screenshot_progress:+.6f}"
                    )
                    state = exports.drive(
                        anchor, args.screenshot_progress, label
                    )
                    if errors:
                        raise OracleError(
                            f"Frida visual agent errors: {errors}"
                        )
                finally:
                    detach_agent(session, script)
                time.sleep(args.compositor_delay)
                filename = (
                    f"{slug(selector)}-{scenario}-"
                    f"{args.screenshot_progress:+.3f}.png"
                )
                request_screenshot(
                    args.control_socket,
                    args.output / "screenshots" / filename,
                )
                evidence.append({
                    "effectName": name,
                    "effectSelector": selector,
                    "scenario": scenario,
                    "anchorPage": anchor,
                    "progress": args.screenshot_progress,
                    "configuredPreferences": configured,
                    "state": state,
                    "screenshot": f"screenshots/{filename}",
                })
    except BaseException as error:
        primary_error = error
    finally:
        session, script, errors = attach_agent(device, pid, agent_source)
        try:
            exports = script.exports_sync
            exports.prepare()
            restoration = exports.restoreto(
                initial_preferences, initial_offset
            )
        finally:
            detach_agent(session, script)
        write_json(args.output / "visual-restoration.json", restoration)
        if errors:
            raise OracleError(f"Frida visual restoration errors: {errors}")
        if not restoration.get("success"):
            raise OracleError(
                f"visual capture restoration failed: {restoration}"
            )
    if primary_error is not None:
        raise primary_error
    write_json(args.output / "visual-evidence.json", evidence)
    return evidence


def run(args: argparse.Namespace) -> dict[str, Any]:
    if not AGENT_PATH.is_file():
        raise OracleError(f"missing Frida agent: {AGENT_PATH}")
    if not OBJC_BRIDGE_PATH.is_file():
        raise OracleError(f"missing Frida Objective-C bridge: {OBJC_BRIDGE_PATH}")
    if not args.control_socket.is_socket():
        raise OracleError(
            f"vPhone control socket is unavailable: {args.control_socket}"
        )
    package_sha256 = None
    if args.package is not None:
        if not args.package.is_file():
            raise OracleError(f"oracle package is missing: {args.package}")
        package_sha256 = sha256(args.package)

    manager = frida.get_device_manager()
    device = manager.add_remote_device(args.endpoint)
    matches = [
        process for process in device.enumerate_processes()
        if process.name == "SpringBoard"
    ]
    if len(matches) != 1:
        raise OracleError(
            f"expected one SpringBoard process, observed {len(matches)}"
        )
    process = matches[0]
    agent_source = (
        OBJC_BRIDGE_PATH.read_text(encoding="utf-8") +
        "\nglobalThis.ObjC = bridge;\n" +
        AGENT_PATH.read_text(encoding="utf-8")
    )
    session, script, script_errors = attach_agent(
        device, process.pid, agent_source
    )
    exports = script.exports_sync
    prepared = False
    restoration: dict[str, Any] | None = None
    captures: list[dict[str, Any]] = []
    started = dt.datetime.now(dt.timezone.utc)
    try:
        identity = exports.prepare()
        prepared = True
        validate_identity(identity, process.pid)
        write_json(args.output / "identity.json", identity)
        for name, selector in args.effects:
            configured = exports.configure(name, selector)
            effect_captures: list[dict[str, Any]] = []
            current_scenario = None
            for scenario, anchor, progress in scenario_points(args.points):
                if scenario != current_scenario:
                    exports.settle(anchor)
                    current_scenario = scenario
                label = f"{selector}:{scenario}:{progress:+.6f}"
                state = exports.drive(anchor, progress, label)
                state["effectName"] = name
                state["effectSelector"] = selector
                state["scenario"] = scenario
                state["anchorPage"] = anchor
                state["progress"] = progress
                effect_captures.append(state)
                captures.append(state)
            exports.settle(0)
            write_json(
                args.output / "effects" / f"{slug(selector)}.json",
                {
                    "schema": "com.zeroxjf.cyanide.cylinder-oracle-effect",
                    "schemaVersion": 1,
                    "effectName": name,
                    "effectSelector": selector,
                    "configuredPreferences": configured,
                    "captures": effect_captures,
                },
            )
    finally:
        if prepared:
            try:
                restoration = exports.restore()
            except Exception as error:  # noqa: BLE001 - preserve primary failure
                restoration = {
                    "schema": (
                        "com.zeroxjf.cyanide.cylinder-oracle-agent."
                        "restoration"
                    ),
                    "schemaVersion": 1,
                    "success": False,
                    "error": str(error),
                }
            write_json(args.output / "restoration.json", restoration)
        detach_agent(session, script)

    if script_errors:
        raise OracleError(f"Frida agent errors: {script_errors}")
    if restoration is None or not restoration.get("success"):
        raise OracleError(f"oracle restoration failed: {restoration}")

    visual_evidence: list[dict[str, Any]] = []
    if args.screenshots:
        visual_evidence = capture_visual_evidence(
            args,
            device,
            process.pid,
            agent_source,
            identity["initialPreferences"],
            identity["initialOffset"],
        )

    completed = dt.datetime.now(dt.timezone.utc)
    report = {
        "schema": "com.zeroxjf.cyanide.cylinder-oracle-report",
        "schemaVersion": 1,
        "result": "vm-proved-original-dylib-capture",
        "claim": (
            "The named original Cylinder.dylib produced the retained page and "
            "direct-child states at the listed offsets in this exact VM "
            "SpringBoard process. This does not prove Cyanide parity."
        ),
        "environment": {
            "kind": "vPhone VM",
            "endpoint": args.endpoint,
            "target": "SpringBoard",
            "targetPid": process.pid,
            "product": identity["product"],
            "osBuild": identity["osBuild"],
        },
        "originalPackage": None if args.package is None else {
            "path": str(args.package),
            "sha256": package_sha256,
        },
        "identityArtifact": "identity.json",
        "restorationArtifact": "restoration.json",
        "effectCount": len(args.effects),
        "captureCount": len(captures),
        "visualCaptureCount": len(visual_evidence),
        "points": args.points,
        "startedAt": started.isoformat(),
        "completedAt": completed.isoformat(),
        "restorationVerified": True,
        "cyanideParityProved": False,
    }
    write_json(args.output / "report.json", report)
    return report


def main() -> int:
    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default="127.0.0.1:27042")
    parser.add_argument("--control-socket", type=Path, default=DEFAULT_SOCKET)
    parser.add_argument("--package", type=Path, default=DEFAULT_PACKAGE)
    parser.add_argument(
        "--effects",
        type=select_effects,
        default=EFFECTS.copy(),
        help="all or a comma-separated list of effect selectors",
    )
    parser.add_argument(
        "--points",
        type=parse_points,
        default=[0.0, 0.25, 0.5, 0.75, 1.0],
    )
    parser.add_argument("--screenshot-progress", type=float, default=0.5)
    parser.add_argument("--compositor-delay", type=float, default=0.08)
    parser.add_argument(
        "--no-screenshots",
        action="store_false",
        dest="screenshots",
        help="capture layer state only",
    )
    parser.set_defaults(screenshots=True)
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / ".research/cylinder-oracle" / timestamp,
    )
    args = parser.parse_args()
    if args.compositor_delay < 0 or args.compositor_delay > 2:
        raise SystemExit("compositor delay must be between zero and two seconds")
    try:
        report = run(args)
    except Exception as error:  # noqa: BLE001 - CLI converts probe failures
        raise SystemExit(f"error: {error}") from error
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
