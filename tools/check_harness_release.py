"""Pin the same verified public Harness wheel in both Authority platform locks."""
from __future__ import annotations

import argparse
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WHEEL = "agentic_security_harness-1.15.0-py3-none-any.whl"


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def harness_rows(path: Path) -> list[str]:
    """Recognize PEP 503 aliases without matching other package names."""
    rows = []
    for line in path.read_text("utf-8").splitlines():
        row = line.strip()
        if not row or row.startswith("#"):
            continue
        # These three locks use a flat, exact, hash-locked format. Reject
        # includes, constraints, URLs, editable paths and continuations.
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9_.-]*)==[A-Za-z0-9][A-Za-z0-9.!+_-]*"
            r"(?:\s+--hash=sha256:[0-9a-f]{64})+", row,
        )
        require(match is not None, f"{path.name} unsupported requirement row")
        if match and re.sub(r"[-_.]+", "-", match.group(1)).lower() == "agentic-security-harness":
            rows.append(row)
    return rows


def check(root: Path) -> dict:
    pin = json.loads((root / "tools/harness-1.15.0-release.json").read_text("utf-8"))
    require(set(pin) == {"source_sha", "wheel", "wheel_sha256", "version"}, "pin shape")
    require(pin["version"] == "1.15.0" and pin["wheel"] == WHEEL, "pin identity")
    require(isinstance(pin["source_sha"], str) and
            re.fullmatch(r"[0-9a-f]{40}", pin["source_sha"]) is not None,
            "verified public Harness source SHA required")
    require(isinstance(pin["wheel_sha256"], str) and
            re.fullmatch(r"[0-9a-f]{64}", pin["wheel_sha256"]) is not None,
            "verified public Harness wheel digest required")
    project = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]
    require(project.get("optional-dependencies") == {
        "harness": ["agentic-security-harness==1.15.0"],
        "agent-framework": ["agentic-security-harness==1.15.0", "agent-framework-core==1.23.0"],
    }, "pyproject optional dependencies do not match the release pin")
    required = "agentic-security-harness==1.15.0 --hash=sha256:" + pin["wheel_sha256"]
    for name in ("linux.txt", "windows.txt"):
        rows = harness_rows(root / "requirements" / name)
        require(rows == [required], f"{name} does not bind the exact published Harness wheel")
    framework_rows = harness_rows(root / "requirements/agent-framework.txt")
    require(not framework_rows, "agent-framework.txt must not override the platform Harness pin")
    return pin


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--source-out", type=Path, required=True)
    args = parser.parse_args()
    pin = check(ROOT)
    args.out.write_text("agentic-security-harness==1.15.0 --hash=sha256:"
                        + pin["wheel_sha256"] + "\n", "ascii")
    args.source_out.write_text(pin["source_sha"] + "\n", "ascii")


if __name__ == "__main__":
    main()
