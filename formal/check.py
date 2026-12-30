#!/usr/bin/env python3
"""Check the protocol model with TLC, and check that every defence in it is necessary.

Needs only Python and Java. TLC is downloaded once and verified against a pinned hash.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "tla2tools-1.7.4.jar"

BASE = {
    "Workers": "{w1, w2}",
    "MaxLogins": "2",
    "MaxTime": "3",
    "MaxLogouts": "2",
    "Lifetime": "2",
    "Unsolicited": "FALSE",
    "BindBrowser": "TRUE",
    "ClaimLogin": "TRUE",
    "RecordAssertion": "TRUE",
    "RecheckDeadline": "TRUE",
    "LogoutMode": '"max"',
}
OFF = "FALSE"
UNSOLICITED = {"Unsolicited": "TRUE"}

# Name, changes to the constants, invariants, and the invariant that has to break (None: all hold).
SCENARIOS = [
    ("the implementation", {}, ["NoReplay", "RightUser", "LogoutIsFinal"], None),
    ("with allow_unsolicited", UNSOLICITED, ["NoReplay", "LogoutIsFinal"], None),
    ("only the login is claimed", {"RecordAssertion": OFF}, ["NoReplay"], None),
    ("only the assertion is recorded", {"ClaimLogin": OFF}, ["NoReplay"], None),
    ("logins can succeed", {}, ["NobodySignsIn"], "NobodySignsIn"),
    ("no browser binding", {"BindBrowser": OFF}, ["RightUser"], "RightUser"),
    ("unsolicited logins allow login CSRF", UNSOLICITED, ["RightUser"], "RightUser"),
    (
        "neither replay defence",
        {"ClaimLogin": OFF, "RecordAssertion": OFF},
        ["NoReplay"],
        "NoReplay",
    ),
    (
        "unsolicited without a record",
        UNSOLICITED | {"RecordAssertion": OFF},
        ["NoReplay"],
        "NoReplay",
    ),
    ("deadline not rechecked", UNSOLICITED | {"RecheckDeadline": OFF}, ["NoReplay"], "NoReplay"),
    ("logout deletes sessions", {"LogoutMode": '"delete"'}, ["LogoutIsFinal"], "LogoutIsFinal"),
    ("last logout wins", {"LogoutMode": '"last"'}, ["LogoutIsFinal"], "LogoutIsFinal"),
]


def tlc() -> Path:
    """Return the path to TLC, downloading it if necessary."""
    if not CACHE.exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(URL) as response:
            CACHE.write_bytes(response.read())
    if hashlib.sha256(CACHE.read_bytes()).hexdigest() != SHA256:
        CACHE.unlink()
        sys.exit("tla2tools.jar does not match the pinned hash")
    return CACHE


def run(jar: Path, constants: dict[str, str], invariants: list[str]) -> tuple[str | None, str]:
    """Run TLC and return the violated invariant, if any, and the output."""
    with tempfile.TemporaryDirectory() as directory:
        # TLC looks for the configuration next to the module.
        shutil.copy(HERE / "SamlLogin.tla", directory)
        Path(directory, "model.cfg").write_text(
            "SPECIFICATION Spec\nSYMMETRY Symmetry\nCHECK_DEADLOCK FALSE\n"
            "CONSTANTS w1 = w1 w2 = w2\n"
            + "".join(f"CONSTANT {name} = {value}\n" for name, value in constants.items())
            + "".join(f"INVARIANT {name}\n" for name in invariants)
        )
        command = ["java", "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC", "-workers", "auto"]
        command += ["-config", "model.cfg", "SamlLogin.tla"]
        output = subprocess.run(
            command, cwd=directory, capture_output=True, text=True, check=False
        ).stdout
    if violated := re.search(r"Invariant (\w+) is violated", output):
        return violated[1], output
    if "No error has been found" not in output:
        sys.exit(output)
    return None, output


def main() -> int:
    """Run every scenario and report whether each behaved as expected."""
    jar = tlc()
    failures = 0
    for name, changes, invariants, expected in SCENARIOS:
        violated, output = run(jar, BASE | changes, invariants)
        states = re.findall(r"(\d+) distinct states found", output)
        outcome = f"{violated} is violated" if violated else f"{', '.join(invariants)} hold"
        ok = violated == expected
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {outcome} ({states[-1]} states)", flush=True)
        if not ok and violated:
            print(output)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
