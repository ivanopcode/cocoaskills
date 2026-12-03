"""Qualify a native profile build, dispatch and tamper refusal with the job's installed SDK."""

from pathlib import Path
import subprocess
import sys
import tempfile

from candidate_consumption import Observation, read_junit


NODE = "tests/test_agent_profiles.py::test_compiled_profile_exec"
RESULTS = Path("csk-profile-go-results.xml")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="csk-profile-go-") as scratch:
        process = subprocess.run([
            sys.executable, "-m", "pytest", "-q", NODE,
            f"--basetemp={scratch}/pytest", f"--junitxml={RESULTS}",
        ])
    if process.returncode:
        return process.returncode
    outcomes = read_junit(RESULTS)
    if outcomes != (Observation(NODE, "passed"),):
        print(f"Expected one passing {NODE}, observed {outcomes}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
