#!/usr/bin/env python3
"""Transaction vocabulary contract: r/w/n/re/we accepted, t rejected closed.

The unmutated lane must pass, which proves every kind in the committed selection
is handled. Then one synthetic t transaction is appended to the first record; the
lane must exit 2 naming both the source path and the record index, and it must do
so before any adapter child runs or any pass is counted.
"""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent
runner = str(pathlib.Path(sys.argv[1]).resolve())

with tempfile.TemporaryDirectory() as temporary:
    copied = pathlib.Path(temporary) / "vectors"
    shutil.copytree(root, copied)

    def run():
        return subprocess.run([sys.executable, str(copied / "run_vectors.py"), "--runner", runner],
                              capture_output=True, text=True, timeout=120)

    clean = run()
    if clean.returncode != 0:
        raise RuntimeError("unmutated lane did not pass: " + clean.stdout + clean.stderr)

    selected_path = copied / "selected.json"
    entries = json.loads(selected_path.read_text())
    entries[0]["test"]["transactions"].append(["t", 0])
    data = json.dumps(entries).encode()
    selected_path.write_bytes(data)
    manifest_path = copied / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["selected"]["sha256"] = hashlib.sha256(data).hexdigest()
    manifest_path.write_text(json.dumps(manifest))

    mutated = run()
    source, index = entries[0]["source"], str(entries[0]["index"])
    if mutated.returncode != 2:
        raise RuntimeError("t transaction was not an infrastructure error: "
                           + mutated.stdout + mutated.stderr)
    if "unhandled transaction 't'" not in mutated.stderr:
        raise RuntimeError("t rejection is unnamed: " + mutated.stderr)
    if source not in mutated.stderr or index not in mutated.stderr:
        raise RuntimeError("t rejection does not name source and index: " + mutated.stderr)
    if '"status": "pass"' in mutated.stdout:
        raise RuntimeError("a pass was counted before the t transaction was rejected")

print("vector_transactions: PASS (r/w/n/re/we accepted; t rejected with source and index)")
