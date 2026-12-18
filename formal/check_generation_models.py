from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
manifest_path = root / "models.manifest.json"
if len(sys.argv) != 2:
    sys.exit("Usage: python check_generation_models.py /path/to/tla2tools.jar")

jar = Path(sys.argv[1]).resolve(strict=True)
java = str(Path(os.environ["JAVA_HOME"]) / "bin" / "java") if os.environ.get("JAVA_HOME") else "java"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

cases = []
for entry in manifest["models"]:
    name = entry["name"]
    if not name.startswith("LocalPassPasswordGeneration"):
        continue
    short = name.removeprefix("LocalPassPasswordGeneration")
    deps = entry.get("deps", [])
    routes = entry.get("routes") or ["-"]
    for route in routes:
        cases.append((short, route, "none", "", "PASS", deps))
    for w in entry.get("witnesses", []):
        cases.append((short, w.get("route", "-"), "none", w["invariant"], w["invariant"], deps))
    for f in entry.get("faults", []):
        cases.append((short, f.get("route", "-"), f["fault"], "", f["expect"], deps))

work = Path(tempfile.mkdtemp(prefix="localpass-revision-check-"))


def run(case):
    short, route, fault, witness, expect, deps = case
    label = "-".join(x for x in (short, route, fault, witness) if x)
    here = work / label
    here.mkdir()
    model_name = "LocalPassPasswordGeneration" + short
    (here / f"{model_name}.tla").write_bytes((root / f"{model_name}.tla").read_bytes())
    for dep in deps:
        (here / dep).write_bytes((root / dep).read_bytes())
    cfg = (root / f"{model_name}.cfg").read_text(encoding="utf-8")
    cfg = cfg.replace('"none"', f'"{fault}"')
    if route != "-":
        cfg = re.sub(r'(\bCONSTANT\s+Route\s*=\s*)"[^"]*"', rf'\1"{route}"', cfg)
    if witness:
        cfg = cfg.replace("INVARIANTS ", "INVARIANTS " + witness + " ")
    (here / "test.cfg").write_text(cfg, encoding="utf-8")
    p = subprocess.run(
        [
            java,
            "-Xmx256m",
            "-XX:+UseParallelGC",
            "-XX:TieredStopAtLevel=1",
            f"-Djava.io.tmpdir={here}",
            "-cp",
            str(jar),
            "tlc2.TLC",
            "-workers",
            "1",
            "-deadlock",
            "-config",
            "test.cfg",
            f"{model_name}.tla",
        ],
        cwd=here,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    log = p.stdout
    (here / "result.log").write_text(log, encoding="utf-8")
    if expect == "PASS":
        ok = p.returncode == 0 and "No error has been found" in log
    else:
        ok = (
            p.returncode in (12, 13)
            and re.search(r"(?:Invariant|Action property|property) " + re.escape(expect) + r" is violated", log)
            is not None
        )
    detail = [s for s in log.splitlines() if "states generated," in s or "Error:" in s][:3]
    print(("OK" if ok else "FAIL"), label, p.returncode, *detail, flush=True)
    return ok


print(work, flush=True)
workers = int(os.environ.get("LOCALPASS_TLC_WORKERS") or min(8, max(2, os.cpu_count() or 4)))
with ThreadPoolExecutor(max_workers=workers) as pool:
    results = list(pool.map(run, cases))
print(f"{sum(results)}/{len(results)} checks returned their expected result")
if all(results):
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(0)
sys.exit(1)
