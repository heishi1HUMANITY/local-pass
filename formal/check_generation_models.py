from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import os, re, subprocess, tempfile, sys

root = Path(__file__).resolve().parent
work = Path(tempfile.mkdtemp(prefix="localpass-revision-check-"))
if len(sys.argv) != 2:
    sys.exit("Usage: python check_generation_models.py /path/to/tla2tools.jar")
jar = Path(sys.argv[1]).resolve(strict=True)
java = str(Path(os.environ["JAVA_HOME"])/"bin"/"java") if os.environ.get("JAVA_HOME") else "java"
cases = []
def add(name, route, fault="none", witness="", expect="PASS"):
    cases.append((name, route, fault, witness, expect))
for r in ("pc","editor","browser"):
    add("Flow",r)
    for w in (() if r == "editor" else ("NoEditedHandoff","NoConfirmedPair")):
        add("Flow",r,witness=w,expect=w)
for w in ("NoPartialAbort","NoLostHandoff"):
    add("Flow","pc",witness=w,expect=w)
for k,v in dict(deferRevoke="RevocationClearsCustody",gesture="ArmedWithConsent",admission="ArmedWithConsent",floor="StrongOutput",rng="StrongOutput",
                vault="Custody",clipboard="Custody",disk="Custody",cache="Custody",account="FirstWriteBound",
                navigation="FirstWriteBound",captureTarget="CaptureBound",revoked="CaptureBound",oldValue="CaptureBound",
                secondTarget="SecondWriteBound",skipConfirmation="CompletePlacement",partialRetry="NoUndoExposure",replay="OnePlacement").items():
    add("Flow","pc",k,expect=v)
add("Write","-")
for w in ("NoRejectedTwinCommit","NoEditedCommit"):
    add("Write","-",witness=w,expect=w)
for k in ("noBiometric","sameValue","foreignTwin","staleEdit","outcome","version","earlyWrite","afterClose"):
    add("Write","-",k,expect="EveryWriteAuthorized")
add("Write","-","losePrevious",expect="RecoverableReplacement")
for w in ("NoCreateConflict","NoReplaceMissing","NoDuplicateReject","NoOverflowReject"):
    add("Write","-",witness=w,expect=w)
for fault, prop in (("wrongMode","CompatibleWrites"),("overflowWrite","CompatibleWrites"),("evictAnchor","RecoverableReplacement")):
    add("Write","-",fault,expect=prop)
for r in ("pc","editor","browser"):
    add("Save",r)
    for w in (("NoGeneratedCommit","NoStaleAtHandoff") if r == "editor" else ("NoGeneratedCommit","NoEditedCommit")):
        add("Save",r,witness=w,expect=w)
for w in ("NoConflictAfterHandoff","NoCapacityAfterHandoff"):
    add("Save","pc",witness=w,expect=w)
for f in ("mixTarget","mixValue"):
    add("Save","pc",f,expect="StoredMatchesHandoff")
def run(case):
    name,route,fault,witness,expect=case
    label="-".join(x for x in case[:4] if x)
    here=work/label
    here.mkdir()
    name="LocalPassPasswordGeneration"+name
    (here/(name+".tla")).write_bytes((root/(name+".tla")).read_bytes())
    if name == "LocalPassPasswordGenerationSave":
        for dep in ("LocalPassPasswordGenerationFlow.tla","LocalPassPasswordGenerationWrite.tla"):
            (here/dep).write_bytes((root/dep).read_bytes())
    cfg=(root/(name+".cfg")).read_text().replace('"none"', f'"{fault}"').replace('"pc"', f'"{route}"')
    if witness:
        cfg=cfg.replace("INVARIANTS ", "INVARIANTS "+witness+" ")
    (here/"test.cfg").write_text(cfg)
    p=subprocess.run([java,"-Xmx256m","-XX:+UseParallelGC","-XX:TieredStopAtLevel=1",f"-Djava.io.tmpdir={here}","-cp",jar,"tlc2.TLC","-workers","1","-deadlock","-config","test.cfg",name+".tla"],cwd=here,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors="replace")
    log=p.stdout
    (here/"result.log").write_text(log,encoding="utf-8")
    ok=(p.returncode==0 and "No error has been found" in log) if expect=="PASS" else (p.returncode in (12,13) and re.search(r"(?:Invariant|property) "+expect+r" is violated",log) is not None)
    detail=[s for s in log.splitlines() if "states generated," in s or "Error:" in s][:3]
    print(("OK" if ok else "FAIL"), label, p.returncode, *detail, flush=True)
    return ok
print(work, flush=True)
workers = int(os.environ.get("LOCALPASS_TLC_WORKERS") or min(8, max(2, os.cpu_count() or 4)))
with ThreadPoolExecutor(max_workers=workers) as pool:
    results=list(pool.map(run,cases))
print(f"{sum(results)}/{len(results)} checks returned their expected result")
if all(results):
    import shutil
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(0)
sys.exit(1)
