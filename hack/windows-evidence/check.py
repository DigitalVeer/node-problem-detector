"""One-off investigation on disposable GitHub-hosted Windows VMs.

Expected failures are checked against specific symptoms. Each experiment
restores the original files and tests the smallest candidate correction.
"""
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

if sys.platform != 'win32' or os.getenv("VERIFY_RUNNER") != "github-hosted":
    raise SystemExit("Use only on an ephemeral GitHub-hosted Windows runner.")
TMP = Path(os.environ["RUNNER_TEMP"])
DATA = Path(__file__).resolve().parent / "testdata"
LOG = Path("pkg/systemlogmonitor/logwatchers/filelog")
STATS = Path("pkg/systemstatsmonitor")
CFG = Path("config/windows-containerd-monitor-filelog.json")
BASE = TMP / "npd-base.exe"


def run(*args, **kw):
    print("+", *args)
    subprocess.run(args, check=True, **kw)


@contextlib.contextmanager
def changed(path, old, new, count=1):
    src = path.read_bytes()
    if src.count(old) != count:
        raise ValueError(f"Unexpected source in {path}")
    try:
        path.write_bytes(src.replace(old, new))
        yield
    finally:
        path.write_bytes(src)


@contextlib.contextmanager
def add_test(pkg, name):
    path = pkg / name
    with path.open("xb") as out:
        out.write((DATA / name).read_bytes())
    try:
        yield
    finally:
        path.unlink()


def test(pkg, name, fail=(), n=3):
    args = ["go", "test", "-v", "-count="+str(n), "-short", "-timeout=2m",
            "-run", "^"+name+"$", "./"+pkg.as_posix()]
    print("+", *args)
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    log = p.stdout + p.stderr
    print(log)
    result = "FAIL" if fail else "PASS"
    if (p.returncode != int(bool(fail)) or log.count(f"--- {result}: {name} (") != n
            or any(log.count(s) < n for s in fail)):
        raise RuntimeError(f"Missing expected {result} or symptom in {name}")
    print(f"VERIFIED {name} {result} {n}/{n}")


def lookback():
    test(LOG, "TestWatchLookback")
    with changed(Path("pkg/util/helpers_windows.go"), b"time.Duration(ut) * time.Second", b"time.Duration(ut)"):
        print("Only the pre-1416 conversion restored")
        test(LOG, "TestWatchLookback", ('expected: "recent"', '"current"'))

    test(Path("cmd/nodeproblemdetector"), "TestWindowsServiceLoop", n=1)


def parser():
    with add_test(LOG, "windows_containerd_timestamp_test.go"):
        name = "TestWindowsContainerdTimestamp"
        test(LOG, name, ("03:00:00.123", "cannot parse"))
        with changed(CFG, b"15:04:05.999999999Z", b"15:04:05.999999999Z07:00"):
            test(LOG, name)


def physical_memory():
    # MEMORYSTATUSEX has two DWORDs followed by seven DWORDLONGs.
    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32),
                    ("total", ctypes.c_uint64), ("available", ctypes.c_uint64),
                    ("rest", ctypes.c_uint64 * 5)]
    m = MemoryStatus()
    m.length = ctypes.sizeof(m)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)) or not m.total:
        raise RuntimeError("GlobalMemoryStatusEx failed")
    return m.total


def scrape(binary, cfg, label, factor):
    physical = physical_memory()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cmd = [binary, "--hostname-override=test-node", "--enable-k8s-exporter=false",
           "--config.system-stats-monitor="+str(cfg.resolve()), "--port=0",
           "--prometheus-address=127.0.0.1", "--prometheus-port="+str(port)]
    reader = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log)
        try:
            end = time.monotonic()+25
            while time.monotonic() < end and proc.poll() is None:
                try:
                    with reader.open(f"http://127.0.0.1:{port}/metrics", timeout=3) as resp:
                        output = resp.read().decode()
                except OSError:
                    time.sleep(0.3)
                    continue
                states = {}
                for line in output.splitlines():
                    if line.startswith(("memory_bytes_used{", "memory_percent_used{")):
                        print(line)
                    match = re.match(r'^memory_bytes_used\{[^}]*state="(free|used)"[^}]*\}\s+(\S+)', line)
                    if match:
                        states[match[1]] = int(float(match[2]))
                if len(states) == 2:
                    total = sum(states.values())
                    print(f"SCRAPE {label} physical={physical} free={states['free']} used={states['used']} sum={total} ratio={total/physical:.6f}")
                    if total != physical * factor:
                        raise RuntimeError("Unexpected memory ratio")
                    return
                time.sleep(0.3)
            raise RuntimeError("Could not scrape both memory states")
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace")[-4000:])
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def memory():
    config = Path("config/windows-system-stats-monitor.json")
    scrape(BASE, config, "upstream", 1024)
    with add_test(STATS, "memory_gauge_windows_test.go"):
        name = "TestWindowsMemoryBytesTotal"
        test(STATS, name, ("physical=", "Not equal", "sum="))
        with changed(STATS/"memory_collector_windows.go", b")*1024", b")", 2):
            test(STATS, name)
            fixed = TMP/"npd-fixed.exe"
            run("go", "build", "-o", fixed, "./cmd/nodeproblemdetector")
            scrape(fixed, config, "without-multipliers", 1)


def release():
    path = TMP/"node-problem-detector-v1.37.0-windows_amd64.tar.gz"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != "c74f6e7892fca4cf94d0162b0ece4dc4daab9af92eca5c34a0acb7c614dee0ea":
        raise RuntimeError("Unexpected v1.37.0 release hash")
    print("Verified v1.37.0 archive SHA256", digest)
    binary, cfg = TMP/"npd-release.exe", TMP/"release-stats.json"
    with tarfile.open(path) as archive:
        for member, target in [("bin/node-problem-detector.exe",binary),
                               ("config/windows-system-stats-monitor.json",cfg)]:
            if not archive.getmember(member).isfile():
                raise RuntimeError("Expected a regular file")
            target.write_bytes(archive.extractfile(member).read())
    scrape(binary, cfg, "v1.37.0", 1024)


def events():
    probe = TMP/"verify-events.exe"
    run("go", "test", "-c", "-o", probe, "./hack/windows-evidence/testdata/events_test.go")
    original = subprocess.check_output(["tzutil", "/g"], text=True).strip()
    print("Original zone", original)
    failed = []
    try:
        for zone, offset in [("UTC", 0), ("Tokyo Standard Time", 32400), ("SA Pacific Standard Time", -18000)]:
            run("tzutil", "/s", zone)
            run("tzutil", "/g")
            print()
            env = dict(os.environ, EXPECTED_OFFSET=str(offset), NPD_BINARY=str(BASE),
                       WINDOWS_LOG_CONFIG=str(CFG.resolve()))
            result = subprocess.run([probe, "-test.v", "-test.timeout=2m"], env=env)
            if result.returncode:
                failed.append(zone)
    finally:
        run("tzutil", "/s", original)
        if subprocess.check_output(["tzutil", "/g"], text=True).strip() != original:
            raise RuntimeError("Failed to restore zone")
        print("Restored zone", original)
    if failed:
        raise RuntimeError("Unexpected results in "+str(failed))


def inventory():
    # Report the existing test surface separately from the two bug experiments.
    run("git", "diff", "--exit-code")
    result = subprocess.run(["go", "test", "-json", "-count=1", "-short", "-timeout=2m", "./..."],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    output = {}
    counts = {"pass": 0, "fail": 0, "skip": 0}
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            print(line[:240])
            continue
        action = row.get("Action")
        if action == "output" and row.get("Test"):
            key = (row["Package"],row["Test"])
            output[key] = (output.get(key, "") + row["Output"])[-1600:]
        if action not in counts:
            continue
        if not row.get("Test"):
            counts[action] += 1
            print("PACKAGE", action, row.get("Package"), row.get("Elapsed",0))
        elif action == "fail" or row["Test"] in ["TestWatchLookback","TestWindowsServiceLoop","TestMemoryCollector","TestShippedConfigs"]:
            print("TEST",action,row.get("Package"),row["Test"])
            if action == "fail":
                print(output.get((row["Package"],row["Test"]), ""))
    print("INVENTORY",counts,"go test exit",result.returncode)
    if counts["pass"] + counts["fail"] == 0:
        raise RuntimeError("Missing test results")


{"lookback":lookback, "memory":memory, "parser":parser, "events":events,
 "release":release, "inventory":inventory}[sys.argv[1]]()
