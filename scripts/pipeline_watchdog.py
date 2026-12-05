"""Unattended supervisor for the repository-level dataset run (Windows host).

Runs the remaining pipeline to the end and repairs what usually breaks it::

    python scripts/pipeline_watchdog.py            # resumes from data/codebase/run/state.json

Phases: ``verify`` (Docker-verify every queued spec) -> ``triage`` (one retry
pass over advisories whose clone/diff failed transiently, verifying any new
specs) -> ``finalize`` (3-run flakiness check + ``pip freeze`` backfill) ->
``enrich`` (final pass adding the human-written advisory context) -> ``done``.
The enricher also runs alongside in ``--loop`` mode during the whole run.

Every ``CHECK_S`` seconds it checks, and fixes without asking:

* **Docker down** (crash, update, sleep): start Docker Desktop; after a long
  outage restart WSL and Docker. The harvester itself pauses while Docker is
  down, so no task is mis-recorded.
* **Disk**: Docker's disk image on E: grows but never shrinks on its own. The
  build cache is trimmed to its cap every 90 s (keeping a warm floor), and a
  guard thread stops the builds the moment E: drops below
  ``COMPACT_AT_FREE_GB``; the image is then compacted with diskpart (the user
  approves a UAC prompt) and the run resumes.
* **Harvester crashed / exited with work left**: restart it. **Stuck** (no
  ledger progress for ``STALL_MIN`` minutes while Docker and the network are
  up): kill its process tree and restart.
* **Network down**: the harvester waits on its own; the watchdog only logs it.

Progress, rate and ETA go to ``data/codebase/run/watchdog.log`` and
``status.json``; ``DONE`` is written at the end.
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / "data" / "codebase" / "run"
LEDGER = ROOT / "data" / "codebase" / "ledger.json"
STATE = RUN / "state.json"
PY = sys.executable

DOCKER_HOME = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "DockerDesktop"
DOCKER_DESKTOP = DOCKER_HOME / "Docker Desktop.exe"
VHDX = Path(r"E:\Docker Images\DockerDesktopWSL\disk\docker_data.vhdx")
DOCKER_DRIVE = "E:\\"
DATA_MOUNT = "/mnt/docker-desktop-disk"

# Builds are bound by pip's one-download-at-a-time fetching, not CPU, memory or
# the link: at 12 workers the VM was ~87% idle with 2.3 GB available and the
# builds used 15 MB/s of a link that still gave a single extra stream 25 MB/s.
# Builds wait on pip's one-file-at-a-time downloads, so more of them in
# parallel use more of the link. 2026-11-13: VM has 12 GB (9.5 GB free, CPU
# 84% idle) and E: has ~180 GB free, so the earlier 12-worker cap (set when
# E: had no room for a start-up burst) no longer applies.
# Measured 2026-11-13: 20 workers gave ~183 tasks/h; 28 saturated the NVMe
# disk (queue length ~65) and fell to ~80/h, so 20 is the fastest setting.
# 2026-11-13 22:50: the 12 GB WSL VM left Windows ~3 GB, so Windows paged the
# VM out (7.9 GB modified pages, commit 33/40 GB) and builds crawled. WSL is
# now capped at 8 GB. The harvester pool has VERIFY_WORKERS threads, but how
# many build at once is a live limit (LIMIT_FILE) adapted to free memory, so
# light tasks run wide and heavy ones never push the VM or Windows to swap.
VERIFY_WORKERS = 14
LIMIT_START = 5
LIMIT_MIN = 3
LIMIT_MAX = 10                               # disk: ~5 GB in-flight per heavy build
VM_LOW_MB, VM_HIGH_MB = 900, 2000           # VM "available" band (VM is 6 GB since 2026-11-14 00:07)
HOST_LOW_GB, HOST_HIGH_GB = 0.3, 0.8        # Windows available: emergency floor only
# Paging is what slows the run, so Windows is judged by hard page reads/s
# (memory read back from disk): ~28/s is normal background; cut above 150.
PAGE_READS_HIGH, PAGE_READS_LOW = 150, 60
SWAP_RISE_MB = 200                          # VM swap growth that counts as paging
# User rule (2026-11-13): the build cache may grow to 150 GB and must never
# cross it. In practice heavy tasks (mlflow etc.) hold ~70 GB of in-flight
# build data on top of the cache, and cache 130 + 70 overflowed E:, so each
# disk shrink killed those tasks before they could finish. Keep the cache
# at 75-90 GB (well inside the cap) so the builds have room.
# 2026-11-14 15:25: the queue's tail is heavy ML projects (~5 GB per build);
# 14 builds + a 90 GB cache refilled E: within ~15 min of every compaction.
CACHE_GB = 50
TRIM_AT_USED_GB = 60
SOFT_TRIM_FREE_GB = 30          # E: below this: trim the cache harder first
CHECK_S = 30
STATUS_EVERY_S = 600
FSTRIM_EVERY_S = 900
RESERVED_CACHE_GB = 50              # prune never goes below this
# A heavy task (mlflow etc.) can legitimately take well over an hour: build
# (up to 40 min) plus 3 before + 3 after test runs. With every worker on such
# tasks nothing reaches the ledger for a long time; a 40-minute stall limit
# killed them just before they finished, over and over.
STALL_MIN = 150
# Docker's disk image never gives space back by itself and can grow by tens
# of GB in minutes, so when E: gets low the builds stop at once and the image
# is compacted (diskpart, which needs the user's UAC approval), then resumed.
COMPACT_AT_FREE_GB = 15
DISK_ALARM = threading.Event()
CURRENT = {"work": None}                  # the running phase child, for the guard thread
MAX_IDLE_RESTARTS = 3       # verify runs in a row that make no progress -> move on

# Windows resolves a child's executable on *this* process's PATH, so the
# Docker CLI must be on our own PATH, not only on the children's.
os.environ["PATH"] = str(DOCKER_HOME / "resources" / "bin") + os.pathsep + os.environ.get("PATH", "")
ENV = dict(os.environ)
ENV["PYTHONUNBUFFERED"] = "1"
# Repository build contexts (~0.3 GB each) go to their own folder under the
# user's Temp on C:, which has the free space; E: is kept for the Docker disk
# image, the ledger and the tasks. Contexts orphaned by killed builds are
# deleted after a few hours (see clean_tmp).
TMP = Path(os.environ.get("TEMP", str(ROOT / "data"))) / "cse_pipeline"
TMP.mkdir(parents=True, exist_ok=True)
ENV["TEMP"] = ENV["TMP"] = str(TMP)
ENV["PYTHONIOENCODING"] = "utf-8"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def log(msg: str):
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    print(line, flush=True)
    with open(RUN / "watchdog.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def run(cmd, timeout=600) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV,
                              creationflags=NO_WINDOW, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def load_state() -> dict:
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {"phase": "verify", "idle_restarts": 0, "restarts": 0, "docker_restarts": 0,
            "stall_kills": 0, "pauses": 0, "started": time.time()}


def save_state(st: dict):
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2), encoding="utf-8")
    tmp.replace(STATE)


def ledger_counts() -> collections.Counter:
    for _ in range(5):
        try:
            led = json.loads(LEDGER.read_text(encoding="utf-8"))
            return collections.Counter(v.get("status") for v in led.values())
        except (OSError, ValueError):
            time.sleep(2)
    return collections.Counter()


# ---- health checks ------------------------------------------------------------

def docker_up() -> bool:
    return run(["docker", "info"], timeout=60).returncode == 0


def network_up() -> bool:
    try:
        socket.create_connection(("github.com", 443), timeout=5).close()
        return True
    except OSError:
        return False


def disk_used_inside_gb() -> float | None:
    r = run(["wsl", "-d", "docker-desktop", "df", "-B1", DATA_MOUNT], timeout=60)
    try:
        return int(r.stdout.split("\n")[1].split()[2]) / 1e9
    except (IndexError, ValueError):
        return None


def vm_available_mb() -> int | None:
    r = run(["wsl", "-d", "docker-desktop", "free", "-m"], timeout=60)
    try:
        return int(r.stdout.splitlines()[1].split()[6])
    except (IndexError, ValueError):
        return None


def headroom_gb() -> tuple[float, float, float | None]:
    """Free space on E: plus what the disk image can reuse internally."""
    free = shutil.disk_usage(DOCKER_DRIVE).free / 1e9
    used = disk_used_inside_gb()
    vhdx = VHDX.stat().st_size / 1e9 if VHDX.exists() else 0.0
    reusable = max(0.0, vhdx - used) if used is not None else 0.0
    return free + reusable, free, used


def clean_tmp(max_age_h: float = 3.0):
    """Remove build contexts left behind by builds that were killed."""
    cutoff = time.time() - max_age_h * 3600
    for d in TMP.glob("cse_*"):
        try:
            if d.stat().st_mtime < cutoff:
                shutil.rmtree(d, onerror=lambda f, p, e: (os.chmod(p, 0o700), f(p)))
        except OSError:
            pass


LIMIT_FILE = RUN / "max_active"
_mem = {"swap": None, "last_up": 0.0}


def _vm_mem() -> tuple[int | None, int | None]:
    """(available MB, swap used MB) inside Docker's VM."""
    r = run(["wsl", "-d", "docker-desktop", "free", "-m"], timeout=60)
    try:
        lines = r.stdout.splitlines()
        return int(lines[1].split()[6]), int(lines[2].split()[2])
    except (IndexError, ValueError):
        return None, None


def _page_reads() -> float | None:
    """Windows hard page reads per second, averaged over ~4 s."""
    r = run(["powershell", "-NoProfile", "-Command",
             r"(Get-Counter '\Memory\Page Reads/sec' -SampleInterval 2 -MaxSamples 2)"
             ".CounterSamples | Measure-Object CookedValue -Average | "
             "ForEach-Object { [math]::Round($_.Average, 1) }"], timeout=60)
    try:
        return float(r.stdout.strip().splitlines()[-1].replace(",", ""))
    except (IndexError, ValueError):
        return None


def adjust_limit():
    """Lower the live build limit at once when memory runs short or swapping
    starts; raise it by one at most every 3 minutes when there is room."""
    import psutil

    try:
        limit = int(LIMIT_FILE.read_text().strip())
    except (OSError, ValueError):
        limit = LIMIT_START
    avail, swap = _vm_mem()
    host = psutil.virtual_memory().available / 1e9
    raw = _page_reads()
    # Smooth: a single spike (another app loading) must not cut builds.
    if raw is not None:
        prev = _mem.get("reads")
        _mem["reads"] = raw if prev is None else 0.6 * prev + 0.4 * raw
    reads = None if _mem.get("reads") is None else round(_mem["reads"], 1)
    prev_swap = _mem["swap"]
    if swap is not None:
        _mem["swap"] = swap
    if avail is None:
        return limit
    swapping = prev_swap is not None and swap is not None and swap - prev_swap > SWAP_RISE_MB
    new = limit
    # Measured 23:16-23:22: Windows page reads spiked to ~177/s even at 3
    # builds, so Windows paging comes from the VM's fixed 8 GB plus the user's
    # apps, not from the build count; and VM swap grows when one test
    # container hits its own 2 GB cap. Throttling on either only cost speed.
    # The build count follows memory inside the VM; Windows only has an
    # emergency floor. Both are still logged.
    # ...but at higher counts the builds do push Windows into paging (smoothed
    # page reads 290/s at 11 builds vs <80/s at 5-10), so page reads act as a
    # ceiling: step down above 250/s, grow only while below 120/s.
    if avail < VM_LOW_MB or host < HOST_LOW_GB:
        new = max(LIMIT_MIN, limit - 2)
    # 00:12: with WSL capped at 6 GB, vmmemWSL sits at ~5.6 GB whatever the
    # builds do (Linux does not hand freed memory back to Windows), so the cap
    # is what protects Windows; Windows paging now comes from its own side
    # (Chrome, Claude, ~6 GB of system/driver memory) and throttling builds on
    # it only cost speed. Page reads are still logged; builds follow the VM.
    elif avail > VM_HIGH_MB and time.time() - _mem["last_up"] > 120:
        new = min(LIMIT_MAX, limit + 1)
        _mem["last_up"] = time.time()
    new = min(new, LIMIT_MAX)
    if new != limit or not LIMIT_FILE.exists():
        LIMIT_FILE.write_text(str(new))
        if new != limit:
            log(f"concurrency {limit} -> {new} (VM available {avail} MB, VM swap {swap} MB, "
                f"Windows available {host:.1f} GB, page reads {reads}/s)")
    return new


def ensure_discard():
    """Each task builds and deletes a 1-2 GB image (~140 GB of churn an hour).
    Docker mounts its data disk without ``discard``, so deleted blocks are
    not released and the disk image on E: grew 14 GB in 20 minutes with the
    data inside flat. With ``discard`` the image reuses freed space at once.
    The option is lost whenever Docker restarts, so re-apply it each check."""
    r = run(["wsl", "-d", "docker-desktop", "grep", DATA_MOUNT, "/proc/mounts"], timeout=60)
    if r.returncode == 0 and r.stdout and "discard" not in r.stdout:
        m = run(["wsl", "-d", "docker-desktop", "-u", "root", "mount", "-o", "remount,discard",
                 DATA_MOUNT], timeout=60)
        log("re-applied discard on Docker's data disk" if m.returncode == 0
            else f"could not re-apply discard: {(m.stderr or m.stdout).strip()[:200]}")
        fstrim()


def fstrim():
    r = run(["wsl", "-d", "docker-desktop", "-u", "root", "fstrim", DATA_MOUNT], timeout=900)
    if r.returncode != 0:
        log(f"fstrim failed: {(r.stderr or r.stdout).strip()[:200]}")


def trim_cache(gb: int):
    # --max-used-space counts leftovers of killed builds too; on its own it
    # once pruned the cache from 37 GB to 1.3 GB. The reserved floor keeps
    # the warm part of the cache whatever else is using the disk.
    run(["docker", "builder", "prune", "-f", "--max-used-space", f"{gb}gb",
         "--reserved-space", f"{RESERVED_CACHE_GB}gb"], timeout=900)


def _gb(size: str) -> float:
    units = {"B": 1e-9, "kB": 1e-6, "KB": 1e-6, "MB": 1e-3, "GB": 1.0, "TB": 1e3}
    for u in sorted(units, key=len, reverse=True):
        if size.endswith(u):
            try:
                return float(size[: -len(u)]) * units[u]
            except ValueError:
                return 0.0
    return 0.0


def build_cache_gb() -> float | None:
    """Size of BuildKit's cache alone (the user's 50/80 rule is about this,
    not about task images or in-flight build data)."""
    r = run(["docker", "system", "df", "--format", "{{.Type}}|{{.Size}}"], timeout=180)
    for line in r.stdout.splitlines():
        kind, _, size = line.partition("|")
        if kind.strip() == "Build Cache":
            return _gb(size.strip())
    return None


def remove_stale_task_images(max_age_min: int = 90):
    """Task images left by builds that were killed (the grader removes its own
    image when a verification ends). No verification runs anywhere near 90
    minutes, so older ``cse_cb_*`` images are never in use."""
    r = run(["docker", "images", "--filter", "reference=cse_cb_*", "--format",
             "{{.ID}}|{{.CreatedAt}}"], timeout=120)
    cutoff = time.time() - max_age_min * 60
    stale = []
    for line in r.stdout.splitlines():
        iid, _, created = line.partition("|")
        try:
            t = datetime.strptime(created.strip()[:19], "%Y-%m-%d %H:%M:%S").timestamp()
        except (ValueError, OSError, OverflowError):   # e.g. a 0001-01-01 date on Windows
            continue
        if t < cutoff:
            stale.append(iid.strip())
    if stale:
        run(["docker", "rmi", "-f", *stale], timeout=600)
        log(f"removed {len(stale)} leftover task images older than {max_age_min} min")


def skip_repeat_victims(st: dict, limit: int = 2):
    """Tasks that were mid-build at ``limit`` compactions are too big for this
    machine (multi-GB ML builds): they refill E: every time they restart and
    would loop forever. Record them as ``too_large`` instead of re-queuing."""
    try:
        running = json.loads((RUN / "running.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    hits = st.setdefault("compaction_victims", {})
    skip = []
    for cid in running:
        hits[cid] = hits.get(cid, 0) + 1
        if hits[cid] >= limit:
            skip.append(cid)
    if skip:
        sys.path.insert(0, str(ROOT / "scripts"))
        import harvest_codebase as hv
        for cid in skip:
            hv.update_ledger(cid, {"status": "too_large", "vts": time.time(),
                                   "note": f"killed by {hits[cid]} disk compactions"})
        log(f"skipped {len(skip)} task(s) too large for this machine: {', '.join(skip)}")


def compact_disk():
    """Stop Docker, compact its disk image with diskpart (UAC prompt for the
    user), start Docker again."""
    free = shutil.disk_usage(DOCKER_DRIVE).free / 1e9
    log(f"E: free {free:.1f} GB, disk image {VHDX.stat().st_size / 1e9:.1f} GB: compacting "
        "(waiting for the user's UAC approval)")
    run(["docker", "container", "prune", "-f"], timeout=300)
    run(["docker", "image", "prune", "-af"], timeout=600)
    trim_cache(CACHE_GB)
    fstrim()
    run(["docker", "desktop", "stop"], timeout=300)
    run(["wsl", "--shutdown"], timeout=180)
    script, logf = TMP / "compact.txt", TMP / "compact.log"
    script.write_text("\n".join([f'select vdisk file="{VHDX}"', "attach vdisk readonly",
                                 "compact vdisk", "detach vdisk", "exit", ""]),
                      encoding="ascii")
    for attempt in range(1, 4):
        logf.unlink(missing_ok=True)
        r = run(["powershell", "-NoProfile", "-Command",
                 "$p = Start-Process cmd -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
                 f"-ArgumentList '/c','diskpart /s {script} > {logf} 2>&1'; exit $p.ExitCode"],
                timeout=6 * 3600)
        out = logf.read_text(errors="replace") if logf.exists() else ""
        if "successfully compacted" in out:
            break
        log(f"compaction attempt {attempt} did not complete: "
            f"{(r.stderr or out).strip()[-200:]}; retrying in 10 min")
        time.sleep(600)
    log(f"compacted: disk image {VHDX.stat().st_size / 1e9:.1f} GB, "
        f"E: free {shutil.disk_usage(DOCKER_DRIVE).free / 1e9:.1f} GB; starting Docker")
    start_docker()


def disk_guard():
    """Every few seconds: stop the builds the moment E: gets low. The main loop
    checks only every 30 s, and a burst of builds wrote 20 GB in 3 minutes."""
    while True:
        try:
            free = shutil.disk_usage(DOCKER_DRIVE).free / 1e9
            if free < COMPACT_AT_FREE_GB and not DISK_ALARM.is_set():
                DISK_ALARM.set()
                w = CURRENT["work"]
                if w is not None and w.alive():
                    log(f"E: down to {free:.1f} GB: stopping builds for a compaction")
                    w.kill()
        except Exception as exc:                 # never let the guard die
            log(f"disk guard error: {exc}")
        time.sleep(5)


def start_docker():
    # Docker's own CLI starts the GUI app properly; launching the .exe from
    # this windowless process did not bring the engine back on 2026-10-25.
    r = run(["docker", "desktop", "start", "--timeout", "300"], timeout=360)
    if r.returncode != 0 and DOCKER_DESKTOP.exists():
        subprocess.Popen(["cmd", "/c", "start", "", str(DOCKER_DESKTOP)], env=ENV,
                         creationflags=NO_WINDOW)


def restart_docker_hard():
    log("restarting Docker Desktop and WSL")
    run(["docker", "desktop", "stop"], timeout=180)
    run(["taskkill", "/IM", "Docker Desktop.exe", "/F"], timeout=60)
    run(["wsl", "--shutdown"], timeout=180)
    time.sleep(10)
    start_docker()


# ---- child processes ---------------------------------------------------------

class Child:
    def __init__(self, name: str, args: list[str]):
        self.name, self.args, self.proc, self.started = name, args, None, 0.0
        self.adopted = None                       # psutil.Process left by a previous watchdog

    def adopt(self) -> bool:
        """Take over a matching process a previous watchdog started, so
        restarting the watchdog never kills in-flight builds."""
        import psutil

        for pr in psutil.process_iter(["pid", "cmdline"]):
            cmd = " ".join(pr.info.get("cmdline") or [])
            if self.args[0].replace("/", "\\") in cmd.replace("/", "\\") and pr.pid != os.getpid()                     and all(a in cmd for a in self.args[1:2]):
                self.adopted = pr
                log(f"adopted running {self.name} (pid {pr.pid})")
                return True
        return False

    def start(self):
        out = open(RUN / f"{self.name}.log", "a", encoding="utf-8")
        out.write(f"\n===== {datetime.now():%Y-%m-%d %H:%M:%S} start: {' '.join(self.args)}\n")
        out.flush()
        self.proc = subprocess.Popen([PY, "-u", *self.args], cwd=ROOT, env=ENV, stdout=out,
                                     stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
        self.started = time.time()
        log(f"started {self.name} (pid {self.proc.pid})")

    def alive(self) -> bool:
        if self.adopted is not None:
            return self.adopted.is_running() and self.adopted.status() != "zombie"
        return self.proc is not None and self.proc.poll() is None

    @property
    def pid(self) -> int:
        return self.adopted.pid if self.adopted is not None else self.proc.pid

    @property
    def returncode(self):
        return None if self.adopted is not None else self.proc.returncode

    def kill(self):
        if self.alive():
            run(["taskkill", "/PID", str(self.pid), "/T", "/F"], timeout=60)
            log(f"killed {self.name} (pid {self.pid})")


def harvester_args(phase: str) -> list[str]:
    common = ["--disk-path", DOCKER_DRIVE, "--min-free-gb", "2",
              "--cache-gb", str(TRIM_AT_USED_GB), "--trim-every", "20", "--stagger", "10",
              "--limit-file", str(LIMIT_FILE)]
    if phase == "verify":
        return ["scripts/harvest_codebase.py", "--verify-only",
                "--verify-workers", str(VERIFY_WORKERS), *common]
    return ["scripts/harvest_codebase.py", "--triage-batch", "500", "--verify", "--workers", "16",
            "--verify-workers", str(VERIFY_WORKERS), *common]


# ---- main loop ------------------------------------------------------------------

def main():
    RUN.mkdir(parents=True, exist_ok=True)
    (RUN / "watchdog.pid").write_text(str(os.getpid()))
    st = load_state()
    log(f"watchdog up, phase={st['phase']}")
    work = None                                   # the phase's main child
    enricher = Child("enrich", ["scripts/enrich_codebase_tasks.py", "--loop"])
    docker_down_since = None
    last_status = last_trim = last_soft_trim = 0.0
    last_progress = time.time()
    last_ledger_mtime = LEDGER.stat().st_mtime if LEDGER.exists() else 0.0
    history = collections.deque(maxlen=200)       # (time, decided count) for the rate
    start_queue = None
    # Keep builds a previous watchdog left running instead of restarting them.
    if st["phase"] in ("verify", "triage"):
        cand = Child("harvest", harvester_args(st["phase"]))
        if cand.adopt():
            work = cand
    enricher.adopt()
    if not any(t.name == "disk_guard" for t in threading.enumerate()):
        threading.Thread(target=disk_guard, name="disk_guard", daemon=True).start()

    while st["phase"] != "done":
        now = time.time()
        CURRENT["work"] = work

        # Docker -------------------------------------------------------------
        if docker_up():
            if docker_down_since is not None:
                log(f"docker back after {(now - docker_down_since) / 60:.1f} min")
            docker_down_since = None
        else:
            if docker_down_since is None:
                docker_down_since = now
                log("docker down: starting Docker Desktop")
                start_docker()
            elif now - docker_down_since > 12 * 60 and st["docker_restarts"] < 20:
                st["docker_restarts"] += 1
                restart_docker_hard()
                docker_down_since = now
            time.sleep(CHECK_S)
            continue

        net = network_up()

        # Memory: adapt how many builds run at once ---------------------------
        limit = adjust_limit()

        # Disk ---------------------------------------------------------------
        ensure_discard()
        if now - last_trim > FSTRIM_EVERY_S:
            fstrim()
            last_trim = now
        cache = build_cache_gb()
        if cache is not None and cache >= TRIM_AT_USED_GB:
            log(f"build cache {cache:.0f} GB reached {TRIM_AT_USED_GB} GB: trimming to "
                f"{CACHE_GB} GB")
            trim_cache(CACHE_GB)
            fstrim()
        free = shutil.disk_usage(DOCKER_DRIVE).free / 1e9
        inside = disk_used_inside_gb()
        slack = (VHDX.stat().st_size / 1e9 - inside) if inside is not None else 0.0
        # Free space on E: alone is misleading: the disk image reuses its own
        # freed space, so only trim when that room is nearly used up too.
        if (COMPACT_AT_FREE_GB <= free < SOFT_TRIM_FREE_GB and slack < 20
                and now - last_soft_trim > 600):
            # Try to make room without stopping builds before the hard guard.
            log(f"E: free {free:.1f} GB: trimming the cache to 50 GB without stopping builds")
            run(["docker", "builder", "prune", "-f", "--max-used-space", "50gb",
                 "--reserved-space", "50gb"], timeout=900)
            remove_stale_task_images(45)
            fstrim()
            last_soft_trim = time.time()
        if DISK_ALARM.is_set() or free < COMPACT_AT_FREE_GB:
            if work is not None:
                work.kill()                      # the guard thread has usually done this
            st["compactions"] = st.get("compactions", 0) + 1
            skip_repeat_victims(st)
            save_state(st)
            compact_disk()
            # When the image is genuinely full of cache, compacting frees
            # nothing and would ask for UAC again at once. Wait instead
            # (builds stay stopped) until the user frees space on E:.
            if shutil.disk_usage(DOCKER_DRIVE).free / 1e9 < COMPACT_AT_FREE_GB + 10:
                log(f"compaction freed too little: waiting for free space on E: "
                    f"(need {COMPACT_AT_FREE_GB + 10} GB)")
                while shutil.disk_usage(DOCKER_DRIVE).free / 1e9 < COMPACT_AT_FREE_GB + 10:
                    time.sleep(CHECK_S)
                log(f"E: free {shutil.disk_usage(DOCKER_DRIVE).free / 1e9:.1f} GB: resuming")
            DISK_ALARM.clear()
            last_progress = time.time()
            continue                             # next pass: Docker check, then resume
        c_free = shutil.disk_usage("C:\\").free / 1e9
        if c_free < 5:
            log(f"C: has only {c_free:.1f} GB free: check that Docker's disk image is still on E:")

        # Enricher runs alongside everything until the final pass -------------
        if st["phase"] in ("verify", "triage", "finalize") and not enricher.alive():
            enricher.start()

        # Phase work -----------------------------------------------------------
        c = ledger_counts()
        queued = c.get("spec_written", 0)
        if start_queue is None:
            start_queue = queued
        if work is None or not work.alive():
            if work is not None:
                log(f"{work.name} exited with code {work.returncode}")
            phase = st["phase"]
            if phase == "verify":
                if queued == 0:
                    st["phase"] = "triage"; work = None
                else:
                    before = st.get("queue_at_start", queued + 1)
                    st["idle_restarts"] = st["idle_restarts"] + 1 if (work and queued >= before) else 0
                    if st["idle_restarts"] >= MAX_IDLE_RESTARTS:
                        log(f"{queued} specs still queued after {MAX_IDLE_RESTARTS} runs without "
                            "progress (persistent fetch/network failures): moving on")
                        st["phase"] = "triage"; work = None
                    else:
                        st["queue_at_start"] = queued
                        if work is not None:
                            st["restarts"] += 1
                        work = Child("harvest", harvester_args("verify")); work.start()
            elif phase == "triage":
                if st.get("triage_done"):
                    st["phase"] = "finalize"; work = None
                else:
                    st["triage_done"] = True
                    work = Child("harvest", harvester_args("triage")); work.start()
            elif phase == "finalize":
                if st.get("finalize_runs", 0) >= 2 or st.get("finalize_ok"):
                    st["phase"] = "enrich"; work = None
                elif work is not None and work.name == "finalize" and work.returncode == 0:
                    st["finalize_ok"] = True
                    work = None
                else:
                    st["finalize_runs"] = st.get("finalize_runs", 0) + 1
                    work = Child("finalize", ["scripts/finalize_codebase_tasks.py",
                                              "--workers", "6"]); work.start()
            elif phase == "enrich":
                if work is not None and work.name == "enrich_final":
                    st["phase"] = "done"
                else:
                    enricher.kill()
                    work = Child("enrich_final", ["scripts/enrich_codebase_tasks.py"]); work.start()
            save_state(st)
            last_progress = time.time()

        # Stall detection (verify/triage only: they write the ledger) --------
        mtime = LEDGER.stat().st_mtime if LEDGER.exists() else 0.0
        if mtime != last_ledger_mtime:
            last_ledger_mtime, last_progress = mtime, now
        if (work is not None and work.alive() and work.name == "harvest" and net
                and now - last_progress > STALL_MIN * 60):
            log(f"no ledger progress for {STALL_MIN} min: restarting the harvester")
            work.kill()
            st["stall_kills"] += 1
            run(["docker", "container", "prune", "-f"], timeout=300)
            last_progress = now

        # Status -----------------------------------------------------------------
        decided = sum(n for s, n in c.items() if s != "spec_written")
        history.append((now, decided))
        if now - last_status > STATUS_EVERY_S:
            old = next(((t, d) for t, d in history if now - t <= 3600), history[0])
            rate = (decided - old[1]) / max((now - old[0]) / 3600, 1e-6)
            eta = queued / rate if rate > 0 else None
            status = {"time": datetime.now().isoformat(timespec="seconds"), "phase": st["phase"],
                      "verified": c.get("verified", 0), "queued": queued,
                      "rate_per_hour": round(rate, 1), "eta_hours": eta and round(eta, 1),
                      "e_free_gb": round(free, 1), "disk_image_gb": round(VHDX.stat().st_size / 1e9, 1),
                      "docker_used_gb": (lambda u: u and round(u, 1))(disk_used_inside_gb()),
                      "network": net, "compactions": st.get("compactions", 0),
                      "vm_avail_mb": vm_available_mb(), "builds_limit": limit,
                      "restarts": st["restarts"], "stall_kills": st["stall_kills"],
                      "docker_restarts": st["docker_restarts"], "pauses": st["pauses"]}
            (RUN / "status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")
            # Housekeeping must never take the supervisor down (an odd image
            # date crashed it on 2026-11-13).
            for chore in (clean_tmp, remove_stale_task_images):
                try:
                    chore()
                except Exception as exc:
                    log(f"{chore.__name__} failed: {exc!r}")
            log("STATUS " + " ".join(f"{k}={v}" for k, v in status.items() if k != "time"))
            last_status = now
        time.sleep(CHECK_S)

    enricher.kill()
    c = ledger_counts()
    (RUN / "DONE").write_text(json.dumps(dict(c), indent=2), encoding="utf-8")
    log(f"DONE: {dict(c)}")


if __name__ == "__main__":
    # Any unexpected error restarts the supervisor in place; it re-adopts the
    # running harvester and enricher, so in-flight builds are not lost.
    while True:
        try:
            main()
            break
        except Exception as exc:
            log(f"watchdog error, restarting in 30 s: {exc!r}")
            time.sleep(30)
