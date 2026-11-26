"""Runtime observation of one container.

Two collectors, both write the same Observation:
  - ebpf: bpftrace in a privileged tracer container. Records execve, successful
    openat, and executable file mappings (security_mmap_file with PROT_EXEC)
    for processes inside any PID namespace, tagged with their cgroup id. Only
    events from the target container's cgroup are kept.
  - procmaps (fallback): a sidecar sharing the target's PID namespace samples
    /proc/<pid>/exe and the executable lines of /proc/<pid>/maps every second.
    Sampling misses short-lived processes and libraries unloaded between samples.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set

BPFTRACE_SCRIPT = r"""
config = { max_strlen = 256 }

tracepoint:syscalls:sys_enter_execve
/curtask->thread_pid->level > 0/
{
  @ex[tid] = str(args.filename);
}

tracepoint:sched:sched_process_exec
/@ex[tid] != ""/
{
  printf("EXEC|%llu|%d|%s|%s\n", cgroup, pid, @ex[tid],
         str(curtask->mm->exe_file->f_path.dentry->d_name.name));
  delete(@ex[tid]);
}

tracepoint:syscalls:sys_enter_openat
/curtask->thread_pid->level > 0/
{
  @fn[tid] = args.filename;
}

tracepoint:syscalls:sys_exit_openat
/@fn[tid]/
{
  if (args.ret >= 0) {
    printf("OPEN|%llu|%d|%s\n", cgroup, pid, str(@fn[tid]));
  }
  delete(@fn[tid]);
}

kprobe:security_mmap_file
/curtask->thread_pid->level > 0 && arg0 != 0 && (arg1 & 4)/
{
  printf("MMAPX|%llu|%d|%s\n", cgroup, pid,
         str(((struct file *)arg0)->f_path.dentry->d_name.name));
}

END { clear(@fn); clear(@ex); }
"""

SAMPLER_SCRIPT = r"""
self=$(readlink /proc/self/ns/mnt)
while true; do
  for d in /proc/[0-9]*; do
    p=${d#/proc/}
    [ "$(readlink $d/ns/mnt 2>/dev/null)" = "$self" ] && continue
    e=$(readlink $d/exe 2>/dev/null) && echo "PEXE|$p|$e"
    awk -v p="$p" '$2 ~ /x/ && $6 ~ /^\// {print "PMAP|" p "|" $6}' $d/maps 2>/dev/null
  done
  sleep INTERVAL
done
"""


@dataclass
class Observation:
    mode: str = "ebpf"                     # ebpf | procmaps
    cgroup: Optional[int] = None
    execs: List[List[str]] = field(default_factory=list)   # [path, exe basename]
    opens: List[str] = field(default_factory=list)
    mmap_exec: List[str] = field(default_factory=list)     # basenames mapped PROT_EXEC
    maps: List[str] = field(default_factory=list)          # procmaps fallback paths
    notes: List[str] = field(default_factory=list)
    raw_events: int = 0
    watched: int = 0                       # seconds from container start to stop

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, doc: Dict) -> "Observation":
        return cls(**{k: doc[k] for k in cls.__dataclass_fields__ if k in doc})

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=1)

    @classmethod
    def load(cls, path: str) -> "Observation":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


def parse_bpftrace(lines: List[str], cgroup: Optional[int]) -> Observation:
    obs = Observation(mode="ebpf", cgroup=cgroup)
    execs: Set[tuple] = set()
    opens: Set[str] = set()
    mm: Set[str] = set()
    for line in lines:
        parts = line.rstrip("\n").split("|")
        if len(parts) < 4 or parts[0] not in ("EXEC", "OPEN", "MMAPX"):
            continue
        try:
            cg = int(parts[1])
        except ValueError:
            continue
        if cgroup is not None and cg != cgroup:
            continue
        obs.raw_events += 1
        if parts[0] == "EXEC":
            execs.add((parts[3], parts[4] if len(parts) > 4 else ""))
        elif parts[0] == "OPEN":
            opens.add(parts[3])
        else:
            mm.add(parts[3])
    obs.execs = [list(e) for e in sorted(execs)]
    obs.opens = sorted(opens)
    obs.mmap_exec = sorted(mm)
    return obs


def parse_sampler(lines: List[str]) -> Observation:
    obs = Observation(mode="procmaps")
    execs: Set[str] = set()
    maps: Set[str] = set()
    for line in lines:
        parts = line.rstrip("\n").split("|", 2)
        if len(parts) != 3:
            continue
        path = parts[2].replace(" (deleted)", "")
        obs.raw_events += 1
        if parts[0] == "PEXE":
            execs.add(path)
        elif parts[0] == "PMAP":
            maps.add(path)
    obs.execs = [[p, os.path.basename(p)] for p in sorted(execs)]
    obs.maps = sorted(maps)
    obs.notes.append("procmaps fallback: sampled once per interval; short-lived processes "
                     "and libraries unloaded between samples are not seen")
    return obs


def cgroup_id_of(pid: int) -> Optional[int]:
    """cgroup v2 id of a process: the inode number of its cgroup directory."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("0::"):
                    rel = line.strip()[3:]
                    return os.stat("/sys/fs/cgroup" + rel).st_ino
    except OSError:
        return None
    return None


class _Reader:
    def __init__(self, proc: subprocess.Popen, ready_marker: str = ""):
        self.lines: List[str] = []
        self.ready = threading.Event()
        self.marker = ready_marker
        self.proc = proc
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.append(line)
            if not self.marker or self.marker in line:
                self.ready.set()
        self.ready.set()


class Tracer:
    """bpftrace inside a privileged container (the same model Falco and Tetragon use)."""

    def __init__(self, image: str = "livecve-tracer:local", docker: str = "docker",
                 name: Optional[str] = None):
        self.image, self.docker = image, docker
        self.name = name or f"livecve-tracer-{os.getpid()}"
        self.proc: Optional[subprocess.Popen] = None
        self.reader: Optional[_Reader] = None

    def start(self, timeout: float = 300) -> None:
        cmd = [self.docker, "run", "--rm", "--name", self.name, "--privileged", "--pid=host",
               "-v", "/sys/kernel/tracing:/sys/kernel/tracing",
               "-v", "/sys/kernel/debug:/sys/kernel/debug",
               self.image, "-e", BPFTRACE_SCRIPT]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, bufsize=1)
        self.reader = _Reader(self.proc, "Attaching")
        if not self.reader.ready.wait(timeout) or self.proc.poll() is not None:
            out = "".join(self.reader.lines[-20:])
            self.stop()
            raise RuntimeError(f"bpftrace did not attach:\n{out}")
        time.sleep(1)

    def stop(self) -> List[str]:
        subprocess.run([self.docker, "kill", "-s", "INT", self.name], capture_output=True)
        if self.proc:
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                subprocess.run([self.docker, "rm", "-f", self.name], capture_output=True)
        if self.reader:
            self.reader.t.join(timeout=10)
            return self.reader.lines
        return []


class Sampler:
    """/proc/<pid>/maps sampler in a sidecar that shares the target's PID namespace."""

    def __init__(self, target: str, image: str = "busybox:latest", docker: str = "docker",
                 interval: float = 1.0):
        self.target, self.image, self.docker = target, image, docker
        self.name = f"livecve-sampler-{os.getpid()}"
        self.interval = interval
        self.proc: Optional[subprocess.Popen] = None
        self.reader: Optional[_Reader] = None

    def start(self) -> None:
        script = SAMPLER_SCRIPT.replace("INTERVAL", str(self.interval))
        cmd = [self.docker, "run", "--rm", "--name", self.name,
               f"--pid=container:{self.target}", "--cap-add", "SYS_PTRACE",
               self.image, "sh", "-c", script]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, bufsize=1)
        self.reader = _Reader(self.proc)

    def stop(self) -> List[str]:
        subprocess.run([self.docker, "rm", "-f", self.name], capture_output=True)
        if self.proc:
            self.proc.wait(timeout=30)
        if self.reader:
            self.reader.t.join(timeout=10)
            return self.reader.lines
        return []


def ebpf_available(docker: str = "docker", image: str = "livecve-tracer:local") -> bool:
    r = subprocess.run([docker, "image", "inspect", image], capture_output=True)
    return r.returncode == 0 and os.path.exists("/sys/kernel/btf/vmlinux")
