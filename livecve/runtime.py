"""Run one image under a workload and collect runtime evidence."""

from __future__ import annotations

import subprocess
import time
import uuid
from typing import Callable, List, Optional

from .trace import Observation, Sampler, Tracer, cgroup_id_of, ebpf_available, parse_bpftrace, parse_sampler


def _docker(docker: str, *args: str, check: bool = True) -> str:
    r = subprocess.run([docker, *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def observe(image: str, *, workload: str = "", duration: int = 60, warmup: int = 5,
            mode: str = "auto", run_args: Optional[List[str]] = None, command: Optional[List[str]] = None,
            tracer_image: str = "livecve-tracer:local", sampler_image: str = "busybox:latest",
            docker: str = "docker", log: Callable[[str], None] = print) -> Observation:
    """Start ``image`` as a fresh container, drive ``workload``, and record what ran.

    The container is watched for ``duration`` seconds from start: ``warmup``
    seconds idle, then the workload, then idle again until the window ends.

    ``workload`` is a host shell command. Placeholders: {cid} {name} {ip}.
    Run the client in its own container (for example ``docker run --network
    container:{cid} ...``) so its activity is not counted as the target's.
    """
    if mode == "auto":
        mode = "ebpf" if ebpf_available(docker, tracer_image) else "procmaps"
    name = f"livecve-target-{uuid.uuid4().hex[:8]}"
    cid = _docker(docker, "create", "--name", name, *(run_args or []), image, *(command or []))
    tracer = sampler = None
    try:
        if mode == "ebpf":
            log("[livecve] attaching eBPF tracer (bpftrace)")
            tracer = Tracer(tracer_image, docker)
            tracer.start()
        _docker(docker, "start", cid)
        started = time.time()
        pid = int(_docker(docker, "inspect", "-f", "{{.State.Pid}}", cid) or 0)
        cg = cgroup_id_of(pid) if pid else None
        if mode == "procmaps":
            log("[livecve] eBPF unavailable: FALLBACK to /proc/<pid>/maps sampling")
            sampler = Sampler(cid, sampler_image, docker)
            sampler.start()
        log(f"[livecve] target {name} started (pid {pid}, cgroup id {cg})")
        time.sleep(warmup)
        ip = _docker(docker, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                     cid, check=False)
        if workload:
            cmd = workload.replace("{cid}", cid).replace("{name}", name).replace("{ip}", ip)
            log(f"[livecve] workload: {cmd}")
            try:
                subprocess.run(cmd, shell=True, timeout=max(1.0, duration - (time.time() - started)))
            except subprocess.TimeoutExpired:
                log("[livecve] workload hit the time limit; stopping it")
        time.sleep(max(0.0, duration - (time.time() - started)))  # watch until the window ends
        watched = int(round(time.time() - started))
        if tracer:
            lines = tracer.stop()
            tracer = None
            obs = parse_bpftrace(lines, cg)
            if not obs.mmap_exec:
                obs.notes.append("no executable mappings were seen: libraries were matched on open only")
            if cg is None:
                obs.notes.append("cgroup id unknown: events from every containerized process were kept")
        else:
            assert sampler is not None
            obs = parse_sampler(sampler.stop())
            sampler = None
        obs.cgroup = cg
        obs.watched = watched
        return obs
    finally:
        if tracer:
            tracer.stop()
        if sampler:
            sampler.stop()
        _docker(docker, "rm", "-f", cid, check=False)
