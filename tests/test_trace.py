from livecve.trace import BPFTRACE_SCRIPT, parse_bpftrace, parse_sampler


def test_script_has_all_probes():
    for probe in ("sys_enter_execve", "sched_process_exec", "sys_exit_openat", "security_mmap_file"):
        assert probe in BPFTRACE_SCRIPT


def test_parse_bpftrace_filters_by_cgroup():
    lines = [
        "Attaching 6 probes...\n",
        "EXEC|100|5|/usr/sbin/nginx|nginx\n",
        "OPEN|100|5|/lib/x86_64-linux-gnu/libz.so.1\n",
        "MMAPX|100|5|libz.so.1.2.11\n",
        "EXEC|999|7|/bin/busybox|busybox\n",   # a different container
        "OPEN|100|5|/a|b|c\n",                # path with a pipe survives
        "garbage\n",
    ]
    obs = parse_bpftrace(lines, 100)
    assert obs.mode == "ebpf"
    assert obs.execs == [["/usr/sbin/nginx", "nginx"]]
    assert "/lib/x86_64-linux-gnu/libz.so.1" in obs.opens
    assert obs.mmap_exec == ["libz.so.1.2.11"]
    assert obs.raw_events == 4


def test_parse_sampler_labels_fallback():
    lines = ["PEXE|1|/usr/sbin/nginx\n", "PMAP|1|/usr/lib/libssl.so.1.1\n", "PMAP|1|/usr/lib/x.so (deleted)\n"]
    obs = parse_sampler(lines)
    assert obs.mode == "procmaps"
    assert obs.execs == [["/usr/sbin/nginx", "nginx"]]
    assert "/usr/lib/x.so" in obs.maps
    assert any("fallback" in n for n in obs.notes)
