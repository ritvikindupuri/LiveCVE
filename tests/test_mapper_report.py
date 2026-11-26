import json

from livecve.inventory import Inventory
from livecve.mapper import cve_tags, map_cves, summary
from livecve.report import render_json, render_markdown, render_sarif, render_text
from livecve.trace import Observation
from livecve.vulns import parse_trivy

SITE = "/usr/local/lib/python3.9/site-packages"


def ebpf_obs():
    return Observation(
        mode="ebpf",
        execs=[["/docker-entrypoint.sh", "dash"], ["/usr/bin/dpkg-query", "dpkg-query"],
               ["/usr/local/bin/gosu", "gosu"]],
        opens=["/lib/x86_64-linux-gnu/libz.so.1", "/usr/lib/x86_64-linux-gnu/libssl.so.1.1",
               "/usr/lib/x86_64-linux-gnu/libldap-2.4.so.2.10.10",
               f"{SITE}/flask/__pycache__/__init__.cpython-39.pyc", "relative/ignored.so"],
        # libldap was opened but never mapped executable, so it must not count as LOADED
        mmap_exec=["libz.so.1.2.11", "libssl.so.1.1"],
    )


def rows_for(debian_tar, trivy_doc, obs):
    inv = Inventory.from_tar(debian_tar, image="demo:old")
    return map_cves(parse_trivy(trivy_doc), inv, obs)


def test_tags_ebpf(debian_tar, trivy_doc):
    rows = rows_for(debian_tar, trivy_doc, ebpf_obs())
    tags = {r.pkg: r.tag for r in rows}
    assert tags["dpkg"] == "EXECUTED"
    assert tags["stdlib"] == "EXECUTED"          # Go binary started
    assert tags["libssl1.1"] == "LOADED"
    assert tags["zlib1g"] == "LOADED"            # /lib symlink and libz.so.1 link both resolved
    assert tags["flask"] == "LOADED"             # .pyc opened by the interpreter
    assert tags["PyYAML"] == "DORMANT"           # installed, never imported
    assert tags["libldap-2.4-2"] == "DORMANT"    # opened only, no executable mapping
    assert tags["perl-base"] == "DORMANT"
    assert tags["ghostpkg"] == "UNMAPPED"        # no file list: no claim either way


def test_interpreter_counts_as_executed(debian_tar, trivy_doc):
    trivy_doc["Results"][0]["Vulnerabilities"].append(
        {"VulnerabilityID": "CVE-2000-0001", "PkgName": "dash", "InstalledVersion": "0.5", "Severity": "LOW"})
    rows = rows_for(debian_tar, trivy_doc, ebpf_obs())
    dash = [r for r in rows if r.pkg == "dash"][0]
    assert dash.tag == "EXECUTED" and "process image name" in dash.evidence[0]


def test_ranking_order(debian_tar, trivy_doc):
    rows = rows_for(debian_tar, trivy_doc, ebpf_obs())
    order = [r.tag for r in rows]
    assert order == sorted(order, key=["EXECUTED", "LOADED", "DORMANT", "UNMAPPED"].index)
    assert rows[0].severity == "CRITICAL"


def test_procmaps_fallback(debian_tar, trivy_doc):
    obs = Observation(mode="procmaps", execs=[["/usr/sbin/nginx", "nginx"]],
                      maps=["/usr/lib/x86_64-linux-gnu/libcrypto.so.1.1"])
    tags = {r.pkg: r.tag for r in rows_for(debian_tar, trivy_doc, obs)}
    assert tags["libssl1.1"] == "LOADED"
    assert tags["zlib1g"] == "DORMANT"
    assert tags["dpkg"] == "DORMANT"


def test_summary_counts_unique_cves(debian_tar, trivy_doc):
    rows = rows_for(debian_tar, trivy_doc, ebpf_obs())
    s = summary(rows)
    assert s["unique_cves"] == len(cve_tags(rows)) == 9
    assert sum(s["cves_by_tag"].values()) == 9
    assert s["cves_by_tag"]["EXECUTED"] == 2


def test_outputs(debian_tar, trivy_doc):
    rows = rows_for(debian_tar, trivy_doc, ebpf_obs())
    meta = {"image": "demo:old", "workload": "curl loop", "duration": 30, "mode": "ebpf"}
    text = render_text(rows, meta, color=False)
    assert "EXECUTED" in text and "Limits" in text and "not that the vulnerable function" in text
    doc = json.loads(render_json(rows, meta))
    assert doc["summary"]["cves_by_tag"]["DORMANT"] == 3
    sarif = json.loads(render_sarif(rows, meta))
    levels = {r["properties"]["livecve.tag"]: r["level"] for r in sarif["runs"][0]["results"]}
    assert levels["EXECUTED"] == "error" and levels["DORMANT"] == "note"
    assert sarif["version"] == "2.1.0"
    md = render_markdown(rows, meta)
    assert md.startswith("# LiveCVE report") and "| EXECUTED |" in md


def test_fallback_is_labeled_in_text(debian_tar, trivy_doc):
    obs = Observation(mode="procmaps")
    rows = rows_for(debian_tar, trivy_doc, obs)
    assert "FALLBACK" in render_text(rows, {"image": "x", "mode": "procmaps"}, color=False)


def test_cli_analyze(tmp_path, debian_tar, trivy_doc):
    from livecve.cli import main

    inv = Inventory.from_tar(debian_tar, image="demo:old")
    inv.save(str(tmp_path / "inv.json"))
    (tmp_path / "trivy.json").write_text(json.dumps(trivy_doc))
    ebpf_obs().save(str(tmp_path / "obs.json"))
    out = tmp_path / "out"
    rc = main(["analyze", "--inventory", str(tmp_path / "inv.json"), "--vulns", str(tmp_path / "trivy.json"),
               "--observation", str(tmp_path / "obs.json"), "--out", str(out), "--no-color",
               "--fail-on", "EXECUTED"])
    assert rc == 2
    for f in ("report.txt", "livecve.json", "livecve.sarif", "report.md"):
        assert (out / f).exists()
