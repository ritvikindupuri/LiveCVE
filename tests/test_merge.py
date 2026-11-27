import json
from copy import deepcopy

import pytest

from livecve.cli import main
from livecve.merge import ImageMismatch, merge_docs
from livecve.report import render_json, render_text


def finding(**kwargs):
    row = {"cve": "CVE-2022-1664", "pkg": "dpkg", "version": "1.19.7", "severity": "CRITICAL",
           "fixed": "1.19.8", "title": "dpkg traversal", "kind": "os", "tag": "DORMANT",
           "evidence": [], "url": "https://example.test/cve"}
    row.update(kwargs)
    return row


def report(**kwargs):
    findings = kwargs.pop("findings", [finding()])
    doc = {"tool": "LiveCVE", "version": "0.1.0", "image": "nginx:1.21.0", "workload": "http",
           "duration": 45, "mode": "ebpf", "notes": [], "findings": findings}
    doc.update(kwargs)
    return doc


def test_strongest_tag_wins():
    a = report(findings=[finding(tag="DORMANT")], started_at="2026-11-01T00:00:00Z")
    b = report(findings=[finding(tag="EXECUTED", evidence=["/usr/bin/dpkg-query"])],
               started_at="2026-11-02T00:00:00Z", duration=30, mode="ebpf", workload="cron")
    rows, meta = merge_docs([a, b])
    assert meta["runs"] == 2 and meta["total_watched"] == 75 and meta["merged"] is True
    r = rows[0]
    assert r.tag == "EXECUTED" and r.evidence == ["/usr/bin/dpkg-query"]
    assert r.runs_seen == 1 and r.last_seen == "2026-11-02T00:00:00Z"


def test_loaded_beats_dormant_executed_beats_loaded():
    dormant = report(findings=[finding(tag="DORMANT")])
    loaded = report(findings=[finding(tag="LOADED", evidence=["/lib/libz.so.1"])])
    executed = report(findings=[finding(tag="EXECUTED", evidence=["/usr/bin/dpkg-query"])])
    rows, _ = merge_docs([dormant, loaded])
    assert rows[0].tag == "LOADED" and rows[0].runs_seen == 1
    rows, _ = merge_docs([loaded, executed])
    assert rows[0].tag == "EXECUTED" and rows[0].runs_seen == 2


def test_unmapped_is_weakest():
    a = report(findings=[finding(tag="UNMAPPED")])
    b = report(findings=[finding(tag="DORMANT")])
    rows, _ = merge_docs([a, b])
    assert rows[0].tag == "DORMANT" and rows[0].runs_seen == 0


def test_evidence_union_and_runs_seen():
    a = report(findings=[finding(tag="LOADED", evidence=["/lib/libz.so.1"])],
               started_at="2026-11-01T00:00:00Z")
    b = report(findings=[finding(tag="LOADED", evidence=["/lib/libz.so.1", "/lib/libz.so.1.2"])],
               started_at="2026-11-03T00:00:00Z")
    r = merge_docs([a, b])[0][0]
    assert r.tag == "LOADED" and r.runs_seen == 2
    assert r.evidence == ["/lib/libz.so.1", "/lib/libz.so.1.2"]
    assert r.last_seen == "2026-11-03T00:00:00Z"


def test_finding_only_in_one_report_is_kept():
    a = report(findings=[finding(tag="EXECUTED", evidence=["/bin/dpkg-query"])])
    b = report(findings=[finding(cve="CVE-2099-1", pkg="ghost", tag="DORMANT")])
    rows, meta = merge_docs([a, b])
    by = {(r.cve, r.pkg): r for r in rows}
    assert by[("CVE-2022-1664", "dpkg")].tag == "EXECUTED"
    assert by[("CVE-2099-1", "ghost")].tag == "DORMANT"
    assert meta["runs"] == 2


def test_duplicate_fingerprint_is_not_double_counted():
    a = report(findings=[finding(tag="LOADED", evidence=["/lib/libz.so.1"])], duration=45)
    rows, meta = merge_docs([a, deepcopy(a)])
    assert meta["runs"] == 1 and meta["merged"] is False
    assert rows[0].runs_seen == 1
    assert any("duplicate" in n for n in meta["notes"])


def test_mismatch_image_refused():
    a = report(image="nginx:1.21.0")
    b = report(image="redis:6.2.0")
    with pytest.raises(ImageMismatch, match="different images"):
        merge_docs([a, b])


def test_mismatch_digest_refused_same_name():
    a = report(image="nginx:1.21.0", digest="sha256:aaa")
    b = report(image="nginx:1.21.0", digest="sha256:bbb")
    with pytest.raises(ImageMismatch, match="different digests"):
        merge_docs([a, b])


def test_allow_mismatch_merges_and_warns():
    a = report(image="nginx:1.21.0", findings=[finding(tag="EXECUTED", evidence=["/bin/a"])])
    b = report(image="redis:6.2.0", findings=[finding(cve="CVE-2", pkg="gosu", tag="LOADED",
                                                     evidence=["/usr/local/bin/gosu"])])
    rows, meta = merge_docs([a, b], allow_mismatch=True)
    assert meta["runs"] == 2
    assert any("allow-mismatch" in n for n in meta["notes"])
    assert {r.pkg for r in rows} == {"dpkg", "gosu"}


def test_reports_and_gate_use_merged_result(tmp_path):
    a = report(findings=[finding(tag="DORMANT")], duration=45, mode="procmaps")
    b = report(findings=[finding(tag="EXECUTED", evidence=["/usr/bin/dpkg-query"])],
               duration=45, mode="ebpf")
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(a))
    pb.write_text(json.dumps(b))
    out = tmp_path / "out"
    rc = main(["merge", str(pa), str(pb), "--out", str(out), "--no-color", "--fail-on", "EXECUTED"])
    assert rc == 2
    text = (out / "report.txt").read_text()
    assert "EXECUTED" in text and "runs:" in text and "90s total" in text
    assert "not observed in 2 runs / 90 seconds" in text
    doc = json.loads((out / "livecve.json").read_text())
    assert doc["runs"] == 2 and doc["total_watched"] == 90 and doc["merged"] is True
    assert doc["findings"][0]["tag"] == "EXECUTED"
    assert doc["findings"][0]["runs_seen"] == 1
    md = (out / "report.md").read_text()
    assert "**Runs merged:** 2" in md and "not observed in 2 runs / 90 seconds" in md
    sarif = json.loads((out / "livecve.sarif").read_text())
    props = sarif["runs"][0]["properties"]
    assert props["runs"] == 2 and props["merged"] is True
    assert "Seen in 1 of 2 runs" in sarif["runs"][0]["results"][0]["message"]["text"]


def test_fail_on_loaded_after_promotion(tmp_path):
    a = report(findings=[finding(tag="DORMANT")])
    b = report(findings=[finding(tag="LOADED", evidence=["/lib/libz.so.1"])])
    (tmp_path / "a.json").write_text(json.dumps(a))
    (tmp_path / "b.json").write_text(json.dumps(b))
    rc = main(["merge", str(tmp_path / "a.json"), str(tmp_path / "b.json"),
               "--no-color", "--fail-on", "LOADED"])
    assert rc == 2
    rc0 = main(["merge", str(tmp_path / "a.json"), "--no-color", "--fail-on", "LOADED"])
    assert rc0 == 0


def test_cli_mismatch_exits_1(tmp_path, capsys):
    (tmp_path / "a.json").write_text(json.dumps(report(image="nginx:1.21.0")))
    (tmp_path / "b.json").write_text(json.dumps(report(image="redis:6.2.0")))
    rc = main(["merge", str(tmp_path / "a.json"), str(tmp_path / "b.json"), "--no-color"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "different images" in err and "allow-mismatch" in err


def test_evidence_dir_accumulates_across_invocations(tmp_path):
    ev = tmp_path / "ev"
    a = report(findings=[finding(tag="DORMANT")], duration=45, started_at="2026-11-01T00:00:00Z")
    b = report(findings=[finding(tag="EXECUTED", evidence=["/usr/bin/dpkg-query"])],
               duration=30, started_at="2026-11-02T00:00:00Z", workload="monthly job")
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(a))
    pb.write_text(json.dumps(b))
    out1, out2 = tmp_path / "out1", tmp_path / "out2"
    assert main(["merge", str(pa), "--evidence-dir", str(ev), "--out", str(out1), "--no-color"]) == 0
    doc1 = json.loads((out1 / "livecve.json").read_text())
    assert doc1["runs"] == 1 and doc1["findings"][0]["tag"] == "DORMANT"
    assert main(["merge", str(pb), "--evidence-dir", str(ev), "--out", str(out2), "--no-color"]) == 0
    doc2 = json.loads((out2 / "livecve.json").read_text())
    assert doc2["runs"] == 2 and doc2["total_watched"] == 75
    assert doc2["findings"][0]["tag"] == "EXECUTED"
    assert doc2["findings"][0]["runs_seen"] == 1
    store = json.loads((ev / "index.json").read_text())
    assert len(store["images"]["nginx:1.21.0"]["runs"]) == 2
    # Adding the same report again is a no-op.
    out3 = tmp_path / "out3"
    main(["merge", str(pb), "--evidence-dir", str(ev), "--out", str(out3), "--no-color"])
    doc3 = json.loads((out3 / "livecve.json").read_text())
    assert doc3["runs"] == 2
    assert len(json.loads((ev / "index.json").read_text())["images"]["nginx:1.21.0"]["runs"]) == 2
    # Reading the store alone reproduces the merge.
    out4 = tmp_path / "out4"
    main(["merge", "--evidence-dir", str(ev), "--image", "nginx:1.21.0", "--out", str(out4), "--no-color"])
    assert json.loads((out4 / "livecve.json").read_text())["runs"] == 2


def test_analyze_evidence_dir_applies_gate(tmp_path, debian_tar, trivy_doc):
    from livecve.inventory import Inventory
    from livecve.trace import Observation

    inv = Inventory.from_tar(debian_tar, image="demo:old")
    inv.save(str(tmp_path / "inv.json"))
    (tmp_path / "trivy.json").write_text(json.dumps(trivy_doc))
    # First observation: nothing ran, so the gate would pass on this run alone.
    Observation(mode="ebpf", watched=20).save(str(tmp_path / "obs1.json"))
    ev = tmp_path / "ev"
    rc1 = main(["analyze", "--inventory", str(tmp_path / "inv.json"), "--vulns", str(tmp_path / "trivy.json"),
                "--observation", str(tmp_path / "obs1.json"), "--out", str(tmp_path / "r1"),
                "--evidence-dir", str(ev), "--no-color", "--fail-on", "EXECUTED"])
    assert rc1 == 0
    # Second observation: dpkg-query ran. Merged evidence must fail the gate.
    Observation(mode="ebpf", watched=20,
                execs=[["/usr/bin/dpkg-query", "dpkg-query"]]).save(str(tmp_path / "obs2.json"))
    rc2 = main(["analyze", "--inventory", str(tmp_path / "inv.json"), "--vulns", str(tmp_path / "trivy.json"),
                "--observation", str(tmp_path / "obs2.json"), "--out", str(tmp_path / "r2"),
                "--evidence-dir", str(ev), "--no-color", "--fail-on", "EXECUTED"])
    assert rc2 == 2
    doc = json.loads((tmp_path / "r2" / "livecve.json").read_text())
    assert doc["runs"] == 2 and doc["total_watched"] == 40
    assert any(f["pkg"] == "dpkg" and f["tag"] == "EXECUTED" for f in doc["findings"])
    assert (tmp_path / "r2" / "run.json").exists()


def test_single_run_report_text_unchanged_shape():
    # Existing report wording must stay for a non-merged run.
    from livecve.mapper import Row
    rows = [Row("CVE-1", "dpkg", "1", "CRITICAL", "2", "t", "os", "DORMANT", [], "")]
    meta = {"image": "demo:old", "workload": "curl", "duration": 30, "mode": "ebpf"}
    text = render_text(rows, meta, color=False)
    assert "watched:    30s" in text and "runs:" not in text
    assert "installed, but nothing from the package ran while LiveCVE watched" in text
    assert "DORMANT covers only the observed workload window" in text
    assert "not that the vulnerable function" in render_json(rows, meta)
