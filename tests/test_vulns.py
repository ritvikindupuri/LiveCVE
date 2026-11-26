import pytest

from livecve.vulns import parse_any, parse_grype, parse_trivy


def test_parse_trivy(trivy_doc):
    vs = parse_trivy(trivy_doc)
    assert len(vs) == 9
    kinds = {v.pkg: v.kind for v in vs}
    assert kinds["dpkg"] == "os" and kinds["flask"] == "python" and kinds["stdlib"] == "binary"
    gosu = [v for v in vs if v.pkg == "stdlib"][0]
    assert gosu.pkg_path == "usr/local/bin/gosu"  # taken from Target when PkgPath is missing


def test_parse_grype():
    doc = {"matches": [
        {"artifact": {"name": "zlib1g", "version": "1.2.11", "type": "deb", "locations": [{"path": "/x"}]},
         "vulnerability": {"id": "CVE-2022-37434", "severity": "Critical", "fix": {"versions": ["1.2.12"]}}},
        {"artifact": {"name": "pyyaml", "version": "5.3.1", "type": "python",
                      "locations": [{"path": "/site/PyYAML-5.3.1.dist-info/METADATA"}]},
         "vulnerability": {"id": "CVE-2020-14343", "severity": "Negligible"}},
    ]}
    vs = parse_grype(doc)
    assert vs[0].kind == "os" and vs[0].severity == "CRITICAL" and vs[0].fixed == "1.2.12"
    assert vs[0].pkg_path == ""
    assert vs[1].kind == "python" and vs[1].severity == "LOW"


def test_parse_any_rejects_unknown():
    with pytest.raises(ValueError):
        parse_any({"foo": 1})
