from livecve.inventory import Inventory, canon_name, parse_apk
from livecve.paths import norm, resolve


def test_norm():
    assert norm("./usr/lib/x") == "/usr/lib/x"
    assert norm("usr//bin/../bin/sh") == "/usr/bin/sh"


def test_resolve_dir_and_file_links():
    links = {"/lib": "usr/lib", "/usr/lib/libz.so.1": "libz.so.1.2.11", "/abs": "/usr/lib"}
    assert resolve("/lib/libz.so.1", links) == "/usr/lib/libz.so.1.2.11"
    assert resolve("/abs/libz.so.1", links) == "/usr/lib/libz.so.1.2.11"
    assert resolve("/etc/passwd", links) == "/etc/passwd"


def test_resolve_loop_terminates():
    assert resolve("/a/x", {"/a": "b", "/b": "a"})


def test_inventory_from_tar(debian_tar):
    inv = Inventory.from_tar(debian_tar, image="demo:old")
    assert inv.os_package("libssl1.1")["files"][0].endswith("libssl.so.1.1")
    # directories and "/." are dropped from dpkg lists
    assert inv.os_package("dpkg")["files"] == ["/usr/bin/dpkg-query"]
    assert inv.links["/usr/bin/perl"] == "/usr/bin/perl5.28.1"
    flask = inv.python_package("flask", "usr/local/lib/python3.9/site-packages/Flask-2.0.1.dist-info/METADATA")
    assert flask["name"] == "Flask" and len(flask["files"]) == 2
    assert inv.python_package("pyyaml")["name"] == "PyYAML"


def test_inventory_roundtrip(tmp_path, debian_tar):
    inv = Inventory.from_tar(debian_tar)
    p = tmp_path / "inv.json"
    inv.save(str(p))
    again = Inventory.load(str(p))
    assert again.packages == inv.packages and again.links == inv.links


def test_parse_apk():
    db = "P:musl\nV:1.2\nF:lib\nR:ld-musl-x86_64.so.1\nR:libc.musl-x86_64.so.1\n\nP:busybox\nF:bin\nR:busybox\n"
    out = parse_apk(db)
    assert out["musl"] == ["/lib/ld-musl-x86_64.so.1", "/lib/libc.musl-x86_64.so.1"]
    assert out["busybox"] == ["/bin/busybox"]


def test_canon_name():
    assert canon_name("PyYAML") == canon_name("pyyaml")
    assert canon_name("zope.interface") == "zope-interface"


def test_inventory_gzip_roundtrip(tmp_path, debian_tar):
    inv = Inventory.from_tar(debian_tar)
    p = tmp_path / "inv.json.gz"
    inv.save(str(p))
    assert Inventory.load(str(p)).packages == inv.packages
