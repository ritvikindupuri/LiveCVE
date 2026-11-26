import io
import tarfile

import pytest


def make_tar(files, links=None, hardlinks=None):
    """files: {path: text}; links: {path: target} symlinks."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for path, target in (links or {}).items():
            ti = tarfile.TarInfo(path)
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            tf.addfile(ti)
        for path, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo(path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for path, target in (hardlinks or {}).items():
            ti = tarfile.TarInfo(path)
            ti.type = tarfile.LNKTYPE
            ti.linkname = target
            tf.addfile(ti)
    buf.seek(0)
    return buf


SITE = "usr/local/lib/python3.9/site-packages"


@pytest.fixture
def debian_tar():
    files = {
        "usr/bin/dpkg-query": "",
        "usr/sbin/nginx": "",
        "usr/lib/x86_64-linux-gnu/libssl.so.1.1": "",
        "usr/lib/x86_64-linux-gnu/libcrypto.so.1.1": "",
        "usr/lib/x86_64-linux-gnu/libz.so.1.2.11": "",
        "usr/bin/perl5.28.1": "",
        "usr/lib/x86_64-linux-gnu/libldap-2.4.so.2.10.10": "",
        "usr/bin/dash": "",
        "docker-entrypoint.sh": "#!/bin/sh\n",
        "var/lib/dpkg/info/dpkg.list": "/.\n/usr\n/usr/bin\n/usr/bin/dpkg-query\n",
        "var/lib/dpkg/info/nginx.list": "/.\n/usr/sbin/nginx\n",
        "var/lib/dpkg/info/libssl1.1:amd64.list":
            "/usr/lib/x86_64-linux-gnu/libssl.so.1.1\n/usr/lib/x86_64-linux-gnu/libcrypto.so.1.1\n",
        "var/lib/dpkg/info/zlib1g:amd64.list":
            "/lib/x86_64-linux-gnu/libz.so.1\n/lib/x86_64-linux-gnu/libz.so.1.2.11\n",
        "var/lib/dpkg/info/perl-base.list": "/usr/bin/perl\n/usr/bin/perl5.28.1\n",
        "var/lib/dpkg/info/libldap-2.4-2:amd64.list":
            "/usr/lib/x86_64-linux-gnu/libldap-2.4.so.2.10.10\n",
        "var/lib/dpkg/info/dash.list": "/bin/dash\n/bin/sh\n",
        f"{SITE}/flask/__init__.py": "",
        f"{SITE}/flask/__pycache__/__init__.cpython-39.pyc": "",
        f"{SITE}/Flask-2.0.1.dist-info/METADATA": "Metadata-Version: 2.1\nName: Flask\nVersion: 2.0.1\n\n",
        f"{SITE}/Flask-2.0.1.dist-info/RECORD":
            "flask/__init__.py,sha256=x,1\nflask/__pycache__/__init__.cpython-39.pyc,,\n",
        f"{SITE}/yaml/__init__.py": "",
        f"{SITE}/_yaml.cpython-39-x86_64-linux-gnu.so": "",
        f"{SITE}/PyYAML-5.3.1.dist-info/METADATA": "Name: PyYAML\nVersion: 5.3.1\n",
        f"{SITE}/PyYAML-5.3.1.dist-info/RECORD":
            "yaml/__init__.py,,\n_yaml.cpython-39-x86_64-linux-gnu.so,,\n",
        "usr/local/bin/gosu": "",
    }
    links = {
        "lib": "usr/lib",
        "bin": "usr/bin",
        "usr/lib/x86_64-linux-gnu/libz.so.1": "libz.so.1.2.11",
        "usr/bin/sh": "dash",
    }
    return make_tar(files, links, hardlinks={"usr/bin/perl": "usr/bin/perl5.28.1"})


@pytest.fixture
def trivy_doc():
    return {
        "SchemaVersion": 2,
        "ArtifactName": "demo:old",
        "Results": [
            {"Target": "demo:old (debian 10.10)", "Class": "os-pkgs", "Type": "debian",
             "Vulnerabilities": [
                 {"VulnerabilityID": "CVE-2022-1664", "PkgName": "dpkg", "InstalledVersion": "1.19.7",
                  "FixedVersion": "1.19.8", "Severity": "CRITICAL", "Title": "dpkg traversal"},
                 {"VulnerabilityID": "CVE-2021-3711", "PkgName": "libssl1.1", "InstalledVersion": "1.1.1d",
                  "FixedVersion": "1.1.1k", "Severity": "CRITICAL"},
                 {"VulnerabilityID": "CVE-2022-37434", "PkgName": "zlib1g", "InstalledVersion": "1.2.11",
                  "Severity": "CRITICAL"},
                 {"VulnerabilityID": "CVE-2023-31484", "PkgName": "perl-base", "InstalledVersion": "5.28.1",
                  "Severity": "HIGH"},
                 {"VulnerabilityID": "CVE-2023-2953", "PkgName": "libldap-2.4-2", "InstalledVersion": "2.4.47",
                  "Severity": "HIGH"},
                 {"VulnerabilityID": "CVE-2099-0001", "PkgName": "ghostpkg", "InstalledVersion": "1",
                  "Severity": "LOW"},
             ]},
            {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
             "Vulnerabilities": [
                 {"VulnerabilityID": "CVE-2023-30861", "PkgName": "flask", "InstalledVersion": "2.0.1",
                  "Severity": "HIGH", "PkgPath": f"{SITE}/Flask-2.0.1.dist-info/METADATA"},
                 {"VulnerabilityID": "CVE-2020-14343", "PkgName": "PyYAML", "InstalledVersion": "5.3.1",
                  "Severity": "CRITICAL", "PkgPath": f"{SITE}/PyYAML-5.3.1.dist-info/METADATA"},
             ]},
            {"Target": "usr/local/bin/gosu", "Class": "lang-pkgs", "Type": "gobinary",
             "Vulnerabilities": [
                 {"VulnerabilityID": "CVE-2023-24538", "PkgName": "stdlib", "InstalledVersion": "1.18.2",
                  "Severity": "CRITICAL"},
             ]},
        ],
    }
