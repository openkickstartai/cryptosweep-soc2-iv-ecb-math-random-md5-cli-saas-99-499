"""Tests for CryptoSweep — cryptographic misuse scanner."""
import json
import os
import tempfile

from cryptosweep import format_text, scan_file, scan_path, to_sarif


def _tmp(code, ext=".py"):
    f = tempfile.NamedTemporaryFile(mode="w", suffix=ext, delete=False)
    f.write(code)
    f.close()
    return f.name


def test_ecb_mode_detected():
    p = _tmp("cipher = AES.new(key, AES.MODE_ECB)\n")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS001" for f in r)
    assert any(f["severity"] == "CRITICAL" for f in r)


def test_md5_hash_detected():
    p = _tmp("digest = hashlib.md5(payload)\n")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS002" for f in r)


def test_sha1_hash_detected():
    p = _tmp("h = hashlib.sha1(data)\n")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS003" for f in r)


def test_weak_random_js():
    p = _tmp("var token = Math.random().toString(36);\n", ".js")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS004" for f in r)


def test_hardcoded_secret_key():
    p = _tmp('secret_key = "super-secret-value-do-not-share"\n')
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS005" for f in r)


def test_hardcoded_iv():
    p = _tmp('iv = "1234567890abcdef"\n')
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS006" for f in r)


def test_disabled_cert_verification():
    p = _tmp("resp = requests.get(url, verify=False)\n")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS010" for f in r)


def test_clean_file_no_findings():
    p = _tmp("import os\nprint(os.getcwd())\n")
    r = scan_file(p)
    os.unlink(p)
    assert len(r) == 0


def test_severity_filter_excludes_lower():
    p = _tmp("digest = hashlib.md5(data)\n")
    r = scan_file(p, min_severity="CRITICAL")
    os.unlink(p)
    assert len(r) == 0  # MD5 is HIGH, not CRITICAL


def test_sarif_output_valid():
    p = _tmp("cipher = AES.new(key, AES.MODE_ECB)\n")
    r = scan_file(p)
    os.unlink(p)
    sarif = json.loads(to_sarif(r))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CS001"


def test_directory_scan():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "vuln.py"), "w") as f:
            f.write('api_key = "sk-live-1234567890abcdef1234"\n')
        findings = scan_path(d)
        assert len(findings) >= 1
        assert findings[0]["rule_id"] == "CS005"


def test_text_format_output():
    p = _tmp("cipher = AES.new(key, AES.MODE_ECB)\n")
    r = scan_file(p)
    os.unlink(p)
    txt = format_text(r)
    assert "CS001" in txt
    assert "ECB" in txt
    assert "Fix:" in txt


def test_des_usage_detected():
    p = _tmp("from Crypto.Cipher import DES\nc = DES.new(key)\n")
    r = scan_file(p)
    os.unlink(p)
    assert any(f["rule_id"] == "CS009" for f in r)
