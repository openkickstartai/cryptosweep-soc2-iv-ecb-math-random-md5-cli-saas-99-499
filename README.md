# 🔐 CryptoSweep

**Find cryptographic misuses before attackers and auditors do.**

Static scanner that detects hardcoded keys, ECB mode, MD5 passwords, `Math.random()` tokens, disabled TLS verification, and more — across Python, JavaScript, Java, Go, and 8 other languages.

Zero dependencies. Single file. SARIF output for CI/CD.

## 🚀 Quick Start

```bash
pip install pytest  # only needed for tests

# Scan a file
python cryptosweep.py myapp.py

# Scan a directory
python cryptosweep.py ./src --severity HIGH

# SARIF output for GitHub Code Scanning
python cryptosweep.py ./src --format sarif -o results.sarif

# Fail CI on findings
python cryptosweep.py ./src --exit-code
```

## 🔍 What It Detects

| ID | Rule | Severity | CWE |
|--------|-------------------------------|----------|----------|
| CS001 | ECB Mode Usage | CRITICAL | CWE-327 |
| CS002 | MD5 Hash Usage | HIGH | CWE-328 |
| CS003 | SHA-1 Hash Usage | HIGH | CWE-328 |
| CS004 | Insecure Random (Math.random) | CRITICAL | CWE-330 |
| CS005 | Hardcoded Secret/Key | CRITICAL | CWE-321 |
| CS006 | Hardcoded IV/Nonce | HIGH | CWE-329 |
| CS007 | Deprecated TLS/SSL | HIGH | CWE-326 |
| CS008 | Small RSA Key (<2048) | HIGH | CWE-326 |
| CS009 | DES/3DES Usage | HIGH | CWE-327 |
| CS010 | Disabled Cert Verification | CRITICAL | CWE-295 |

## 💰 Pricing

| Feature | Free | Pro ($99/mo) | Enterprise ($499/mo) |
|-------------------------------|------|--------------|----------------------|
| 10 core detection rules | ✅ | ✅ | ✅ |
| CLI scanner | ✅ | ✅ | ✅ |
| SARIF / JSON output | ✅ | ✅ | ✅ |
| GitHub Action integration | ✅ | ✅ | ✅ |
| Custom rule authoring | — | ✅ | ✅ |
| Data-flow analysis (taint) | — | ✅ | ✅ |
| 50+ advanced rules | — | ✅ | ✅ |
| Compliance reports (SOC2/PCI) | — | — | ✅ |
| SBOM crypto inventory | — | — | ✅ |
| SSO / audit trail | — | — | ✅ |
| Priority support & SLA | — | — | ✅ |

## 📊 Why Pay?

1. **SOC2/PCI-DSS/HIPAA audits** require evidence of cryptographic controls — Enterprise generates audit-ready PDF reports
2. **Pro data-flow analysis** catches issues regex can't: a key loaded from env but logged to stdout, an IV generated once and reused across calls
3. **50+ Pro rules** cover NIST SP 800-131A, OWASP Crypto recommendations, and framework-specific patterns (Django, Spring, Express)
4. **Custom rules** let your security team encode org-specific policies ("no AES-128", "only approved KMS providers")

## 🔧 CI/CD Integration

```yaml
# .github/workflows/cryptosweep.yml
- name: CryptoSweep Scan
  run: python cryptosweep.py ./src --format sarif -o crypto.sarif --exit-code
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: crypto.sarif
```

## License

MIT (free tier) — Pro/Enterprise features under commercial license.
