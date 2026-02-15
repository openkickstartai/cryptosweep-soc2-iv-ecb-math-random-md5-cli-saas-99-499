"""CryptoSweep detection rules — cryptographic misuse patterns."""

RULES = [
    {
        "id": "CS001", "name": "ECB Mode Usage",
        "severity": "CRITICAL", "cwe": "CWE-327",
        "pattern": r"(?i)(MODE_ECB|/ECB/|[\"']ECB[\"']|aes.{0,30}ecb)",
        "description": "ECB mode leaks plaintext patterns — identical blocks produce identical ciphertext.",
        "fix": "Use AES-GCM (AEAD) or AES-CBC with HMAC.",
    },
    {
        "id": "CS002", "name": "MD5 Hash Usage",
        "severity": "HIGH", "cwe": "CWE-328",
        "pattern": r"(?i)(hashlib\.md5|MD5\.new|createHash\([\"']md5|MessageDigest.*MD5|\.md5\()",
        "description": "MD5 is cryptographically broken — collisions are trivial to produce.",
        "fix": "Use SHA-256+ for integrity checks, Argon2/bcrypt for passwords.",
    },
    {
        "id": "CS003", "name": "SHA-1 Hash Usage",
        "severity": "HIGH", "cwe": "CWE-328",
        "pattern": r"(?i)(hashlib\.sha1|SHA1\.new|createHash\([\"']sha1|MessageDigest.*SHA.?1|\.sha1\()",
        "description": "SHA-1 has practical collision attacks (SHAttered, 2017).",
        "fix": "Use SHA-256 or SHA-3 for hashing.",
    },
    {
        "id": "CS004", "name": "Insecure Random",
        "severity": "CRITICAL", "cwe": "CWE-330",
        "pattern": r"(Math\.random\s*\(|random\.random\s*\(|random\.randint\s*\(|rand\.Intn\s*\()",
        "description": "Non-cryptographic PRNG — output is predictable by attackers.",
        "fix": "Use secrets (Python), crypto.randomBytes (JS), crypto/rand (Go).",
    },
    {
        "id": "CS005", "name": "Hardcoded Secret/Key",
        "severity": "CRITICAL", "cwe": "CWE-321",
        "pattern": r"""(?i)\b(secret_key|api_key|private_key|encryption_key|api_secret|auth_token|password|db_password)\s*[=:]\s*[\"'][^\"\']{8,}[\"']""",
        "description": "Hardcoded secrets can be extracted from source code and binaries.",
        "fix": "Use environment variables, HashiCorp Vault, or cloud KMS.",
    },
    {
        "id": "CS006", "name": "Hardcoded IV/Nonce",
        "severity": "HIGH", "cwe": "CWE-329",
        "pattern": r"""(?i)\b(iv|nonce|initialization_vector)\s*[=:]\s*[\"'][^\"\']+[\"']""",
        "description": "Hardcoded or reused IV/nonce destroys encryption confidentiality.",
        "fix": "Generate a fresh random IV/nonce per encryption operation.",
    },
    {
        "id": "CS007", "name": "Deprecated TLS/SSL",
        "severity": "HIGH", "cwe": "CWE-326",
        "pattern": r"(?i)(SSLv[23]|TLSv1[\._]?0|TLSv1[\._]1|PROTOCOL_TLSv1\b|PROTOCOL_SSLv)",
        "description": "TLS 1.0/1.1 and SSL are deprecated with known attacks (POODLE, BEAST).",
        "fix": "Enforce TLS 1.2 minimum, prefer TLS 1.3.",
    },
    {
        "id": "CS008", "name": "Small RSA Key Size",
        "severity": "HIGH", "cwe": "CWE-326",
        "pattern": r"(?i)(key_?size|key_?length|rsa_?bits)\s*[=:(]\s*(512|768|1024)\b",
        "description": "RSA keys under 2048 bits are factorable with current hardware.",
        "fix": "Use RSA-2048 minimum, or switch to Ed25519/ECDSA P-256.",
    },
    {
        "id": "CS009", "name": "DES/3DES Usage",
        "severity": "HIGH", "cwe": "CWE-327",
        "pattern": r"(?i)(DESede|Triple.?DES|\b3DES\b|DES\.new|DES\s*\(|from.*\bDES\b\s*import)",
        "description": "DES (56-bit) and 3DES (64-bit block) are vulnerable to brute-force and Sweet32.",
        "fix": "Use AES-256-GCM.",
    },
    {
        "id": "CS010", "name": "Disabled Certificate Verification",
        "severity": "CRITICAL", "cwe": "CWE-295",
        "pattern": r"(?i)(verify\s*=\s*False|InsecureSkipVerify\s*[:=]\s*true|CERT_NONE|rejectUnauthorized\s*[:=]\s*false|verify_ssl\s*=\s*False)",
        "description": "Disabling TLS certificate verification enables man-in-the-middle attacks.",
        "fix": "Always verify certificates. Use trusted CA bundles.",
    },
]
