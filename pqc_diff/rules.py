"""Patterns for Shor-breakable public key crypto (RSA, DH, ECC) in common languages.

Symmetric ciphers and hashes are not listed: Grover only halves their strength,
so AES-256 and SHA-256 remain fine. Each rule is (id, algorithm, regex)."""
import re

RULES = [
    ("PQD001", "RSA", r"\bRSA\.(generate|new|import_key|construct)\b|rsa\.generate_private_key|RSA_generate_key|KeyPairGenerator\.getInstance\(\s*\"RSA\"|generateKeyPair(Sync)?\(\s*['\"]rsa['\"]|\brsa\.GenerateKey\b|\bRSAPublicKey\b|\bPKCS1v15\b|\bOAEP\b"),
    ("PQD002", "ECDSA/ECC", r"\bec\.generate_private_key|\bECDSA\b|\becdsa\.GenerateKey\b|\bSECP256K1\b|\bSECP(256|384|521)R1\b|\bprime256v1\b|\bsecp256k1\b|\bP-?256\b|KeyPairGenerator\.getInstance\(\s*\"EC\"|generateKeyPair(Sync)?\(\s*['\"]ec['\"]|\belliptic\.P(256|384|521)\(\)"),
    ("PQD003", "Ed25519/X25519", r"\b[Ee]d25519\b|\b[Xx]25519(?!MLKEM)\b|\bed448\b|\bx448\b|\bnacl\.(signing|public)\b"),
    ("PQD004", "Diffie-Hellman/DSA", r"\bdh\.generate_parameters\b|\bDiffieHellman\b|createDiffieHellman|\bDSA\.generate\b|\bdsa\.generate_private_key\b|KeyPairGenerator\.getInstance\(\s*\"(DH|DSA)\"|\bECDH\b"),
    ("PQD005", "Key material", r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----|ssh-(rsa|dss|ed25519)\s|ecdsa-sha2-nistp"),
    ("PQD006", "Classical TLS/JWT setting", r"['\"](RS|ES|PS)(256|384|512)['\"]|['\"]EdDSA['\"]|ECDHE-(RSA|ECDSA)-|ssl_ecdh_curve\s+(prime256v1|secp384r1|X25519)\s*;"),
]
COMPILED = [(i, a, re.compile(p)) for i, a, p in RULES]
EXEMPT = re.compile(r"pqc-ok|pqc:\s*allow", re.I)
SKIP_EXT = {".md", ".txt", ".rst", ".lock", ".sum", ".svg", ".png", ".jpg"}
