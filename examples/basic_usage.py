"""
Basic usage examples for PII-Safe.
"""
from pii_safe import PIISafe

# --- Example 1: Redact mode (default) ---
safe = PIISafe(mode="redact")

text = """
Hi, my name is Priya Sharma.
You can reach me at priya@example.com or call +91-98765-43210.
My Aadhaar number is 1234 5678 9012 and PAN is ABCDE1234F.
"""

print("=== Original Text ===")
print(text)

print("=== Redacted Text ===")
print(safe.process(text))

# --- Example 2: Pseudonymize mode ---
pseudo = PIISafe(mode="pseudonymize")
print("=== Pseudonymized Text ===")
print(pseudo.process(text))

# --- Example 3: Just scan for PII without changing text ---
print("=== PII Entities Found ===")
for entity in safe.scan(text):
    print(f"  [{entity.type}] => '{entity.value}' at position {entity.start}-{entity.end}")
