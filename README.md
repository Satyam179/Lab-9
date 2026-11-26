# Lab 9 - AES Encryption and Decryption (Exp 8)

Name: Satyam | Roll No.: 2301730306

AES-ECB vs AES-GCM using Python `cryptography` (educational demonstration; do not use ECB for sensitive data).

## Run (PowerShell)

```powershell
python -m pip install cryptography
$env:LAB9_AES_KEY = python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
python aes_test.py
Remove-Item Env:LAB9_AES_KEY
```

Expected demonstration: repeated ECB ciphertext blocks, distinct GCM blocks, successful decryption in both modes and rejected modified GCM ciphertext (InvalidTag).

The AES key is generated at runtime and held only in an environment variable. Never commit or screenshot its value.
