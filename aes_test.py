import os
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import padding
from cryptography.exceptions import InvalidTag

key = base64.b64decode(os.environ["LAB9_AES_KEY"])
with open("message.txt", "rb") as f:
    data = f.read()

padder = padding.PKCS7(128).padder()
padded = padder.update(data) + padder.finalize()

cipher = Cipher(algorithms.AES(key), modes.ECB())
encryptor = cipher.encryptor()
ecb_data = encryptor.update(padded) + encryptor.finalize()

decryptor = cipher.decryptor()
decrypted = decryptor.update(ecb_data) + decryptor.finalize()
unpadder = padding.PKCS7(128).unpadder()
ecb_plain = unpadder.update(decrypted) + unpadder.finalize()

nonce = os.urandom(12)
aesgcm = AESGCM(key)
gcm_data = aesgcm.encrypt(nonce, data, None)
gcm_plain = aesgcm.decrypt(nonce, gcm_data, None)

with open("ecb_ciphertext.bin", "wb") as f:
    f.write(ecb_data)

with open("gcm_ciphertext.bin", "wb") as f:
    f.write(nonce + gcm_data)

with open("ciphertexts.txt", "w") as f:
    f.write("ECB: " + ecb_data.hex() + "\n")
    f.write("GCM: " + (nonce + gcm_data).hex() + "\n")

ecb_blocks = [ecb_data[i:i+16] for i in range(0, len(ecb_data), 16)]
gcm_blocks = [gcm_data[i:i+16] for i in range(0, len(data), 16)]

print("ECB ciphertext blocks:")
for block in ecb_blocks[:4]:
    print(block.hex())

print("\nGCM ciphertext blocks:")
for block in gcm_blocks[:4]:
    print(block.hex())

print("\nECB repeated blocks:", len(ecb_blocks) - len(set(ecb_blocks)))
print("GCM repeated blocks:", len(gcm_blocks) - len(set(gcm_blocks)))
print("ECB decryption:", "SUCCESS" if ecb_plain == data else "FAILED")
print("GCM decryption:", "SUCCESS" if gcm_plain == data else "FAILED")

tampered = bytearray(gcm_data)
tampered[0] ^= 1

try:
    aesgcm.decrypt(nonce, bytes(tampered), None)
    print("Tampering accepted")
except InvalidTag:
    print("GCM authentication FAILED after tampering - Correct")
