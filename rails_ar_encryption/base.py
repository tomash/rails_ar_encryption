from base64 import b64decode
from Crypto.Cipher import AES
from Crypto.Hash import SHA1, SHA256
from Crypto.Protocol.KDF import PBKDF2


def decrypt(message, key):
    """
    Decrypt message just like it's done on Rails side, see:
    https://github.com/rails/rails/blob/main/activerecord/lib/active_record/encryption/cipher/aes256_gcm.rb
    """
    headers = message["h"]

    ciphertext = b64decode(message["p"])
    nonce = b64decode(headers["iv"])
    tag = b64decode(headers["at"])

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    return cipher.decrypt_and_verify(ciphertext, tag).decode()


def derive_key(password, salt):
    """
    Derive the key just like it's done on Rails 7 side, see:
    https://github.com/rails/rails/blob/984c3ef2775781d47efa9f541ce570daa2434a80/activesupport/lib/active_support/key_generator.rb#L39
    Rails 7 uses PBKDF2 with SHA-1, 65536 iterations (2^16), and 32-byte key length.
    """
    return PBKDF2(password, salt, 32, count=2**16, hmac_hash_module=SHA1)

def derive_key_rails8(password, salt):
    """
    Derive key using the same algorithm as Rails ActiveRecord Encryption.
    Rails 8 uses PBKDF2 with SHA-256 (not SHA-1), 65536 iterations (2^16), and 32-byte key length.
    Note: Rails 7 and earlier used SHA-1, Rails 8+ uses SHA-256 by default.
    """
    # Convert password and salt to bytes if they're strings
    if isinstance(password, str):
        password = password.encode('utf-8')
    if isinstance(salt, str):
        salt = salt.encode('utf-8')

    # Use PBKDF2 with SHA-256, 65536 iterations (2^16), 32-byte key length (same as Rails 8+)
    key = PBKDF2(password, salt, 32, count=2**16, hmac_hash_module=SHA256)
    # key = hashlib.pbkdf2_hmac('sha256', password, salt, 65536, 32)
    return key
