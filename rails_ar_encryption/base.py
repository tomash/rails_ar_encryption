from base64 import b64decode, b64encode
from Crypto.Cipher import AES
from Crypto.Hash import SHA1, SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import zlib
import hashlib
import hmac


def decrypt(message, key, c=False):
    """
    Decrypt message just like it's done on Rails side, see:
    https://github.com/rails/rails/blob/main/activerecord/lib/active_record/encryption/cipher/aes256_gcm.rb
    Args:
        message: Dictionary containing encrypted data with 'p' (payload) and 'h' (headers)
        key: Decryption key
        c: Boolean indicating if the payload is compressed with zlib (default: False)
    """
    headers = message["h"]

    ciphertext = b64decode(message["p"])
    nonce = b64decode(headers["iv"])
    tag = b64decode(headers["at"])

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

    # If compression is enabled, decompress the data
    if c:
        decrypted_data = zlib.decompress(decrypted_data)

    return decrypted_data.decode()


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


def encrypt(message, key, c=False, deterministic=True):
    """
    Encrypt message using Rails 8 ActiveRecord Encryption compatible method.
    Supports both deterministic and non-deterministic encryption modes.
    
    Args:
        message: String message to encrypt
        key: Encryption key (32 bytes)
        c: Boolean indicating if the payload should be compressed with zlib (default: False)
        deterministic: Boolean indicating if encryption should be deterministic (default: True)
    
    Returns:
        Dictionary containing encrypted data with 'p' (payload) and 'h' (headers)
    """
    # Convert message to bytes if it's a string
    if isinstance(message, str):
        message_bytes = message.encode('utf-8')
    else:
        message_bytes = message
    
    # Compress data if requested
    if c:
        message_bytes = zlib.compress(message_bytes)
    
    # Generate IV based on encryption mode
    if deterministic:
        # Generate deterministic IV for deterministic encryption
        iv = _generate_deterministic_iv(message_bytes, key)
    else:
        # Generate random IV for non-deterministic encryption
        iv = _generate_random_iv()
    
    # Create AES-GCM cipher
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    
    # Encrypt the data
    ciphertext, tag = cipher.encrypt_and_digest(message_bytes)
    
    # Encode to base64
    encrypted_payload = b64encode(ciphertext).decode('utf-8')
    iv_b64 = b64encode(iv).decode('utf-8')
    tag_b64 = b64encode(tag).decode('utf-8')
    
    # Create headers
    headers = {
        "iv": iv_b64,
        "at": tag_b64
    }
    
    # Add compression flag if compressed
    if c:
        headers["c"] = True
    
    return {
        "p": encrypted_payload,
        "h": headers
    }


def _generate_deterministic_iv(message_bytes, key):
    """
    Generate a deterministic IV for Rails 8 compatible deterministic encryption.
    Rails uses HMAC-SHA256 with the encryption key to generate deterministic IVs.
    This ensures the same message always produces the same IV.
    """
    # Rails uses HMAC-SHA256 of the message with the encryption key
    # This is the standard approach for deterministic IV generation
    hmac_result = hmac.new(key, message_bytes, hashlib.sha256).digest()
    
    # Use first 12 bytes for IV (AES-GCM requires 12-byte IV)
    return hmac_result[:12]


def _generate_random_iv():
    """
    Generate a random IV for non-deterministic encryption.
    Uses cryptographically secure random number generation.
    """
    # Generate 12 random bytes for IV (AES-GCM requires 12-byte IV)
    return get_random_bytes(12)
