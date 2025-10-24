import pytest
from rails_ar_encryption.base import derive_key, decrypt, derive_key_rails8, encrypt


def test_derive_key_is_32_bits():
    key = derive_key("primary key", "key derivation salt")
    assert len(key) == 32


def test_decrypt_success():
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = {
        "p": "SY0Ky7wFH3i6s73Bi7LL2cI=",
        "h": {"iv": "mr7kZJHH2DOYZDM6", "at": "qlrSLDRNH0qpB9/ATlHbQg=="},
    }

    key = derive_key(password, salt)

    assert decrypt(message, key) == "my_secret_message"


def test_decrypt_bad_tag_error():
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = {
        "p": "SY0Ky7wFH3i6s73Bi7LL2cI=",
        "h": {"iv": "mr7kZJHH2DOYZDM6", "at": "d3JvbmcgdGFn"},
    }

    key = derive_key(password, salt)

    with pytest.raises(ValueError, match="MAC check failed"):
        decrypt(message, key)

def test_decrypt_rails8_success():
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = {
        "p": "knGKCfqpXS9d7JMZWrZbxEo=",
        "h": {"iv": "/Gtg6OpYUvfCY0Vr", "at": "lriyszmnSx2mxBNQt84SlQ=="},
    }

    key = derive_key_rails8(password, salt)
    assert decrypt(message, key) == "my_secret_message"

def test_decrypt_rails8_compressed_success():
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = {
        "p":"AOtNqMtZu6v8yNAF1OqbB6Fmh1zO9yAssh/7xzkZ1l1Dnsj+gMOgQFv2cuy7FD8wK92VXs7HLA/FkpG0qg8JbXObrYg32mdrV5eC/uTZF7Nsfk97N//UeSWd4JY7Owm22Hn5elvVNX35yhLQYwq/+7IOKaFP4c4h1rFYEu/xhleFQRgF",
        "h":{"iv":"gvmFBJH72UiarC16","at":"+33fl2SfgbP5naS6d4AIcQ==","c":True}
    }

    key = derive_key_rails8(password, salt)
    assert decrypt(message, key, c=True) == "my_secret_message has to be pretty long to become compressed. Lorem ipsum dolor sit amet, consectetur adipiscing elit. Ut eu nulla posuere, vehicula odio nec, vestibulum massa."


def test_encrypt_basic():
    """Test basic encryption functionality"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key = derive_key_rails8(password, salt)
    encrypted = encrypt(message, key)
    
    # Verify structure
    assert "p" in encrypted
    assert "h" in encrypted
    assert "iv" in encrypted["h"]
    assert "at" in encrypted["h"]
    assert "c" not in encrypted["h"]  # No compression flag
    
    # Verify we can decrypt it back
    decrypted = decrypt(encrypted, key)
    assert decrypted == message


def test_encrypt_compressed():
    """Test encryption with compression"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message has to be pretty long to become compressed. Lorem ipsum dolor sit amet, consectetur adipiscing elit. Ut eu nulla posuere, vehicula odio nec, vestibulum massa."
    
    key = derive_key_rails8(password, salt)
    encrypted = encrypt(message, key, c=True)
    
    # Verify structure
    assert "p" in encrypted
    assert "h" in encrypted
    assert "iv" in encrypted["h"]
    assert "at" in encrypted["h"]
    assert encrypted["h"]["c"] is True  # Compression flag should be set
    
    # Verify we can decrypt it back
    decrypted = decrypt(encrypted, key, c=True)
    assert decrypted == message


def test_encrypt_deterministic():
    """Test that encryption is deterministic (same input produces same output)"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key = derive_key_rails8(password, salt)
    
    # Encrypt the same message twice
    encrypted1 = encrypt(message, key)
    encrypted2 = encrypt(message, key)
    
    # Should produce identical results (deterministic encryption)
    assert encrypted1 == encrypted2


def test_encrypt_decrypt_roundtrip():
    """Test that encrypt -> decrypt produces original message"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    test_messages = [
        "simple message",
        "message with special chars: !@#$%^&*()",
        "unicode message: 你好世界 🌍",
        "very long message " * 100,  # Test with long message
    ]
    
    key = derive_key_rails8(password, salt)
    
    for message in test_messages:
        # Test without compression
        encrypted = encrypt(message, key)
        decrypted = decrypt(encrypted, key)
        assert decrypted == message
        
        # Test with compression (for longer messages)
        if len(message) > 50:
            encrypted_compressed = encrypt(message, key, c=True)
            decrypted_compressed = decrypt(encrypted_compressed, key, c=True)
            assert decrypted_compressed == message


def test_encrypt_different_messages_different_output():
    """Test that different messages produce different encrypted outputs"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    
    key = derive_key_rails8(password, salt)
    
    message1 = "message one"
    message2 = "message two"
    
    encrypted1 = encrypt(message1, key)
    encrypted2 = encrypt(message2, key)
    
    # Different messages should produce different encrypted outputs
    assert encrypted1 != encrypted2
    assert encrypted1["p"] != encrypted2["p"]
    assert encrypted1["h"]["iv"] != encrypted2["h"]["iv"]


def test_encrypt_wrong_key_fails():
    """Test that decrypting with wrong key fails"""
    password1 = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    password2 = "different_password_here"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key1 = derive_key_rails8(password1, salt)
    key2 = derive_key_rails8(password2, salt)
    
    encrypted = encrypt(message, key1)
    
    # Should fail when trying to decrypt with wrong key
    with pytest.raises(ValueError, match="MAC check failed"):
        decrypt(encrypted, key2)


def test_encrypt_non_deterministic():
    """Test that non-deterministic encryption produces different outputs for same input"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key = derive_key_rails8(password, salt)
    
    # Encrypt the same message twice with non-deterministic encryption
    encrypted1 = encrypt(message, key, deterministic=False)
    encrypted2 = encrypt(message, key, deterministic=False)
    
    # Should produce different results (non-deterministic encryption)
    assert encrypted1 != encrypted2
    assert encrypted1["p"] != encrypted2["p"]
    assert encrypted1["h"]["iv"] != encrypted2["h"]["iv"]
    assert encrypted1["h"]["at"] != encrypted2["h"]["at"]


def test_encrypt_non_deterministic_decrypt():
    """Test that non-deterministic encryption can be decrypted correctly"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key = derive_key_rails8(password, salt)
    
    # Encrypt with non-deterministic encryption
    encrypted = encrypt(message, key, deterministic=False)
    
    # Verify structure
    assert "p" in encrypted
    assert "h" in encrypted
    assert "iv" in encrypted["h"]
    assert "at" in encrypted["h"]
    assert "c" not in encrypted["h"]  # No compression flag
    
    # Verify we can decrypt it back
    decrypted = decrypt(encrypted, key)
    assert decrypted == message


def test_encrypt_non_deterministic_compressed():
    """Test non-deterministic encryption with compression"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message has to be pretty long to become compressed. Lorem ipsum dolor sit amet, consectetur adipiscing elit. Ut eu nulla posuere, vehicula odio nec, vestibulum massa."
    
    key = derive_key_rails8(password, salt)
    
    # Encrypt with non-deterministic encryption and compression
    encrypted = encrypt(message, key, c=True, deterministic=False)
    
    # Verify structure
    assert "p" in encrypted
    assert "h" in encrypted
    assert "iv" in encrypted["h"]
    assert "at" in encrypted["h"]
    assert encrypted["h"]["c"] is True  # Compression flag should be set
    
    # Verify we can decrypt it back
    decrypted = decrypt(encrypted, key, c=True)
    assert decrypted == message


def test_encrypt_deterministic_vs_non_deterministic():
    """Test that deterministic and non-deterministic encryption behave differently"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    message = "my_secret_message"
    
    key = derive_key_rails8(password, salt)
    
    # Encrypt with deterministic encryption
    encrypted_det = encrypt(message, key, deterministic=True)
    
    # Encrypt with non-deterministic encryption
    encrypted_non_det = encrypt(message, key, deterministic=False)
    
    # Should produce different results
    assert encrypted_det != encrypted_non_det
    assert encrypted_det["p"] != encrypted_non_det["p"]
    assert encrypted_det["h"]["iv"] != encrypted_non_det["h"]["iv"]
    assert encrypted_det["h"]["at"] != encrypted_non_det["h"]["at"]
    
    # But both should decrypt to the same original message
    decrypted_det = decrypt(encrypted_det, key)
    decrypted_non_det = decrypt(encrypted_non_det, key)
    assert decrypted_det == message
    assert decrypted_non_det == message


def test_encrypt_non_deterministic_roundtrip():
    """Test that non-deterministic encrypt -> decrypt produces original message"""
    password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
    salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
    test_messages = [
        "simple message",
        "message with special chars: !@#$%^&*()",
        "unicode message: 你好世界 🌍",
        "very long message " * 100,  # Test with long message
    ]
    
    key = derive_key_rails8(password, salt)
    
    for message in test_messages:
        # Test without compression
        encrypted = encrypt(message, key, deterministic=False)
        decrypted = decrypt(encrypted, key)
        assert decrypted == message
        
        # Test with compression (for longer messages)
        if len(message) > 50:
            encrypted_compressed = encrypt(message, key, c=True, deterministic=False)
            decrypted_compressed = decrypt(encrypted_compressed, key, c=True)
            assert decrypted_compressed == message