from rails_ar_encryption.base import derive_key, decrypt, derive_key_rails8, encrypt


print("\n" + "="*50)
print("DECRYPTION EXAMPLES")
print("="*50)



# RUN TEST
password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
message = {
    "p": "SY0Ky7wFH3i6s73Bi7LL2cI=",
    "h": {"iv": "mr7kZJHH2DOYZDM6", "at": "qlrSLDRNH0qpB9/ATlHbQg=="},
}

print("\n1. Rails 7 (SHA-1 key derivation) Decryption:")

key = derive_key(password, salt)
clear_text = decrypt(message, key)

print("Decrypted data is => {}".format(clear_text))

print("\n1. Rails 8 (SHA-256 key derivation) Decryption:")

message2 = {
    "p":"AOtNqMtZu6v8yNAF1OqbB6Fmh1zO9yAssh/7xzkZ1l1Dnsj+gMOgQFv2cuy7FD8wK92VXs7HLA/FkpG0qg8JbXObrYg32mdrV5eC/uTZF7Nsfk97N//UeSWd4JY7Owm22Hn5elvVNX35yhLQYwq/+7IOKaFP4c4h1rFYEu/xhleFQRgF",
    "h":{"iv":"gvmFBJH72UiarC16","at":"+33fl2SfgbP5naS6d4AIcQ==","c":True}
}


key2 = derive_key_rails8(password, salt)
clear_text2 = decrypt(message2, key2, c=True)

print("Decrypted data is => {}".format(clear_text2))

print("\n" + "="*50)
print("ENCRYPTION EXAMPLES")
print("="*50)

# Example 1: Basic encryption
print("\n1. Basic Encryption:")
message_to_encrypt = "Hello, Rails 8 encryption!"
key_for_encryption = derive_key_rails8(password, salt)
encrypted_message = encrypt(message_to_encrypt, key_for_encryption)
print("Original message:", message_to_encrypt)
print("Encrypted message:", encrypted_message)

# Decrypt it back
decrypted_message = decrypt(encrypted_message, key_for_encryption)
print("Decrypted message:", decrypted_message)
print("Round-trip successful:", message_to_encrypt == decrypted_message)

# Example 2: Deterministic encryption (same input = same output)
print("\n2. Deterministic Encryption Test:")
encrypted1 = encrypt("test message", key_for_encryption)
encrypted2 = encrypt("test message", key_for_encryption)
print("First encryption:", encrypted1)
print("Second encryption:", encrypted2)
print("Are they identical?", encrypted1 == encrypted2)

# Example 3: Compression
print("\n3. Encryption with Compression:")
long_message = "This is a very long message that will benefit from compression. " * 10
encrypted_compressed = encrypt(long_message, key_for_encryption, c=True)
print("Original length:", len(long_message))
print("Compressed encrypted length:", len(encrypted_compressed["p"]))
print("Compression flag set:", encrypted_compressed["h"].get("c", False))

# Decrypt compressed message
decrypted_compressed = decrypt(encrypted_compressed, key_for_encryption, c=True)
print("Decompressed successfully:", long_message == decrypted_compressed)

# Example 4: Non-deterministic encryption
print("\n4. Non-Deterministic Encryption:")
message_to_encrypt = "Hello, non-deterministic encryption!"
encrypted_non_det1 = encrypt(message_to_encrypt, key_for_encryption, deterministic=False)
encrypted_non_det2 = encrypt(message_to_encrypt, key_for_encryption, deterministic=False)
print("Original message:", message_to_encrypt)
print("First encryption:", encrypted_non_det1)
print("Second encryption:", encrypted_non_det2)
print("Are they different?", encrypted_non_det1 != encrypted_non_det2)

# Decrypt both
decrypted1 = decrypt(encrypted_non_det1, key_for_encryption)
decrypted2 = decrypt(encrypted_non_det2, key_for_encryption)
print("Both decrypt to same message:", decrypted1 == decrypted2 == message_to_encrypt)

# Example 5: Comparison between deterministic and non-deterministic
print("\n5. Deterministic vs Non-Deterministic Comparison:")
test_message = "comparison test"
encrypted_det = encrypt(test_message, key_for_encryption, deterministic=True)
encrypted_non_det = encrypt(test_message, key_for_encryption, deterministic=False)

print("Deterministic encryption:", encrypted_det)
print("Non-deterministic encryption:", encrypted_non_det)
print("Are they different?", encrypted_det != encrypted_non_det)

# Both should decrypt to the same message
decrypted_det = decrypt(encrypted_det, key_for_encryption)
decrypted_non_det = decrypt(encrypted_non_det, key_for_encryption)
print("Both decrypt to original:", decrypted_det == decrypted_non_det == test_message)
