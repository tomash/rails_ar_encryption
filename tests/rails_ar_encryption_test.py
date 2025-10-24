import pytest
from rails_ar_encryption.base import derive_key, decrypt, derive_key_rails8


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