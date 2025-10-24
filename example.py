from rails_ar_encryption.base import derive_key, decrypt, derive_key_rails8

# RUN TEST
password = "ptJvigCRrrlKX29kU4bx80FUmxmjUej0"
salt = "dMoxVXAxoRrnOutfiPyeYqtfMiFICTva"
message = {
    "p": "SY0Ky7wFH3i6s73Bi7LL2cI=",
    "h": {"iv": "mr7kZJHH2DOYZDM6", "at": "qlrSLDRNH0qpB9/ATlHbQg=="},
}

key = derive_key(password, salt)
clear_text = decrypt(message, key)

print("Decrypted data is => {}".format(clear_text))


message2 = {
    "p":"AOtNqMtZu6v8yNAF1OqbB6Fmh1zO9yAssh/7xzkZ1l1Dnsj+gMOgQFv2cuy7FD8wK92VXs7HLA/FkpG0qg8JbXObrYg32mdrV5eC/uTZF7Nsfk97N//UeSWd4JY7Owm22Hn5elvVNX35yhLQYwq/+7IOKaFP4c4h1rFYEu/xhleFQRgF",
    "h":{"iv":"gvmFBJH72UiarC16","at":"+33fl2SfgbP5naS6d4AIcQ==","c":True}
}


key2 = derive_key_rails8(password, salt)
clear_text2 = decrypt(message2, key2, c=True)

print("Decrypted data is => {}".format(clear_text2))
