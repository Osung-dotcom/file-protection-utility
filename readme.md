# File Protection Utility

Encrypt and decrypt files with a password.

## Install
pip install cryptography

## Use
python file_protector.py encrypt sample.txt secret.enc --password 1234
python file_protector.py decrypt secret.enc recovered.txt --password 1234

## Features
- AES encryption with Fernet
- Password-based key (PBKDF2, 600k iterations)
- Wrong password is rejected
