# 🔓 Globle Crypto - Decrypt Daily Mystery Countries

A Python tool to decrypt and encrypt Globle game answers. Reverse-engineered from the official [Globle game](https://globle-game.com) to decrypt the daily mystery country answers using AES-256-CBC encryption with OpenSSL-compatible key derivation.

## ✨ Features

- 🔓 **Decrypt** encrypted Globle answers to reveal the mystery country
- 🔒 **Encrypt** country indices to generate valid encrypted answers
- 🌐 **Fetch** current day's answer directly from the Globle API
- 📊 **Display** encrypted value, country index, and country name
- 🔄 **Round-trip** encryption/decryption verification

## 🚀 Installation

1. Clone this repository:

```bash
git clone <repository-url>
cd Globle
```

2. Create a virtual environment (recommended):

```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

## 📖 Usage

### Command Line

Fetch and display today's answer:

```bash
python3 globle_crypto.py
```

Fetch a specific date:

```bash
python3 globle_crypto.py 2025-12-24
```

Fetch with specific list size:

```bash
python3 globle_crypto.py 2025-12-24 197
```

### Python API

```python
from globle_crypto import decrypt_answer, encrypt_answer, fetch_answer

# Decrypt an encrypted answer
result = decrypt_answer("U2FsdGVkX1/AJe2mL566fYcuVdKi8pfCEM5UwE5Sidw=")
print(f"Country: {result['name']} (index: {result['index']})")

# Encrypt a country index
encrypted = encrypt_answer(170)
print(f"Encrypted: {encrypted}")

# Fetch today's answer from server
result = fetch_answer()
print(f"Today's country: {result['decrypted']['name']}")
```

## 🔧 How It Works

The script reverse-engineers the encryption mechanism used by the Globle game:

- **Algorithm**: AES-256-CBC
- **Key Derivation**: EVP_BytesToKey (MD5-based, OpenSSL compatible)
- **Format**: OpenSSL "Salted\_\_" format with base64 encoding
- **Key**: Extracted from the game's JavaScript source code

The encrypted answer is a base64-encoded string containing:

1. "Salted\_\_" header (8 bytes)
2. Random salt (8 bytes)
3. AES-encrypted country index

## 📝 Files

- `globle_crypto.py` - Main encryption/decryption script
- `country_names.json` - List of countries indexed by the game
- `requirements.txt` - Python dependencies

## 🙏 Credits

This tool is a reverse-engineering project based on the official **Globle** game created by [the-abe-train](https://github.com/the-abe-train/globle).

**Original Game**: [Globle](https://globle-game.com) - A geography guessing game inspired by Wordle.

**Original Repository**: [the-abe-train/globle](https://github.com/the-abe-train/globle)

This project is for educational purposes and is not affiliated with the original Globle game.

## 📄 License

This project is provided as-is for educational purposes. Please refer to the original Globle game's license for the game itself.
