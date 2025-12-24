#!/usr/bin/env python3
"""
Globle Game Encryption/Decryption Script

This script can encrypt and decrypt Globle game answers using the same
CryptoJS-compatible AES-256-CBC encryption with EVP_BytesToKey key derivation.
"""

import base64
import json
import os
from datetime import datetime
from hashlib import md5
from pathlib import Path
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# The encryption key used by the game (from Game-BAZcqKXr.js line 1357)
GLOBLE_KEY = "ee53e68c3074206a002bf01333b047d5"

# Load country names
_COUNTRY_NAMES = None
def _load_country_names():
    """Load country names from JSON file."""
    global _COUNTRY_NAMES
    if _COUNTRY_NAMES is None:
        json_path = Path(__file__).parent / "country_names.json"
        if json_path.exists():
            with open(json_path, 'r') as f:
                _COUNTRY_NAMES = json.load(f)
        else:
            _COUNTRY_NAMES = []
    return _COUNTRY_NAMES


def evp_bytes_to_key(password: str, salt: bytes, key_len: int = 32, iv_len: int = 16) -> tuple[bytes, bytes]:
    """
    OpenSSL-compatible EVP_BytesToKey key derivation using MD5.
    
    This function replicates OpenSSL's key derivation process:
    - Uses MD5 hash
    - Single iteration
    - Derives key and IV from password + salt
    
    Args:
        password: The password/key string
        salt: 8-byte salt
        key_len: Length of key in bytes (default 32 for AES-256)
        iv_len: Length of IV in bytes (default 16 for AES)
    
    Returns:
        Tuple of (key, iv) as bytes
    """
    d = d_i = b''
    password_bytes = password.encode('utf-8')
    
    while len(d) < key_len + iv_len:
        d_i = md5(d_i + password_bytes + salt).digest()
        d += d_i
    
    key = d[:key_len]
    iv = d[key_len:key_len + iv_len]
    return key, iv


def decrypt_answer(encrypted_b64: str, key: str = GLOBLE_KEY, return_name: bool = True):
    """
    Decrypt a Globle game answer from base64 encrypted string.
    
    The encrypted format is:
    - Base64 encoded
    - Starts with "Salted__" (8 bytes)
    - Followed by 8-byte salt
    - Followed by AES-256-CBC ciphertext
    
    Args:
        encrypted_b64: Base64 encoded encrypted string
        key: Encryption key (defaults to Globle game key)
        return_name: If True, return dict with index and name. If False, return just index.
    
    Returns:
        If return_name is True: dict with 'index' and 'name' keys
        If return_name is False: integer country index
    """
    # Decode base64
    data = base64.b64decode(encrypted_b64)
    
    # Check for "Salted__" header
    if data[:8] != b'Salted__':
        raise ValueError("Invalid ciphertext format: missing 'Salted__' header")
    
    # Extract salt and ciphertext
    salt = data[8:16]
    encrypted = data[16:]
    
    # Derive key and IV using EVP_BytesToKey
    key_bytes, iv = evp_bytes_to_key(key, salt, key_len=32, iv_len=16)
    
    # Decrypt using AES-256-CBC
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(encrypted), AES.block_size)
    
    # Convert to UTF-8 string and parse as integer
    decrypted_str = decrypted.decode('utf-8')
    country_index = int(decrypted_str)
    
    if return_name:
        country_names = _load_country_names()
        if 0 <= country_index < len(country_names):
            country_name = country_names[country_index]
            return {'index': country_index, 'name': country_name}
        else:
            return {'index': country_index, 'name': f'Unknown (index {country_index})'}
    
    return country_index


def fetch_answer(day: str = None, list_size: int = None, base_url: str = "https://globle-game.com") -> dict:
    """
    Fetch the encrypted answer from the Globle game server.
    
    Args:
        day: Date in YYYY-MM-DD format. If None, uses today's date.
        list_size: Number of countries in the list. If None, uses length of country_names.json.
        base_url: Base URL for the API (default: https://globle-game.com)
    
    Returns:
        dict with 'encrypted', 'day', 'list_size', and 'decrypted' (if successful)
    
    Raises:
        ImportError: If requests library is not installed
        Exception: If the API request fails
    """
    if not HAS_REQUESTS:
        raise ImportError(
            "requests library is required for fetching answers. "
            "Install it with: pip install requests"
        )
    
    # Get current date if not provided
    if day is None:
        day = datetime.now().strftime("%Y-%m-%d")
    
    # Get list size from country names if not provided
    if list_size is None:
        country_names = _load_country_names()
        list_size = len(country_names)
    
    # Build the API URL
    url = f"{base_url}/answer?day={day}&list={list_size}"
    
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        
        if not data.get("answer"):
            raise ValueError("No answer in server response")
        
        encrypted = data["answer"]
        
        # Decrypt the answer
        try:
            decrypted = decrypt_answer(encrypted, return_name=True)
        except Exception as e:
            decrypted = {"error": str(e)}
        
        return {
            "day": day,
            "list_size": list_size,
            "encrypted": encrypted,
            "message": data.get("message", ""),
            "decrypted": decrypted
        }
    except requests.exceptions.RequestException as e:
        raise Exception(f"Failed to fetch answer from server: {e}")


def encrypt_answer(country_index: int, key: str = GLOBLE_KEY) -> str:
    """
    Encrypt a Globle game answer (country index) to base64 encrypted string.
    
    Args:
        country_index: Integer country index to encrypt
        key: Encryption key (defaults to Globle game key)
    
    Returns:
        Base64 encoded encrypted string in OpenSSL format
    """
    # Convert index to string
    plaintext = str(country_index)
    
    # Generate random 8-byte salt
    salt = os.urandom(8)
    
    # Derive key and IV using EVP_BytesToKey
    key_bytes, iv = evp_bytes_to_key(key, salt, key_len=32, iv_len=16)
    
    # Encrypt using AES-256-CBC with PKCS7 padding
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(plaintext.encode('utf-8'), AES.block_size))
    
    # Prepend "Salted__" + salt and base64 encode
    result = b"Salted__" + salt + encrypted
    encrypted_b64 = base64.b64encode(result).decode('utf-8')
    
    return encrypted_b64


def test_decryption():
    """Test decryption with the provided example."""
    print("Testing decryption...")
    encrypted = "U2FsdGVkX1/AJe2mL566fYcuVdKi8pfCEM5UwE5Sidw="
    
    try:
        result = decrypt_answer(encrypted, return_name=True)
        print(f"✓ Decryption successful!")
        print(f"  Encrypted: {encrypted}")
        print(f"  Country index: {result['index']}")
        print(f"  Country name: {result['name']}")
        return result['index']
    except Exception as e:
        print(f"✗ Decryption failed: {e}")
        return None


def test_encryption():
    """Test encryption and verify round-trip."""
    print("\nTesting encryption...")
    
    # Test with a sample index
    test_index = 42
    
    try:
        encrypted = encrypt_answer(test_index)
        print(f"✓ Encryption successful!")
        print(f"  Original index: {test_index}")
        print(f"  Encrypted: {encrypted}")
        
        # Test round-trip
        decrypted = decrypt_answer(encrypted, return_name=False)
        result = decrypt_answer(encrypted, return_name=True)
        print(f"\nTesting round-trip...")
        if decrypted == test_index:
            print(f"✓ Round-trip successful! ({test_index} -> encrypted -> {decrypted})")
            print(f"  Country: {result['name']}")
            return True
        else:
            print(f"✗ Round-trip failed! Expected {test_index}, got {decrypted}")
            return False
    except Exception as e:
        print(f"✗ Encryption failed: {e}")
        return False


def test_fetch_answer():
    """Test fetching answer from server."""
    print("\nTesting fetch from server...")
    try:
        result = fetch_answer()
        print(f"✓ Fetch successful!")
        print(f"  Day: {result['day']}")
        print(f"  List size: {result['list_size']}")
        print(f"  Encrypted: {result['encrypted']}")
        if 'error' in result['decrypted']:
            print(f"  ✗ Decryption error: {result['decrypted']['error']}")
        else:
            print(f"  Decrypted index: {result['decrypted']['index']}")
            print(f"  Country name: {result['decrypted']['name']}")
        return result
    except ImportError as e:
        print(f"⚠ {e}")
        print("  Install requests with: pip install requests")
        return None
    except Exception as e:
        print(f"✗ Fetch failed: {e}")
        return None


def main():
    """Main function to run tests."""
    print("=" * 60)
    print("Globle Game Encryption/Decryption Test")
    print("=" * 60)
    
    # Test decryption with provided example
    country_index = test_decryption()
    
    # Test encryption and round-trip
    if country_index is not None:
        # Test round-trip with the decrypted value
        print(f"\nTesting round-trip with decrypted index {country_index}...")
        try:
            encrypted = encrypt_answer(country_index)
            decrypted = decrypt_answer(encrypted, return_name=False)
            if decrypted == country_index:
                result = decrypt_answer(encrypted, return_name=True)
                print(f"✓ Round-trip successful! ({country_index} -> encrypted -> {decrypted})")
                print(f"  Country: {result['name']}")
            else:
                print(f"✗ Round-trip failed! Expected {country_index}, got {decrypted}")
        except Exception as e:
            print(f"✗ Round-trip failed: {e}")
    
    # Test general encryption
    test_encryption()
    
    # Test fetching from server
    test_fetch_answer()
    
    print("\n" + "=" * 60)
    print("All tests completed!")
    print("=" * 60)


def fetch_and_display(day: str = None, list_size: int = None):
    """
    Fetch answer from server and display encrypted and decrypted information.
    
    Args:
        day: Date in YYYY-MM-DD format. If None, uses today's date.
        list_size: Number of countries in the list. If None, uses length of country_names.json.
    """
    print("=" * 60)
    print("Fetching Globle Answer from Server")
    print("=" * 60)
    
    try:
        result = fetch_answer(day=day, list_size=list_size)
        
        print(f"\n📅 Date: {result['day']}")
        print(f"📊 List size: {result['list_size']}")
        print(f"\n🔒 Encrypted answer:")
        print(f"   {result['encrypted']}")
        
        if 'error' in result['decrypted']:
            print(f"\n❌ Decryption error: {result['decrypted']['error']}")
        else:
            print(f"\n🔓 Decrypted:")
            print(f"   Index: {result['decrypted']['index']}")
            print(f"   Country: {result['decrypted']['name']}")
        
        print("\n" + "=" * 60)
        return result
        
    except ImportError as e:
        print(f"\n❌ {e}")
        print("   Install requests with: pip install requests")
        return None
    except Exception as e:
        print(f"\n❌ Error: {e}")
        return None


if __name__ == "__main__":
    import sys
    
    # Check if command line arguments are provided
    if len(sys.argv) > 1:
        # Command line mode: fetch and display
        day = sys.argv[1] if len(sys.argv) > 1 else None
        list_size = int(sys.argv[2]) if len(sys.argv) > 2 else None
        fetch_and_display(day=day, list_size=list_size)
    else:
        # Run all tests
        main()

