"""PostgreSQL SCRAM-SHA-256 password verifier builder (RFC 5802)."""
import base64
import hashlib
import hmac
import os


def scram_sha256(password: str, iterations: int = 4096, salt: bytes | None = None) -> str:
    """Return a PostgreSQL SCRAM-SHA-256 verifier string without sending cleartext in SQL."""
    if not password:
        raise ValueError('Password must not be empty.')
    if salt is None:
        salt = os.urandom(16)
    salted = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    client_key = hmac.new(salted, b'Client Key', hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b'Server Key', hashlib.sha256).digest()
    b64 = lambda data: base64.b64encode(data).decode('ascii')
    return f'SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}'
