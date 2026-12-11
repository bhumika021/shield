"""Unit tests for ops script hardening and proxy-aware login rate limiting (issue #42)."""
import base64
import hashlib
import hmac
import importlib
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.scram import scram_sha256


class TestScramSha256(unittest.TestCase):
    def test_verifier_matches_rfc5802_derivation(self):
        salt = b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10'
        verifier = scram_sha256('pencil', iterations=4096, salt=salt)
        prefix, rest = verifier.split('$', 1)
        self.assertEqual(prefix, 'SCRAM-SHA-256')
        iter_salt, keys = rest.split('$', 1)
        iters, b64_salt = iter_salt.split(':', 1)
        self.assertEqual(iters, '4096')
        self.assertEqual(base64.b64decode(b64_salt), salt)
        b64_stored, b64_server = keys.split(':', 1)

        salted = hashlib.pbkdf2_hmac('sha256', b'pencil', salt, 4096)
        expected_stored = hashlib.sha256(hmac.new(salted, b'Client Key', hashlib.sha256).digest()).digest()
        expected_server = hmac.new(salted, b'Server Key', hashlib.sha256).digest()
        self.assertEqual(base64.b64decode(b64_stored), expected_stored)
        self.assertEqual(base64.b64decode(b64_server), expected_server)

    def test_empty_password_rejected_and_salts_unique(self):
        with self.assertRaises(ValueError):
            scram_sha256('')
        self.assertNotEqual(scram_sha256('same-secret'), scram_sha256('same-secret'))


class TestSanitizedBuildEnv(unittest.TestCase):
    def test_secrets_stripped_from_npm_build_env(self):
        stubs = {}
        if 'psycopg' not in sys.modules:
            fake_psycopg = types.ModuleType('psycopg')
            fake_psycopg.sql = types.SimpleNamespace(SQL=lambda s: s, Identifier=lambda s: s)
            fake_psycopg.Error = Exception
            stubs['psycopg'] = fake_psycopg
        with mock.patch.dict(sys.modules, stubs):
            check_access = importlib.import_module('scripts.check_access')
            env = check_access.sanitized_build_env({
                'PATH': '/usr/bin',
                'NODE_ENV': 'production',
                'NPM_CONFIG_CACHE': '/tmp/npm',
                'ADMIN_DATABASE_URL': 'postgresql://owner:secret@127.0.0.1/db',
                'DATABASE_URL': 'postgresql://app:secret@127.0.0.1/db',
                'WORKER_DATABASE_URL': 'postgresql://worker:secret@127.0.0.1/db',
                'APP_DB_PASSWORD': 'app-secret',
                'WORKER_DB_PASSWORD': 'worker-secret',
                'MEDIA_SIGNING_KEY': 'signing-secret',
                'SUPABASE_SECRET_KEY': 'sb_secret_xyz',
            })
        self.assertEqual(env, {
            'PATH': '/usr/bin',
            'NODE_ENV': 'production',
            'NPM_CONFIG_CACHE': '/tmp/npm',
        })


class TestSetupAndRuntimeHardening(unittest.TestCase):
    def test_setup_skips_demo_seed_without_loopback_and_uses_scram(self):
        executed = []

        class FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                executed.append(str(query))
                return types.SimpleNamespace(fetchone=lambda: None)

        fake_psycopg = types.ModuleType('psycopg')
        fake_psycopg.connect = lambda dsn: FakeConn()
        fake_psycopg.sql = types.SimpleNamespace(
            SQL=lambda tmpl: types.SimpleNamespace(format=lambda *a: tmpl.format(*a)),
            Identifier=lambda s: s,
            Literal=lambda s: f"'{s}'",
        )
        fake_argon2 = types.ModuleType('argon2')
        fake_argon2.PasswordHasher = lambda: types.SimpleNamespace(hash=lambda p: 'hash:' + p)

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                'ADMIN_DATABASE_URL': 'postgresql://owner:pw@db.example.com:5432/shield',
                'APP_DB_PASSWORD': 'app-password-1',
                'WORKER_DB_PASSWORD': 'worker-password-2',
                'SHIELD_LOCAL_DEMO': '1',
            }
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.dict(sys.modules, {'psycopg': fake_psycopg, 'argon2': fake_argon2}):
                sys.modules.pop('scripts.setup', None)
                import scripts.setup as setup_mod
                setup_mod.R = Path(tmp)
                self.assertFalse(setup_mod.seed_demo)

        joined = '\n'.join(executed)
        self.assertIn('SCRAM-SHA-256$', joined)
        self.assertNotIn('app-password-1', joined)
        self.assertNotIn('worker-password-2', joined)
        self.assertNotIn('INSERT INTO users', joined)

    def test_setup_rejects_shared_app_worker_password(self):
        fake_psycopg = types.ModuleType('psycopg')
        fake_psycopg.sql = types.SimpleNamespace()
        fake_argon2 = types.ModuleType('argon2')
        fake_argon2.PasswordHasher = lambda: None
        env = {
            'ADMIN_DATABASE_URL': 'postgresql://owner:pw@127.0.0.1:5432/shield',
            'APP_DB_PASSWORD': 'same-password',
            'WORKER_DB_PASSWORD': 'same-password',
        }
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.dict(sys.modules, {'psycopg': fake_psycopg, 'argon2': fake_argon2}):
            sys.modules.pop('scripts.setup', None)
            with self.assertRaises(ValueError):
                importlib.import_module('scripts.setup')


class TestClientIpResolution(unittest.TestCase):
    def _load_client_ip(self):
        try:
            from backend.app.main import client_ip
            return client_ip
        except ImportError:
            # Extract client_ip and _trusted_proxy_networks without optional FastAPI deps.
            import ast
            src = (ROOT / 'backend/app/main.py').read_text()
            tree = ast.parse(src)
            ns = {'os': os, 'ipaddress': __import__('ipaddress'), 'Request': object}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.name in ('_trusted_proxy_networks', 'client_ip'):
                    exec(compile(ast.Module(body=[node], type_ignores=[]), str(ROOT / 'backend/app/main.py'), 'exec'), ns)
            return ns['client_ip']

    def test_ignores_forwarded_header_when_untrusted(self):
        client_ip = self._load_client_ip()
        req = types.SimpleNamespace(
            client=types.SimpleNamespace(host='198.51.100.10'),
            headers={'x-forwarded-for': '203.0.113.99'},
        )
        with mock.patch.dict(os.environ, {'TRUSTED_PROXIES': ''}, clear=False):
            self.assertEqual(client_ip(req), '198.51.100.10')

    def test_strips_trusted_proxies_right_to_left(self):
        client_ip = self._load_client_ip()
        req = types.SimpleNamespace(
            client=types.SimpleNamespace(host='127.0.0.1'),
            headers={'x-forwarded-for': '198.51.100.5, 203.0.113.7, 10.0.0.4'},
        )
        with mock.patch.dict(os.environ, {'TRUSTED_PROXIES': '127.0.0.1,10.0.0.0/8'}, clear=False):
            self.assertEqual(client_ip(req), '203.0.113.7')


if __name__ == '__main__':
    unittest.main()
