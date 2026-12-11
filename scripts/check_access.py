"""Run access regressions in disposable LOCAL databases, preserving active product data.

Load the private local development environment first. Requires the documented Python,
Node, PostgreSQL/PostGIS and Playwright dependencies. Never targets hosted databases.
"""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit
from urllib.request import urlopen
import uuid
import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[1]
SAFE_BUILD_ENV_KEYS = (
    'PATH', 'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
    'TEMP', 'TMP', 'TMPDIR', 'SystemRoot', 'ComSpec',
    'LANG', 'LC_ALL', 'CI', 'NODE_ENV', 'NODE_OPTIONS',
)


def sanitized_build_env(source_env=None):
    source = os.environ if source_env is None else source_env
    return {
        k: v for k, v in source.items()
        if k in SAFE_BUILD_ENV_KEYS or k.startswith('NPM_CONFIG_')
    }


def scoped_url(dsn, name):
    endpoint = urlsplit(dsn)
    if endpoint.scheme not in ('postgres', 'postgresql') or endpoint.hostname not in ('127.0.0.1', 'localhost', '::1'):
        raise ValueError('Use explicitly loopback local development database URLs.')
    return urlunsplit((endpoint.scheme, endpoint.netloc, '/' + name, endpoint.query, endpoint.fragment))


def check_suite(suite, port):
    name = 'shield_access_check_' + uuid.uuid4().hex[:12]
    environment = os.environ.copy()
    source_admin = environment['ADMIN_DATABASE_URL']
    for key in ('ADMIN_DATABASE_URL', 'DATABASE_URL', 'WORKER_DATABASE_URL'):
        environment[key] = scoped_url(environment[key], name)
    processes = []
    ROOT.joinpath('.runtime').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='access-check-', dir=ROOT / '.runtime') as scratch:
        environment.update(AUTH_MODE='local', SHIELD_DB_SCHEMA='public', SHIELD_LOCAL_DEMO='1',
                           SHIELD_DEPLOYMENT_ENV='test', MEDIA_BACKEND='local', MEDIA_ROOT=str(Path(scratch) / 'media'),
                           SHIELD_TEST_URL=f'http://127.0.0.1:{port}',
                           ALLOWED_ORIGINS=f'http://127.0.0.1:{port},http://127.0.0.1:4180,http://testserver')
        with psycopg.connect(source_admin, autocommit=True) as connection:
            connection.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
        try:
            subprocess.run([sys.executable, 'scripts/setup.py'], cwd=ROOT, env=environment, check=True)
            if suite == 'backend':
                subprocess.run([sys.executable, '-m', 'pytest', 'backend/tests', '-q', '--tb=short',
                                '--junitxml=.runtime/rbac-backend-results.xml'], cwd=ROOT, env=environment, check=True)
                return
            # Refuse an occupied port before launching; never fall through to the
            # active hosted preview or archival source application.
            with socket.socket() as probe:
                probe.bind(('127.0.0.1', port))
            build_env = sanitized_build_env()
            subprocess.run(['npm', '--prefix', 'frontend', 'run', 'build'], cwd=ROOT, env=build_env, check=True)
            subprocess.run([sys.executable, 'scripts/build_sw.py'], cwd=ROOT, env=build_env, check=True)
            with (ROOT / '.runtime/rbac-browser-server.log').open('w') as log:
                try:
                    api = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'backend.app.main:app',
                                            '--host', '127.0.0.1', '--port', str(port), '--no-access-log'],
                                           cwd=ROOT, env=environment, stdout=log, stderr=log)
                    processes.append(api)
                    for _ in range(100):
                        if api.poll() is not None:
                            raise RuntimeError('Disposable test API exited before readiness.')
                        try:
                            with urlopen(environment['SHIELD_TEST_URL'] + '/api/v1/health/ready', timeout=2) as response:
                                if response.status == 200:
                                    break
                        except OSError:
                            time.sleep(.1)
                    else:
                        raise RuntimeError('Disposable test API did not become ready.')
                    processes.append(subprocess.Popen([sys.executable, '-m', 'backend.app.worker'], cwd=ROOT,
                                     env={**environment, 'DATABASE_URL': environment['WORKER_DATABASE_URL']}, stdout=log, stderr=log))
                    subprocess.run(['node', 'frontend/node_modules/@playwright/test/cli.js', 'test',
                                    '--config=frontend/playwright.config.ts'], cwd=ROOT, env=environment, check=True)
                finally:
                    for process in processes:
                        process.terminate()
                    for process in processes:
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
        finally:
            with psycopg.connect(source_admin, autocommit=True) as connection:
                connection.execute(sql.SQL('DROP DATABASE {} WITH (FORCE)').format(sql.Identifier(name)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=('backend', 'browser', 'all'), default='all')
    parser.add_argument('--port', type=int, default=4188)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or args.port == 4180:
        parser.error('Use an unoccupied non-product port between 1024 and 65535; 4180 is reserved.')
    for suite in ('backend', 'browser') if args.suite == 'all' else (args.suite,):
        check_suite(suite, args.port)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode) from None
    except (OSError, ValueError, KeyError, RuntimeError, psycopg.Error):
        raise SystemExit('Access checks stopped. Verify the private LOCAL database environment, dependencies and test port. Active product data was not targeted.') from None
