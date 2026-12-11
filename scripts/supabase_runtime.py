"""Configure least-privilege runtime logins and owner-readable local env files.

Run after hosted migrations, using a PRIVATE admin DSN in the environment.
Never prints credentials. Does not start services or change the current local demo.
"""
import fcntl,os,secrets,shlex,tempfile
from pathlib import Path
from urllib.parse import parse_qs,urlsplit,urlunsplit,quote,unquote
import psycopg
from psycopg import sql
try:
    from scripts.scram import scram_sha256
except ImportError:
    from scram import scram_sha256

R=Path(__file__).resolve().parents[1]
def write_env(path,values):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Exclusive creation prevents accidental rotation over a configured installation.
    fd,name=tempfile.mkstemp(prefix='.private-env-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream:
            stream.write(''.join(name+'='+shlex.quote(value)+'\n' for name,value in values.items()))
            stream.flush();os.fsync(stream.fileno())
        os.link(name,path)
    finally:
        os.unlink(name)

def validate_db_endpoint(dsn,project,expected_users=None,require_user=True):
    endpoint=urlsplit(dsn)
    params=parse_qs(endpoint.query,keep_blank_values=True)
    bad_keys=set(params)-{'sslmode','sslrootcert'}
    if bad_keys or any(len(v)!=1 for v in params.values()):
        raise ValueError('Unsupported or duplicate libpq query parameters in database endpoint.')
    sslmode=params.get('sslmode',[None])[0]
    if not endpoint.hostname or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for c in endpoint.hostname) or '..' in endpoint.hostname:
        raise ValueError('A single canonical database hostname is required.')
    if endpoint.scheme not in {'postgres','postgresql'} or not endpoint.hostname or not endpoint.path or sslmode!='verify-full':
        raise ValueError('A verify-full TLS session-pooler or direct database endpoint is required.')
    sslrootcert=params.get('sslrootcert',[None])[0]
    if sslrootcert is not None:
        cert=Path(sslrootcert)
        if not cert.is_file():raise ValueError('Configured sslrootcert file does not exist.')
    if endpoint.hostname.endswith('.pooler.supabase.com'):
        if require_user:
            user=unquote(endpoint.username or '')
            allowed={f'{u}.{project}' for u in expected_users} if expected_users else None
            if not user.endswith('.'+project) or (allowed is not None and user not in allowed):
                raise ValueError('Database pooler username does not match the selected project.')
    elif endpoint.hostname!=f'db.{project}.supabase.co':
        raise ValueError('Database hostname does not match the selected project.')
    else:
        if require_user and expected_users is not None:
            user=unquote(endpoint.username or '')
            if user not in expected_users:raise ValueError('Database username is not permitted for the selected project.')
    return endpoint,sslmode,sslrootcert

def build_dsn(scheme,user,password,hostname,port,path,sslmode,sslrootcert=None):
    host=f'[{hostname}]' if ':' in hostname else hostname
    port_part=f':{port}' if port else ''
    auth=quote(user,safe='')+(f':{quote(password,safe="")}' if password is not None else '')+'@'
    query=f'sslmode={sslmode}'+(f'&sslrootcert={quote(sslrootcert,safe="")}' if sslrootcert else '')
    return urlunsplit((scheme,auth+host+port_part,path,query,''))

def container_cert_path(sslrootcert):
    if not sslrootcert:return None
    resolved=Path(sslrootcert).resolve()
    supa_dir=(R/'supabase').resolve()
    try:
        rel=resolved.relative_to(supa_dir)
        return '/app/supabase/'+rel.as_posix()
    except ValueError:
        if str(resolved).startswith('/etc/ssl/'):return str(resolved)
        raise ValueError('sslrootcert must live in supabase/ or /etc/ssl/ so containers can read it.') from None

def configure():
    runtime_dir=R/'.runtime';runtime_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    lock_fd=os.open(runtime_dir/'.supabase-runtime.lock',os.O_RDWR|os.O_CREAT,0o600)
    provisioned=False
    try:
        fcntl.flock(lock_fd,fcntl.LOCK_EX)
        api_file=runtime_dir/'supabase-api.env';worker_file=runtime_dir/'supabase-worker.env'
        if api_file.exists() or worker_file.exists():raise ValueError('Runtime is already configured; explicit credential rotation is required.')
        project=os.environ['SUPABASE_PROJECT_REF'];url=os.environ['SUPABASE_URL'].rstrip('/')
        if not project.isalnum() or url!='https://'+project+'.supabase.co':raise ValueError('Project ref and URL must match.')
        bucket=os.environ.get('SUPABASE_STORAGE_BUCKET','shield-evidence')
        if bucket!='shield-evidence':raise ValueError('Only the private shield-evidence bucket is supported.')
        admin_ep,admin_ssl,admin_cert=validate_db_endpoint(os.environ['SUPABASE_ADMIN_DATABASE_URL'],project,expected_users={'postgres'},require_user=True)
        admin=build_dsn(admin_ep.scheme,unquote(admin_ep.username or ''),unquote(admin_ep.password) if admin_ep.password is not None else None,admin_ep.hostname,admin_ep.port,admin_ep.path,admin_ssl,admin_cert)
        endpoint,rt_ssl,rt_cert=validate_db_endpoint(os.environ['SUPABASE_RUNTIME_DATABASE_URL'],project,require_user=False)
        container_cert=container_cert_path(rt_cert)
        publishable=os.environ['SUPABASE_PUBLISHABLE_KEY'];secret=os.environ['SUPABASE_SECRET_KEY']
        if not publishable.startswith('sb_publishable_') or not secret.startswith('sb_secret_'):
            raise ValueError('Valid Supabase publishable and secret keys are required.')
        pooler=endpoint.hostname.endswith('.pooler.supabase.com')
        host_values={};container_values={};passwords={role:secrets.token_urlsafe(36) for role in ['shield_app','shield_worker']}
        for role,password in passwords.items():
            user=role+'.'+project if pooler else role
            host_values[role]=build_dsn(endpoint.scheme,user,password,endpoint.hostname,endpoint.port,endpoint.path,rt_ssl,rt_cert)
            container_values[role]=build_dsn(endpoint.scheme,user,password,endpoint.hostname,endpoint.port,endpoint.path,rt_ssl,container_cert)
        with psycopg.connect(admin) as connection:
            connection.execute('SELECT pg_advisory_xact_lock(730197)')
            for role in passwords:
                flags=connection.execute('SELECT rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolcanlogin FROM pg_roles WHERE rolname=%s',(role,)).fetchone()
                if not flags or any(flags):raise ValueError('Missing or over-privileged runtime role.')
            provisioned=True
            for role,password in passwords.items():
                connection.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role),sql.Literal(scram_sha256(password))))
        common={'AUTH_MODE':'supabase','SUPABASE_URL':url,'SUPABASE_PUBLISHABLE_KEY':publishable,
                'SUPABASE_SECRET_KEY':secret,'SUPABASE_STORAGE_BUCKET':bucket,'MEDIA_BACKEND':'supabase','SHIELD_DB_SCHEMA':'shield'}
        allowed_origins=os.environ.get('SHIELD_ALLOWED_ORIGINS','http://127.0.0.1:4180,http://localhost:4180')
        loopback_only=all(o.strip().startswith(('http://127.0.0.1:','http://localhost:')) for o in allowed_origins.split(',') if o.strip())
        local_demo=os.environ.get('SHIELD_LOCAL_DEMO','1' if loopback_only else '0')
        api={**common,'DATABASE_URL':container_values['shield_app'],'MEDIA_SIGNING_KEY':secrets.token_hex(32),
             'SUPABASE_GOOGLE_ENABLED':os.environ.get('SUPABASE_GOOGLE_ENABLED','false'),'SUPABASE_EMAIL_ENABLED':'true',
             'ALLOWED_ORIGINS':allowed_origins,'SHIELD_LOCAL_DEMO':local_demo}
        worker={**common,'DATABASE_URL':container_values['shield_worker']}
        # Verify custom logins and private schema resolution BEFORE publishing runtime files.
        for role in host_values:
            with psycopg.connect(host_values[role]) as connection:
                connection.execute('SET LOCAL search_path=shield,extensions,public')
                if connection.execute('SELECT current_user').fetchone()[0]!=role:
                    raise RuntimeError('Runtime role verification failed.')
                connection.execute('SELECT count(*) FROM tenants')
        pid=os.getpid()
        api_stage=runtime_dir/f'.supabase-api.env.tmp.{pid}';worker_stage=runtime_dir/f'.supabase-worker.env.tmp.{pid}'
        published=[]
        try:
            write_env(api_stage,api);write_env(worker_stage,worker)
            os.link(api_stage,api_file);published.append(api_file)
            os.link(worker_stage,worker_file);published.append(worker_file)
        except BaseException:
            for target,stage in [(api_file,api_stage),(worker_file,worker_stage)]:
                try:
                    if os.path.samestat(target.stat(),stage.stat()):target.unlink()
                except OSError:pass
            raise
        finally:
            for stage in (api_stage,worker_stage):
                try:stage.unlink()
                except OSError:pass
        print('Private runtime files created and both least-privilege database connections verified. Current services were not switched.')
    finally:
        try:
            # Only initial NOLOGIN roles can reach provisioning. Restore that
            # retryable state if probes/publication failed before both files exist.
            if provisioned and not all((runtime_dir/name).exists() for name in ('supabase-api.env','supabase-worker.env')):
                with psycopg.connect(admin) as connection:
                    for role in passwords:
                        connection.execute(sql.SQL('ALTER ROLE {} NOLOGIN PASSWORD NULL').format(sql.Identifier(role)))
        finally:
            try:fcntl.flock(lock_fd,fcntl.LOCK_UN)
            finally:os.close(lock_fd)

if __name__=='__main__':
    try:configure()
    except Exception:raise SystemExit('Runtime configuration did not complete. No services were switched. Inspect the project endpoint and private runtime files before retrying.') from None
