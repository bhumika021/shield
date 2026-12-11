"""Reviewed local migrations + isolated synthetic demo seed. Run explicitly, never at API startup."""
import json,os,secrets,uuid
from pathlib import Path
from urllib.parse import urlsplit
import psycopg
from psycopg import sql
from argon2 import PasswordHasher
try:
    from scripts.scram import scram_sha256
except ImportError:
    from scram import scram_sha256
R=Path(__file__).resolve().parents[1]
def uid(s):return str(uuid.uuid5(uuid.NAMESPACE_URL,'shield-demo/'+s))
password_file=R/'.runtime/demo-accounts.json'
password=json.loads(password_file.read_text())['password'] if password_file.exists() else secrets.token_urlsafe(16)
ph=PasswordHasher()
role_passwords={'shield_app':os.environ['APP_DB_PASSWORD'],'shield_worker':os.environ['WORKER_DB_PASSWORD']}
if role_passwords['shield_app']==role_passwords['shield_worker']:
    raise ValueError('APP_DB_PASSWORD and WORKER_DB_PASSWORD must be distinct.')
admin_dsn=os.environ['ADMIN_DATABASE_URL']
seed_demo=urlsplit(admin_dsn).hostname in {'127.0.0.1','localhost','::1'} and os.environ.get('SHIELD_LOCAL_DEMO')=='1'
with psycopg.connect(admin_dsn) as c:
    c.execute("SELECT pg_advisory_xact_lock(730194)")
    c.execute('CREATE TABLE IF NOT EXISTS schema_migrations(version text PRIMARY KEY,installed_at timestamptz NOT NULL DEFAULT now())')
    for migration in sorted((R/'migrations').glob('*.sql')):
        version=migration.name.split('_',1)[0]
        if not c.execute('SELECT 1 FROM schema_migrations WHERE version=%s',(version,)).fetchone():
            c.execute(migration.read_text())
            c.execute('INSERT INTO schema_migrations(version) VALUES(%s)',(version,))
    for role in ['shield_app','shield_worker']:
        if not c.execute('SELECT 1 FROM pg_roles WHERE rolname=%s',(role,)).fetchone():
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role),sql.Literal(scram_sha256(role_passwords[role]))))
        c.execute(sql.SQL('GRANT USAGE ON SCHEMA public TO {}').format(sql.Identifier(role)))
        c.execute(sql.SQL('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}').format(sql.Identifier(role)))
        if role=='shield_worker':
            c.execute('GRANT SELECT, UPDATE ON media_assets,jobs TO shield_worker')
            c.execute('GRANT SELECT ON tasks,cases,tenants TO shield_worker')
        else:
            c.execute('GRANT SELECT ON users,memberships,tenants,sites TO shield_app')
            c.execute('GRANT INSERT,UPDATE ON memberships TO shield_app')
            c.execute('GRANT INSERT ON users TO shield_app')
            c.execute('GRANT SELECT,INSERT,UPDATE ON invitations TO shield_app')
            c.execute('GRANT SELECT ON site_config_owners TO shield_app')
            c.execute('GRANT SELECT,INSERT ON invitation_events,site_config_versions,site_config_publications TO shield_app')
            c.execute('GRANT SELECT,INSERT ON membership_changes TO shield_app')
            c.execute('GRANT SELECT,INSERT,UPDATE ON sessions,login_attempts,devices,cases,tasks,media_assets,jobs TO shield_app')
            c.execute('GRANT SELECT,INSERT ON reports,results,evidence_links,case_events,audit_events,sync_operations,change_log TO shield_app')
    tables=['sites','devices','reports','cases','tasks','results','media_assets','evidence_links','case_events','audit_events','sync_operations','jobs','change_log']
    for table in tables:
        c.execute(sql.SQL('ALTER TABLE {} ENABLE ROW LEVEL SECURITY').format(sql.Identifier(table)))
        c.execute(sql.SQL('ALTER TABLE {} FORCE ROW LEVEL SECURITY').format(sql.Identifier(table)))
        c.execute(sql.SQL('DROP POLICY IF EXISTS scoped ON {}').format(sql.Identifier(table)))
        c.execute(sql.SQL("CREATE POLICY scoped ON {} USING (tenant_id=nullif(current_setting('app.tenant_id',true),'')::uuid) WITH CHECK (tenant_id=nullif(current_setting('app.tenant_id',true),'')::uuid)").format(sql.Identifier(table)))
    if seed_demo:
        # FK integrity is enforced even for a superuser creating the isolated fixtures.
        for tenant in ['sammarth','other']:
            c.execute('INSERT INTO tenants VALUES(%s,%s) ON CONFLICT DO NOTHING',(uid(tenant),tenant+' · synthetic demo'))
        for site,tenant in [('Demo corridor A','sammarth'),('Demo corridor B','sammarth'),('Other organization','other')]:
            c.execute('INSERT INTO sites(id,tenant_id,name) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING',(uid(site),uid(tenant),site+' (fictional)'))
        accounts=[]
        for name,role,site,tenant in [('reporter','reporter','Demo corridor A','sammarth'),('reporter2','reporter','Demo corridor A','sammarth'),('inspector','inspector','Demo corridor A','sammarth'),('contractor','contractor','Demo corridor A','sammarth'),('reviewer','reviewer','Demo corridor A','sammarth'),('reviewer2','reviewer','Demo corridor A','sammarth'),('wrongsite','inspector','Demo corridor B','sammarth'),('admin','tenant_admin','Demo corridor A','sammarth'),('unconfigured',None,'Demo corridor A','sammarth'),('outsider','reviewer','Other organization','other')]:
            c.execute('INSERT INTO users(id,tenant_id,identifier,display_name,password_hash) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(identifier) DO NOTHING',(uid(name),uid(tenant),name+'@shield.demo',name.title()+' · demo',ph.hash(password)))
            if role:c.execute('INSERT INTO memberships(tenant_id,user_id,site_id,role) VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING',(uid(tenant),uid(name),uid(site),role))
            accounts.append({'identifier':name+'@shield.demo','role':role,'site':site,'id':uid(name)})
if seed_demo:
    R.joinpath('.runtime').mkdir(exist_ok=True)
    password_file.write_text(json.dumps({'notice':'Local synthetic demo credentials only; do not deploy these accounts publicly.','password':password,'accounts':accounts},indent=2))
    password_file.chmod(0o600)
    print('Migrations, least-privilege roles/RLS and ten isolated role/scope test accounts ready. Credentials: .runtime/demo-accounts.json')
else:
    print('Migrations and least-privilege roles/RLS ready. Demo account seeding skipped (requires loopback ADMIN_DATABASE_URL and SHIELD_LOCAL_DEMO=1).')
