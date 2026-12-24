"""Actual TEST-owned credential creation/login/management, no real identity."""
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import sys,unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from reg_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.data import LocalStore,StoreConfig,MigrationRunner
        from lfc_foundation.diagnostic import SqliteAudit
        from lfc_foundation.security import SecretValue
        from lfc_foundation.values import new_id
        from reg_system.domain import DomainError,EventScope,migrate,verify_schema
        from reg_system.domain.migrations import MIGRATIONS
        from reg_system.identity import AttendeeAuthority
        from reg_system.identity.local_credentials import LocalAttendeeCredentials,ISSUER,ACCESS_SECONDS,MAX_FAILURES,LOCK_SECONDS,MAX_WINDOW,WINDOW_SECONDS
        from reg_system.identity.local_password import normalized
        def secret(text):return SecretValue(text.encode("utf-8"))
        password="synthetic long violet passphrase"
        other="distinct fixture phrase for testing"
        web="website-attendee";android="android-attendee"

        class CredentialsTests(unittest.TestCase):
            def setUp(self):
                self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.config=StoreConfig(Path(self.temp.name),"LFC-Reg-System","test")
                self.store=LocalStore(self.config);self.addCleanup(lambda:self.store.close())
                migrate(self.store);self.now=1000
                self.local=LocalAttendeeCredentials(self.store,clock=lambda:self.now)
            def create(self,handle="test-alice",value=password):
                return self.local.create(handle,secret(value))
            def login(self,handle="test-alice",value=password,client=web):
                return self.local.login(handle,secret(value),client)
            def authority(self,client):
                return AttendeeAuthority(self.store,self.local.trust(client),self.local.introspector(client),clock=lambda:self.now)
            def test_creation_persistence_and_distinct_realms(self):
                actor=self.create("TEST-Alice")
                second=self.create("test-bob",password)
                rows=self.store.connection.execute("SELECT actor_id,handle,salt,verifier FROM attendee_local_credentials ORDER BY handle").fetchall()
                self.assertEqual(rows[0][:2],(actor,"test-alice"));self.assertEqual(rows[1][0],second)
                self.assertNotEqual(rows[0][2],rows[1][2]);self.assertNotEqual(rows[0][3],rows[1][3])
                self.assertEqual([len(rows[0][2]),len(rows[0][3])],[16,32])
                with self.assertRaises(DomainError):self.create("test-ALICE")
                with self.assertRaises(DomainError):self.create("not-a-synthetic-handle")
                with self.assertRaises(DomainError):self.local.create("test-short",secret("too short"))
                with self.assertRaises(DomainError):self.local.create("test-invalid",SecretValue(b"\xff"))
                with self.assertRaises(DomainError):self.login(client="android-staff")
                web_token=self.login("test-ALICE")
                android_token=self.login(client=android)
                self.assertEqual(web_token.expires_at,self.now+ACCESS_SECONDS)
                self.assertNotIn(web_token.token,repr(web_token))
                self.assertEqual(self.local.inspect(web_token.token,android),{"active":False})
                self.assertEqual(self.local.inspect(android_token.token,web),{"active":False})
                self.assertEqual(self.authority(web).onboard(web_token.token),actor)
                self.assertEqual(self.authority(android).onboard(android_token.token),actor)
                self.assertNotIn(password.encode(),self.store.path.read_bytes())
                self.assertNotIn(web_token.token.encode(),self.store.path.read_bytes())
                self.assertIn((sha256(web_token.token.encode()).hexdigest(),),self.store.connection.execute("SELECT digest FROM attendee_local_access").fetchall())
                self.store.close();self.store=LocalStore(self.config)
                self.local=LocalAttendeeCredentials(self.store,clock=lambda:self.now)
                self.assertEqual(self.local.account(web_token.token,web)["actor_id"],actor)
                self.assertEqual(self.authority(android).authenticate(android_token.token).actor_id,actor)
                self.now+=ACCESS_SECONDS
                self.assertEqual(self.local.inspect(web_token.token,web),{"active":False})
                self.assertEqual(self.local.account(self.login().token,web)["actor_id"],actor)
            def test_owning_session_scope_and_logout(self):
                a=self.create();b=self.create("test-bob",other)
                at=self.login();bt=self.login("test-bob",other);phone=self.login(client=android)
                authority=self.authority(web);sa=authority.open_session(at.token,web);sb=authority.open_session(bt.token,web)
                scope=EventScope(new_id(),new_id());different=EventScope(scope.org_id,new_id())
                with self.store.transaction() as db:
                    for item in (scope,different):
                        db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(item.event_id,item.org_id,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-23T07:00:00.000Z"))
                attendee=new_id()
                self.assertEqual(authority.create_profile(sa.secret,at.token,web,scope,attendee,"Synthetic","2027-02-01T00:00:00.000Z","2026-12-23T07:00:00.000Z"),"created")
                self.assertIsNone(authority.read_profile(sb.secret,bt.token,web,scope,attendee))
                self.assertIsNone(authority.read_profile(sa.secret,at.token,web,different,attendee))
                self.assertEqual(self.local.account(bt.token,web)["actor_id"],b)
                with self.assertRaises(DomainError):self.local.logout(at.token,android)
                self.local.logout(at.token,web)
                with self.assertRaises(DomainError):authority.authenticate(at.token)
                self.assertEqual(self.local.account(phone.token,android)["actor_id"],a)
                with self.assertRaises(DomainError):authority.session_principal(sa.secret,self.login().token,web)
            def test_password_change_reauth_and_all_sessions_revoked(self):
                actor=self.create()
                at=self.login();phone=self.login(client=android)
                authority=self.authority(web);session=authority.open_session(at.token,web)
                with self.assertRaises(DomainError):self.local.change_password(at.token,web,secret(other),secret("new synthetic password value"))
                self.local.change_password(at.token,web,secret(password),secret(other))
                for token,client in ((at.token,web),(phone.token,android)):
                    self.assertEqual(self.local.inspect(token,client),{"active":False})
                    with self.assertRaises(DomainError):self.local.account(token,client)
                with self.assertRaises(DomainError):self.login()
                self.assertEqual(self.local.account(self.login(value=other).token,web)["actor_id"],actor)
                self.assertTrue(self.store.connection.execute("SELECT revoked FROM attendee_sessions").fetchone()[0])
                self.assertFalse(self.store.connection.execute("SELECT 1 FROM attendee_local_events WHERE kind='password-changed'").fetchone() is None)
            def test_durable_failure_budget_and_lock(self):
                self.create()
                for _ in range(MAX_FAILURES):
                    with self.assertRaises(DomainError):self.login(value=other)
                self.store.close();self.store=LocalStore(self.config)
                self.local=LocalAttendeeCredentials(self.store,clock=lambda:self.now)
                with self.assertRaises(DomainError):self.login()
                self.now+=LOCK_SECONDS
                self.assertIsNotNone(self.login())
                # Global bound includes attempts against nonexistent synthetic users.
                for _ in range(MAX_WINDOW-1):
                    with self.assertRaises(DomainError):self.login("test-missing",other)
                with self.assertRaises(DomainError):self.login()
                self.now-=1
                with self.assertRaises(DomainError):self.login()
                self.now+=WINDOW_SECONDS+1
                self.assertIsNotNone(self.login())
            def test_concurrent_creation_has_one_owning_account(self):
                def attempt():
                    with LocalStore(self.config) as store:
                        local=LocalAttendeeCredentials(store,clock=lambda:self.now)
                        try:return local.create("test-race",secret(password))
                        except DomainError:return None
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(lambda _:attempt(),range(2)))
                self.assertEqual(sum(x is not None for x in results),1)
                self.assertEqual(self.store.connection.execute("SELECT count(*) FROM attendee_local_credentials WHERE handle='test-race'").fetchone(),(1,))
            def test_disabled_or_wrong_realm_not_authorized(self):
                a=self.create();access=self.login()
                with self.store.transaction() as db:
                    db.execute("UPDATE attendee_accounts SET state='disabled' WHERE actor_id=?",(a,))
                self.assertEqual(self.local.inspect(access.token,web),{"active":False})
                with self.assertRaises(DomainError):self.login()
                self.assertEqual(self.local.inspect(access.token,"windows-staff"),{"active":False})
            def test_isolated_additive_migration_preserves_older_accounts(self):
                with TemporaryDirectory() as tmp,LocalStore(StoreConfig(Path(tmp),"LFC-Reg-System","test")) as old:
                    MigrationRunner(old).apply(MIGRATIONS[:12])
                    SqliteAudit(old.connection,"LFC-Reg-System").create_schema()
                    external=(new_id(),"https://legacy.synthetic.invalid",new_id(),"active",2,123)
                    with old.transaction() as db:db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",external)
                    self.assertFalse(verify_schema(old));self.assertEqual(migrate(old)["applied"],[13,14]);self.assertTrue(verify_schema(old))
                    self.assertEqual(old.connection.execute("SELECT * FROM attendee_accounts").fetchall(),[external])
                    self.assertEqual(old.connection.execute("SELECT count(*) FROM attendee_local_credentials").fetchone(),(0,))
            def test_long_unicode_and_normalized_password(self):
                self.create("test-unicode","une phrase synthe\u0301tique très longue 🌈"*2)
                self.assertIsNotNone(self.login("test-unicode","une phrase synthétique très longue 🌈"*2))
                with self.assertRaises(DomainError):normalized(secret("synthetic\u0000invalid passphrase"))

        suite=unittest.defaultTestLoader.loadTestsFromTestCase(CredentialsTests)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).resolve()))
