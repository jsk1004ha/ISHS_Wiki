from contextlib import nullcontext
import hashlib
import importlib
import runpy
import sqlite3
import unittest
from unittest.mock import AsyncMock, Mock, patch

import flask

# Reuse the isolated import so func.py never installs dependencies during tests.
from tests.test_render_math import ROOT, get_db_table_list
from route.tool import func

login = importlib.import_module('route.login_login')
find_key = importlib.import_module('route.login_find_key')
find_email = importlib.import_module('route.login_find_email_check')
change_pw = importlib.import_module('route.user_setting_pw')
twofa = importlib.import_module('route.login_login_2fa')
twofa_email = importlib.import_module('route.login_login_2fa_email')

PASSWORD = 'correct test password 한글'
SALT = 'test-only-site-salt'


def expected_hash(password, method):
    algorithms = {
        'sha256': hashlib.sha256,
        'sha3': hashlib.sha3_256,
        'sha3-salt': hashlib.sha3_256,
        'sha3-512': hashlib.sha3_512,
        'sha3-512-salt': hashlib.sha3_512,
    }
    source = password + SALT if method.endswith('-salt') else password
    return algorithms[method](source.encode('utf8')).hexdigest()


class LoginTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:', check_same_thread=False)
        for table, columns in get_db_table_list().items():
            self.conn.execute(f"create table {table} ({', '.join(c + ' text' for c in columns)})")
        self.conn.executemany('insert into other (name, data) values (?, ?)', [
            ('encode', 'sha3'), ('salt_key', SALT),
        ])
        self.app = flask.Flask(__name__)
        self.app.secret_key = 'test-only-session-key'
        self.app.add_url_rule('/login', view_func=login.login_login, methods=['POST'])
        self.client = self.app.test_client()

    def tearDown(self):
        self.conn.close()

    def setting(self, method):
        self.conn.execute("update other set data = ? where name = 'encode'", [method])

    def user(self, uid='owner', method='sha3', profile=True, student=True, metadata=True):
        rows = [('pw', expected_hash(PASSWORD, method)), ('acl', 'owner')]
        if metadata:
            rows.append(('encode', method))
        if profile:
            rows.append(('user_name', uid))
        if student:
            rows.append(('student_id', '2309'))
        self.conn.executemany('insert into user_set (id, name, data) values (?, ?, ?)',
                              [(uid, name, value) for name, value in rows])

    def value(self, name, uid='owner'):
        row = self.conn.execute('select data from user_set where id = ? and name = ?', [uid, name]).fetchone()
        return row[0] if row else None

    def credentials(self, uid='owner'):
        return self.conn.execute("select name, data from user_set where id = ? and name in ('pw', 'encode') order by name, data", [uid]).fetchall()

    def post_login(self, owner=True, **data):
        with self.client.session_transaction() as session:
            session.clear()
        with patch.multiple(login,
                            get_db_connect=lambda: nullcontext(self.conn),
                            ban_check=AsyncMock(return_value=[0, '']),
                            captcha_post=AsyncMock(return_value=0),
                            acl_check=AsyncMock(return_value=0 if owner else 1),
                            redirect=lambda conn, target: flask.redirect(target),
                            re_error=AsyncMock(side_effect=lambda conn, code: (f'error:{code}', 400)),
                            ua_plus=Mock()):
            return self.client.post('/login', data={'id': 'owner', 'pw': PASSWORD, **data})

    def test_supported_legacy_hashes_login_and_migrate(self):
        for method in ('sha256', 'sha3', 'sha3-salt', 'sha3-512', 'sha3-512-salt'):
            with self.subTest(method=method):
                self.conn.execute('delete from user_set')
                self.user(method=method)
                with self.client.session_transaction() as session:
                    session.clear()
                response = self.post_login()
                self.assertEqual(response.location, '/user')
                self.assertEqual(self.value('encode'), 'sha3')
                self.assertEqual(self.value('pw'), expected_hash(PASSWORD, 'sha3'))
                with self.client.session_transaction() as session:
                    self.assertEqual(session['id'], 'owner')

    def test_stale_algorithm_from_old_password_reset_is_repaired(self):
        self.setting('sha3-512-salt')
        self.user()
        self.conn.execute("update user_set set data = ? where name = 'pw'", [expected_hash(PASSWORD, 'sha3-512-salt')])
        response = self.post_login()
        self.assertEqual(response.location, '/user')
        self.assertEqual(self.value('encode'), 'sha3-512-salt')
        self.assertEqual(self.post_login().location, '/user')

    def test_wrong_password_never_repairs_or_logs_in(self):
        self.setting('sha3-512-salt')
        self.user()
        self.conn.execute("update user_set set data = ? where name = 'pw'", [expected_hash(PASSWORD, 'sha3-512-salt')])
        before = self.credentials()
        response = self.post_login(pw='wrong password')
        self.assertEqual(response.get_data(as_text=True), 'error:10')
        self.assertEqual(self.credentials(), before)
        with self.client.session_transaction() as session:
            self.assertNotIn('id', session)
            self.assertNotIn('login_id', session)
            self.assertNotIn('pending_riro_verification_for_user', session)

    def test_empty_or_missing_site_algorithm_defaults_to_sha3(self):
        self.setting('')
        self.assertEqual(func.pw_encode(self.conn, PASSWORD), expected_hash(PASSWORD, 'sha3'))
        self.conn.execute("delete from other where name = 'encode'")
        self.assertEqual(func.pw_encode(self.conn, PASSWORD), expected_hash(PASSWORD, 'sha3'))

    def test_hash_from_old_empty_site_setting_is_repaired(self):
        self.setting('')
        self.user()
        self.conn.execute("update user_set set data = ? where name = 'pw'", [expected_hash(PASSWORD, 'sha3-512-salt')])
        self.assertEqual(self.post_login().location, '/user')
        self.assertEqual(self.value('pw'), expected_hash(PASSWORD, 'sha3'))
        self.assertEqual(self.value('encode'), 'sha3')

    def test_legacy_owner_without_profile_or_algorithm_can_log_in(self):
        self.user(profile=False, student=False, metadata=False)
        self.assertEqual(self.post_login().location, '/user')
        self.assertEqual(self.value('encode'), 'sha3')

    def test_legacy_owner_with_empty_profile_can_log_in(self):
        self.user(student=False)
        self.conn.execute("update user_set set data = '' where name = 'user_name'")
        self.assertEqual(self.post_login().location, '/user')

    def test_unverified_non_owner_still_needs_student_verification(self):
        for student in (False, True):
            with self.subTest(student_row=student):
                self.conn.execute('delete from user_set')
                self.user(student=student)
                self.conn.execute("update user_set set data = '' where name = 'student_id'")
                response = self.post_login(owner=False)
                self.assertEqual(response.location, '/riro_login')
                with self.client.session_transaction() as session:
                    self.assertNotIn('id', session)
                    self.assertEqual(session['pending_riro_verification_for_user'], 'owner')

    def test_verified_non_owner_can_log_in(self):
        self.user()
        self.assertEqual(self.post_login(owner=False).location, '/user')

    def test_owner_without_student_profile_still_requires_2fa(self):
        self.user(student=False)
        self.conn.execute("insert into user_set (id, name, data) values ('owner', '2fa', 'test-secret')")
        self.assertEqual(self.post_login().location, '/login/2fa')
        with self.client.session_transaction() as session:
            self.assertNotIn('id', session)
            self.assertEqual(session['login_id'], 'owner')

    def test_second_factor_verification_does_not_overwrite_primary_password(self):
        self.setting('sha3-512-salt')
        self.user(method='sha3-512-salt')
        self.conn.executemany("insert into user_set (id, name, data) values ('owner', ?, ?)", [
            ('2fa_pw', expected_hash('secondary password', 'sha3')),
            ('2fa_pw_encode', 'sha3'),
        ])
        before = self.conn.execute('select * from user_set order by name').fetchall()
        for module, handler in ((twofa, twofa.login_login_2fa), (twofa_email, twofa_email.login_login_2fa_email)):
            for password, succeeds in (('secondary password', True), ('wrong password', False)):
                with self.subTest(route=module.__name__, succeeds=succeeds), \
                     self.app.test_request_context('/login/2fa', method='POST', data={'pw': password}), \
                     patch.multiple(module,
                                    get_db_connect=lambda: nullcontext(self.conn),
                                    ban_check=AsyncMock(return_value=[0, '']),
                                    captcha_post=AsyncMock(return_value=0),
                                    re_error=AsyncMock(return_value='error:10'),
                                    redirect=lambda conn, target: flask.redirect(target),
                                    ua_plus=Mock()):
                    flask.session.update(login_id='owner', b_id='owner')
                    self.app.ensure_sync(handler)()
                    self.assertEqual('id' in flask.session, succeeds)
                    self.assertEqual(self.conn.execute('select * from user_set order by name').fetchall(), before)

    def test_auto_login_token_uses_internal_user_id(self):
        self.user(uid='2309')
        self.conn.execute("update user_set set data = 'owner' where name = 'user_name'")
        response = self.post_login(auto_login='on')
        self.assertEqual(response.location, '/user')
        cookie = self.client.get_cookie('auto_login')
        uid, token = cookie.value.split(':', 1)
        self.assertEqual(uid, '2309')
        stored = self.conn.execute('select user_id, token from login_token').fetchone()
        self.assertEqual(stored, ('2309', hashlib.sha256(token.encode()).hexdigest()))

    def test_changed_username_does_not_enable_old_id_as_login_alias(self):
        self.user()
        self.conn.execute("update user_set set data = 'newname' where name = 'user_name'")
        self.assertIsNone(func.get_login_user_id(self.conn, 'owner'))
        self.assertEqual(func.get_login_user_id(self.conn, 'newname'), 'owner')
        self.assertEqual(self.post_login().get_data(as_text=True), 'error:2')

    def test_display_name_mapping_takes_precedence_over_legacy_id(self):
        self.user(profile=False)
        self.user(uid='2309')
        self.conn.execute("update user_set set data = 'owner' where id = '2309' and name = 'user_name'")
        self.assertEqual(func.get_login_user_id(self.conn, 'owner'), '2309')
        self.assertIsNone(func.get_login_user_id(self.conn, ''))

    def test_password_set_repairs_missing_metadata_and_duplicate_rows(self):
        self.setting('sha3-512-salt')
        self.user(metadata=False)
        func.pw_set(self.conn, 'owner', 'new password')
        self.assertEqual(self.value('encode'), 'sha3-512-salt')
        self.conn.execute("insert into user_set (id, name, data) values ('owner', 'pw', 'stale')")
        self.conn.execute("insert into user_set (id, name, data) values ('owner', 'encode', 'sha3')")
        func.pw_set(self.conn, 'owner', 'another password')
        for name, value in self.credentials():
            self.assertEqual(value, 'sha3-512-salt' if name == 'encode' else expected_hash('another password', 'sha3-512-salt'))

    def reset_route_patches(self, module):
        return patch.multiple(module,
                              get_db_connect=lambda: nullcontext(self.conn),
                              redirect=lambda conn, target: flask.redirect(target),
                              skin_check=Mock(return_value='test'),
                              get_lang=Mock(return_value='test'),
                              wiki_set=AsyncMock(return_value=''),
                              wiki_custom=AsyncMock(return_value=''),
                              wiki_css=Mock(return_value=''))

    def assert_reset_credentials(self, password):
        self.assertEqual(self.value('encode'), 'sha3-512-salt')
        self.assertEqual(self.value('pw'), expected_hash(password, 'sha3-512-salt'))
        self.assertEqual(self.post_login(pw=password).location, '/user')

    def test_recovery_key_reset_updates_algorithm(self):
        self.setting('sha3-512-salt')
        self.user()
        self.conn.execute("insert into user_set (id, name, data) values ('owner', 'random_key', 'recovery-key')")
        with self.app.test_request_context('/reset/key', method='POST', data={'key': 'recovery-key'}), \
             self.reset_route_patches(find_key), \
             patch.object(find_key, 'captcha_post', AsyncMock(return_value=0)), \
             patch.object(find_key, 'load_random_key', return_value='new password'), \
             patch.object(flask, 'render_template', return_value='reset complete'):
            self.app.ensure_sync(find_key.login_find_key)()
        self.assert_reset_credentials('new password')

    def test_email_reset_updates_algorithm(self):
        self.setting('sha3-512-salt')
        self.user()
        with self.app.test_request_context('/reset/email', method='POST', data={'key': 'email-code'}), \
             self.reset_route_patches(find_email), \
             patch.object(flask, 'render_template', return_value='reset complete'):
            flask.session.update(c_type='pass_find', c_key='email-code', c_id='owner')
            self.app.ensure_sync(find_email.login_find_email_check)('')
        self.assert_reset_credentials('email-code')

    def test_password_change_updates_algorithm(self):
        self.setting('sha3-512-salt')
        self.user()
        with self.app.test_request_context('/change/pw', method='POST', data={
            'password_now': PASSWORD, 'password_new': 'new password', 'password_new_repeat': 'new password',
        }), patch.multiple(change_pw,
                            get_db_connect=lambda: nullcontext(self.conn),
                            ban_check=AsyncMock(return_value=[0, '']),
                            redirect=lambda conn, target: flask.redirect(target)):
            flask.session['id'] = 'owner'
            self.app.ensure_sync(change_pw.user_setting_pw)()
        self.assert_reset_credentials('new password')

    def emergency_reset(self, username, password):
        with patch('builtins.input', side_effect=['Y', '7', username]), \
             patch('getpass.getpass', return_value=password), \
             patch('builtins.print'), \
             patch.object(func, 'class_check_json', return_value={}), \
             patch.object(func, 'do_db_set'), \
             patch.object(func, 'get_db_connect', return_value=nullcontext(self.conn)):
            runpy.run_path(str(ROOT / 'emergency_tool.py'), run_name='__main__')

    def test_emergency_reset_resolves_login_name_and_updates_algorithm(self):
        self.setting('sha3-512-salt')
        self.user(uid='2309')
        self.conn.execute("update user_set set data = 'owner' where name = 'user_name'")
        self.emergency_reset('owner', 'new password')
        self.assertEqual(self.value('encode', '2309'), 'sha3-512-salt')
        self.assertEqual(self.post_login(pw='new password').location, '/user')

    def test_emergency_reset_rejects_unknown_user_and_empty_password(self):
        self.user()
        before = self.credentials()
        with self.assertRaisesRegex(ValueError, 'User not found'):
            self.emergency_reset('unknown', 'new password')
        with self.assertRaisesRegex(ValueError, 'must not be empty'):
            self.emergency_reset('owner', '')
        self.assertEqual(self.credentials(), before)


if __name__ == '__main__':
    unittest.main()
