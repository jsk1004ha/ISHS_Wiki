from .tool.func import *
import hashlib

async def login_login():
    with get_db_connect() as conn:
        curs = conn.cursor()

        ip = ip_check()
        if ip_or_user(ip) == 0:
            return redirect(conn, '/user')

        if (await ban_check(None, 'login'))[0] == 1:
            return await re_error(conn, 0)

        if flask.request.method == 'POST':
            if await captcha_post(conn, flask.request.form.get('g-recaptcha-response', flask.request.form.get('g-recaptcha', ''))) == 1:
                return await re_error(conn, 13)

            user_agent = flask.request.headers.get('User-Agent', '')
            user_name = flask.request.form.get('id', '')
            user_pw = flask.request.form.get('pw', '')
            auto_login = flask.request.form.get('auto_login', '')

            user_id = get_login_user_id(conn, user_name)
            if user_id is None:
                return await re_error(conn, 2)   # 계정이 존재하지 않습니다

            curs.execute(db_change("select data from user_set where id = ? and name = 'pw'"), [user_id])
            db_data = curs.fetchall()
            if not db_data:
                return await re_error(conn, 2)   # 계정이 존재하지 않습니다
            else:
                db_user_pw = db_data[0][0]

            curs.execute(db_change("select data from user_set where id = ? and name = 'encode'"), [user_id])
            db_data = curs.fetchall()
            db_user_encode = db_data[0][0] if db_data else ''

            if pw_check(conn, user_pw, db_user_pw, db_user_encode, user_id) != 1:
                return await re_error(conn, 10)

            # Owner 계정은 학생 인증 검사에서 제외
            if (await acl_check(tool = 'owner_auth', ip = user_id)) != 0:
                curs.execute(db_change("select data from user_set where id = ? and name = 'student_id'"), [user_id])
                student_id_data = curs.fetchone()
                if not student_id_data or not student_id_data[0]:
                    flask.session['pending_riro_verification_for_user'] = user_id
                    return redirect(conn, '/riro_login')

            curs.execute(db_change('select data from user_set where name = "2fa" and id = ?'), [user_id])
            fa_data = curs.fetchall()
            if fa_data and fa_data[0][0] != '':
                flask.session['login_id'] = user_id
                flask.session['user_name'] = user_name   # 추가 저장하면 편리

                return redirect(conn, '/login/2fa')
            else:
                flask.session['id'] = user_id
                flask.session['user_name'] = user_name   # 아이디 세션도 같이 저장

                ua_plus(conn, user_id, ip, user_agent, get_time())

                resp = flask.make_response(redirect(conn, '/user'))
                if auto_login:
                    token = os.urandom(24).hex()
                    hashed_token = hashlib.sha256(token.encode('utf-8')).hexdigest()
                    expires = datetime.datetime.now() + datetime.timedelta(days=30)
                    
                    curs.execute(db_change("DELETE FROM login_token WHERE user_id = ? AND expires < ?"), [user_id, datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
                    curs.execute(db_change("INSERT INTO login_token (user_id, token, expires) VALUES (?, ?, ?)"), [user_id, hashed_token, expires.strftime("%Y-%m-%d %H:%M:%S")])

                    resp.set_cookie('auto_login', f'{user_id}:{token}', expires=expires, httponly=True, samesite='Lax')

                return resp

        else:
            return easy_minify(conn, flask.render_template(skin_check(conn),
                imp = [get_lang(conn, 'login'), await wiki_set(), await wiki_custom(conn), wiki_css([0, 0])],
                data =  '''
                        <form method="post">
                            <input placeholder="''' + get_lang(conn, 'id') + '''" name="id" type="text">
                            <hr class="main_hr">
                            <input placeholder="''' + get_lang(conn, 'password') + '''" name="pw" type="password">
                            <hr class="main_hr">
                            <label><input type="checkbox" name="auto_login" value="on"> ''' + get_lang(conn, 'auto_login') + '''</label>
                            <hr class="main_hr">
                            ''' + await captcha_get(conn) + '''
                            <button type="submit">''' + get_lang(conn, 'login') + '''</button>
                            ''' + http_warning(conn) + '''
                        </form>
                        ''',
                menu = [['user', get_lang(conn, 'return')]]
            ))
