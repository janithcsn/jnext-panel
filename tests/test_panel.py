import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from fastapi.testclient import TestClient
from panel import database as db, main, meter, accounts as a, xray_manager as x
from panel.plans import status, cutoff

class Panel(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=tmp.name+'/jnext.db'
        def mock(obj,name,*args,**kw):
            m=patch.object(obj,name,*args,**kw)
            self.addCleanup(m.stop)
            return m.start()
        mock(db,'DB_PATH',self.path)
        mock(main,'DB_PATH',self.path)
        self.apply=mock(x,'apply_xray_config',return_value=(True,'ok'))
        mock(main,'apply_xray_config',return_value=(True,'ok'))
        mock(main,'get_online_clients_map',return_value={})
        mock(main,'get_online_ssh_sessions',return_value={})
        mock(x,'_read_stats')
        self.run_os=mock(a,'run')
        mock(a,'sync_ssh_limits')
        self.ident=mock(a,'identity',return_value=1200)
        self.sample=mock(meter,'sample',return_value={1:('boot',0,0)})
        mock(a,'errors',{})
        mock(a,'health',{'ok':True,'updated':0,'message':'ok'})
        db.init_db()
        with db.db_session() as c:
            c.execute("INSERT INTO inbounds(tag,remark,protocol,port) VALUES('one','one','vless',443)")
            c.execute("INSERT INTO clients(inbound_id,email,uuid,sub_token,limit_gb,up,down,note) VALUES(1,'bob','keep','token',100,20,30,'memo')")
            c.execute("INSERT INTO ssh_users(username,password,note) VALUES('sample','old-secret','hidden-note')")
        db.init_db()
        self.api=TestClient(main.app)
        self.api.cookies.set(main.SESSION_COOKIE,main._sign_token('admin'))
        self.addCleanup(self.api.close)

    def client(self):
        return self.api.get('/api/clients').json()['clients'][0]

    def test_add(self):
        r=self.api.post('/api/clients',json={'email':'new','inbound_id':1,'expiry_date':'2040-02-29'})
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(self.client()['expiry_time'],cutoff('2040-02-29'))

    def test_calendar(self):
        for day in ('2040-01-01','2039-10-01','2041-03-25',''):
            r=self.api.put('/api/clients/1',json={'expiry_date':day})
            self.assertEqual(r.status_code,200,r.text)
            row=self.client()
            self.assertEqual(row['expiry_time'],cutoff(day))
            with db.db_session() as c:
                self.assertEqual(c.execute("SELECT uuid FROM clients WHERE id=1").fetchone()[0],'keep')
            self.assertEqual((row['up'],row['down'],row['sub_token'],row['note'],row['limit_gb']),(20,30,'token','memo',100))
        self.apply.assert_not_called()

    def test_validation(self):
        for body in [{'expiry_date':'2027-02-29'},{'limit_gb':-1},{'expiry_days':1,'expiry_date':''}]:
            self.assertEqual(self.api.put('/api/clients/1',json=body).status_code,422)
        for body in [{'password':'bad\npassword'},{'max_logins':0},{'expiry_date':'x'}]:
            self.assertEqual(self.api.put('/api/ssh/users/1',json=body).status_code,422)
        self.assertEqual(self.api.put('/api/clients/77',json={}).status_code,404)

    def test_no_traffic_expiry_retry(self):
        with db.db_session() as c:
            c.execute('UPDATE clients SET expiry_time=1')
        self.apply.return_value=(False,'failed')
        x.collect_xray_stats()
        self.assertFalse(self.client()['auto_block'])
        self.apply.return_value=(True,'ok')
        x.collect_xray_stats()
        self.assertTrue(self.client()['auto_block'])
        self.assertEqual(x.build_xray_config()['inbounds'][1]['settings']['clients'],[])
        self.api.put('/api/clients/1',json={'expiry_date':''})
        self.assertEqual(self.client()['status'],'Active')
        self.assertEqual(self.apply.call_count,3)

    def test_rollback(self):
        self.apply.return_value=(False,'test')
        self.assertEqual(self.api.put('/api/clients/1',json={'expiry_date':'2000-01-01'}).status_code,503)
        self.assertEqual(self.client()['expiry_time'],0)

    def test_lock_reset(self):
        self.api.put('/api/clients/1',json={'enable':False})
        self.api.post('/api/clients/1/reset')
        self.assertEqual((self.client()['status'],self.client()['up']),('Locked',0))

    def test_meter(self):
        self.sample.return_value={1:('boot',100,200)}
        a.collect()
        a.collect()
        self.assertEqual(a.get(1)['down'],200)
        self.api.post('/api/ssh/users/1/reset')
        self.sample.return_value={1:('boot',110,221)}
        a.collect()
        self.assertEqual((a.get(1)['up'],a.get(1)['down']),(10,21))
        self.sample.return_value={1:('next',120,15)}
        a.collect()
        self.assertEqual((a.get(1)['up'],a.get(1)['down']),(130,36))

    def test_ssh_edit(self):
        r=self.api.put('/api/ssh/users/1',json={'limit_gb':0.5,'max_logins':5,'expiry_date':'2040-02-29'})
        self.assertEqual(r.status_code,200,r.text)
        self.sample.return_value={1:('boot',1<<29,50)}
        a.collect()
        self.run_os.assert_any_call('usermod','-L','-e','1','sample')
        self.assertEqual(status(a.get(1)),'Quota used')
        self.api.post('/api/ssh/users/1/reset')
        self.run_os.assert_called_with('usermod','-U','-e','2040-02-29','sample')
        self.assertEqual(a.get(1)['max_logins'],5)
        self.api.put('/api/ssh/users/1',json={'expiry_date':'2001-01-01'})
        self.assertEqual(status(a.get(1)),'Expired')
        self.api.put('/api/ssh/users/1',json={'expiry_date':''})
        self.assertEqual(status(a.get(1)),'Active')

    def test_ssh_create(self):
        with patch.object(a.pwd,'getpwnam',side_effect=KeyError):
            r=self.api.post('/api/ssh/users',json={'username':'test_user','password':'random-pass','limit_gb':5.25})
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(a.get(2)['limit_gb'],5.25)
        self.assertEqual(a.get(2)['password'],'')

    def test_missing_meter(self):
        self.sample.side_effect=RuntimeError('offline')
        self.assertEqual(self.api.put('/api/ssh/users/1',json={'limit_gb':1}).status_code,503)
        self.assertEqual(a.get(1)['limit_gb'],0)

    def test_private_link(self):
        token=a.get(1)['usage_token']
        self.assertTrue(token)
        db.init_db()
        self.assertEqual(token,a.get(1)['usage_token'])
        self.assertNotIn('password',self.api.get('/api/ssh/overview').text)
        self.api.cookies.clear()
        self.assertEqual(self.api.get('/api/ssh/overview').status_code,401)
        self.assertEqual(self.api.get('/usage/wrong').status_code,404)
        r=self.api.get('/usage/'+token)
        self.assertEqual(r.status_code,200)
        self.assertNotIn('hidden-note',r.text)
        self.assertNotIn('old-secret',r.text)
        a.change(1,'rotate')
        self.assertEqual(self.api.get('/usage/'+token).status_code,404)

    def test_backup(self):
        with db.db_session() as conn:
            r=self.api.get('/api/backup')
            Path(self.path+'.bak').write_bytes(r.content)
            with sqlite3.connect(self.path+'.bak') as backup:
                self.assertEqual(backup.execute('PRAGMA integrity_check').fetchone()[0],'ok')
                self.assertEqual(backup.execute('SELECT uuid FROM clients').fetchone()[0],'keep')

    def test_nft_scope(self):
        script=meter.rules({1:1200},{})
        self.assertIn('meta skuid 1200',script)
        self.assertNotIn('flush ruleset',script)
        self.assertIn('ct direction reply',script)
        with self.assertRaises(ValueError):
            meter.rules({1:0},{})

    def test_meter_outage(self):
        self.api.put('/api/ssh/users/1',json={'limit_gb':1})
        self.sample.side_effect=RuntimeError('meter fault')
        a.collect()
        self.assertEqual(a.access(a.get(1)),'Meter paused')
        self.assertEqual(a.get(1)['applied'],'blocked:1')
        self.sample.side_effect=None
        a.collect()
        self.assertEqual(a.get(1)['applied'],'open:-1')

    def test_reset_quota(self):
        r=self.api.put('/api/clients/1',json={'limit_gb':0.00000001})
        self.assertEqual(r.status_code,200)
        self.assertEqual(self.client()['status'],'Quota used')
        self.api.post('/api/clients/1/reset')
        self.assertEqual(self.client()['status'],'Active')
        self.assertEqual(self.apply.call_count,2)

    def test_delete_rollback(self):
        self.apply.return_value=(False,'test')
        self.assertEqual(self.api.delete('/api/clients/1').status_code,503)
        self.assertEqual(self.client()['status'],'Active')

    def test_ssh_collision(self):
        with patch.object(a.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=1000)):
            response=self.api.post('/api/ssh/users',json={'username':'other','password':'example-test'})
        self.assertEqual(response.status_code,409)
        self.run_os.assert_not_called()

    def test_warp_routing_and_flat_socks(self):
        cfg = x.build_xray_config()
        tags = [o['tag'] for o in cfg['outbounds']]
        self.assertNotIn('warp', tags)
        self.assertEqual(cfg['outbounds'][0]['settings']['domainStrategy'], 'UseIPv4')

        r = self.api.post('/api/warp/settings', json={
            'enabled': True,
            'port': 40000,
            'domains': 'gemini.google.com\ndomain:openai.com\n# comment\nchatgpt.com',
            'direct_ipv4_only': True,
        })
        self.assertEqual(r.status_code, 200, r.text)
        cfg2 = x.build_xray_config()
        warp_out = next(o for o in cfg2['outbounds'] if o['tag'] == 'warp')
        self.assertEqual(warp_out['settings'], {'address': '127.0.0.1', 'port': 40000})
        self.assertEqual(cfg2['routing']['domainStrategy'], 'IPIfNonMatch')
        warp_rule = next(ru for ru in cfg2['routing']['rules'] if ru.get('outboundTag') == 'warp')
        self.assertIn('domain:gemini.google.com', warp_rule['domain'])
        self.assertIn('domain:chatgpt.com', warp_rule['domain'])

    def test_warp_settings_rollback_on_xray_fail(self):
        self.apply.return_value = (False, 'bad socks')
        r = self.api.post('/api/warp/settings', json={
            'enabled': True,
            'port': 40001,
            'domains': ['domain:gemini.google.com'],
            'direct_ipv4_only': True,
        })
        self.assertEqual(r.status_code, 503)
        self.assertEqual(db.get_setting('warp_enabled'), '0')
        self.assertEqual(db.get_setting('warp_port'), '40000')

    def test_inbound_toggle_and_delete_rollback(self):
        self.apply.return_value = (False, 'xray failed')
        self.assertEqual(self.api.put('/api/inbounds/1/toggle').status_code, 503)
        self.assertEqual(self.api.delete('/api/inbounds/1').status_code, 503)
        with db.db_session() as c:
            row = c.execute('SELECT enable FROM inbounds WHERE id=1').fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row['enable'], 1)

    def test_login_rate_limit_and_https_cookie(self):
        main._login_failures.clear()
        self.api.cookies.clear()
        for _ in range(main.LOGIN_MAX_ATTEMPTS):
            r = self.api.post('/api/login', json={'username': 'admin', 'password': 'wrong-password'})
            self.assertEqual(r.status_code, 401)
        r_blocked = self.api.post('/api/login', json={'username': 'admin', 'password': 'wrong-password'})
        self.assertEqual(r_blocked.status_code, 429)
        main._login_failures.clear()

    def test_reality_uri_shortid_and_sub_portal(self):
        with db.db_session() as c:
            c.execute("UPDATE inbounds SET network='tcp', security='reality', reality_pubkey='PUB123', reality_shortid='ab12,cd34' WHERE id=1")
        r = self.api.get('/api/clients/1/link')
        self.assertEqual(r.status_code, 200)
        self.assertIn('sid=ab12', r.json()['uri'])
        self.assertNotIn('cd34', r.json()['uri'])
        r_sub = self.api.get('/sub/token', headers={'user-agent': 'Mozilla/5.0 Chrome/120'})
        self.assertEqual(r_sub.status_code, 200)
        self.assertIn('"status": "Active"', r_sub.text)

    def test_tiktok_domains_and_quic_block(self):
        cfg = x.build_xray_config()
        quic_rules = [r for r in cfg['routing']['rules'] if r.get('network') == 'udp' and str(r.get('port')) == '443']
        self.assertEqual(len(quic_rules), 1)
        self.assertEqual(quic_rules[0]['outboundTag'], 'blocked')

        r = self.api.post('/api/warp/settings', json={
            'enabled': True,
            'port': 40000,
            'domains': db.DEFAULT_WARP_DOMAINS,
            'direct_ipv4_only': True,
            'block_quic': False,
        })
        self.assertEqual(r.status_code, 200, r.text)
        cfg2 = x.build_xray_config()
        quic_rules2 = [ru for ru in cfg2['routing']['rules'] if ru.get('network') == 'udp' and str(ru.get('port')) == '443']
        self.assertEqual(len(quic_rules2), 0)
        warp_rule = next(ru for ru in cfg2['routing']['rules'] if ru.get('outboundTag') == 'warp')
        self.assertIn('domain:tiktok.com', warp_rule['domain'])
        self.assertIn('domain:tiktokv.com', warp_rule['domain'])
        self.assertIn('domain:byteoversea.com', warp_rule['domain'])
