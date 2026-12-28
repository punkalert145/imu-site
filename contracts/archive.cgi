#!/usr/bin/env python3
"""IMU private application register. No user-supplied HTML or public reads."""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import uuid

os.umask(0o077)
ROOT = Path(__file__).resolve().parents[2] / 'imu-private'
FIELDS = set('fio birth inn passport issued_date issued_by address bank acc corr bik phone email rtype artist label'.split())
TRACK = set('title lyr mus cs rs cover'.split())


def require(test, error='Проверьте заполнение полей'):
    if not test:
        raise ValueError(error)


def strings(d, keys):
    return all(isinstance(d[k], str) and 0 < len(d[k].strip()) <= 500 for k in keys)


def validate(d, today, version):
    require(set(d) == FIELDS | {'minor','c1','c2','tracks','signature','version'})
    require(d['version'] == version, 'Обновите страницу для получения текущих условий')
    require(strings(d, FIELDS) and d['c1'] is True and d['c2'] is True)
    require(type(d['minor']) is bool)
    for k,n in [('inn',12),('acc',20),('corr',20),('bik',9)]:
        require(re.fullmatch('[0-9]{%d}' % n,d[k]))
    require(re.fullmatch(r'[0-9]{10}',d['passport'].replace(' ','')), 'Паспорт должен содержать 10 цифр')
    require(re.fullmatch(r'\+?[0-9]{10,15}',d['phone']))
    require(re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',d['email']))
    birth = dt.date.fromisoformat(d['birth'])
    require(birth < dt.date.fromisoformat(d['issued_date']) <= today,'Проверьте даты рождения и выдачи паспорта')
    require(d['minor'] or (birth.year+18,birth.month,birth.day) <= (today.year,today.month,today.day))
    tracks = d['tracks']
    require(type(tracks) is list and 1 <= len(tracks) <= 50)
    require(d['rtype']=='album' or (d['rtype']=='single' and len(tracks)==1))
    for t in tracks:
        require(set(t)==TRACK and strings(t,TRACK))
        for k in ('cs','rs'):
            require(re.fullmatch(r'[0-9]{1,3}',t[k]) and 1<=int(t[k])<=100,'Доли указываются целыми числами от 1 до 100')
    sig = d['signature']
    require(sig.startswith('data:image/png;base64,') and len(sig)<150000)
    require(base64.b64decode(sig[22:],validate=True).startswith(b'\x89PNG\r\n\x1a\n'))


def run():
    config = json.loads((ROOT/'settings.json').read_text(encoding='utf8'))
    require(os.environ.get('HTTPS') in ('on','1') and os.environ.get('HTTP_ORIGIN') in config['origins'])
    require(os.environ['REQUEST_METHOD']=='POST' and os.environ['CONTENT_TYPE']=='application/json')
    length = int(os.environ['CONTENT_LENGTH'])
    require(0 < length <= 300000)
    req = json.loads(sys.stdin.buffer.read(length))
    action = req['action']
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=3)))
    today = now.date()
    policy = config['policy'].strip()
    require(policy and len(config['key'])>=40)
    version = 'imu-1:'+hashlib.sha256(policy.encode()).hexdigest()
    db = sqlite3.connect(str(ROOT/'archive.sqlite3'))
    db.execute('CREATE TABLE IF NOT EXISTS forms(id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT UNIQUE, created TEXT, client TEXT, data TEXT, policy TEXT)')
    if action=='status':
        require(config.get('enabled') is True)
        return dict(date=str(today),version=version,policy=policy)
    if action=='submit':
        require(config.get('enabled') is True)
        token = str(uuid.UUID(req['requestId']))
        d = req['data']
        validate(d,today,version)
        body = json.dumps(d,ensure_ascii=False,sort_keys=True)
        client = hashlib.sha256((config['key']+os.environ['REMOTE_ADDR']+str(today)).encode()).hexdigest()
        with db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT id,created,data FROM forms WHERE token=?',(token,)).fetchone()
            if row:
                require(row[2]==body)
                return dict(id=row[0],date=row[1][:10])
            require(db.execute('SELECT count(*) FROM forms WHERE client=?',(client,)).fetchone()[0]<20,'Лимит заявок на сегодня исчерпан')
            cur = db.execute('INSERT INTO forms(token,created,client,data,policy) VALUES(?,?,?,?,?)',
                             (token,now.isoformat(),client,body,policy))
            return dict(id=cur.lastrowid,date=str(today))
    require(secrets.compare_digest(config['key'],req.get('key','')),'Доступ закрыт')
    if action=='list':
        return dict(items=[dict(id=i,date=c[:10],artist=json.loads(d)['artist'])
                           for i,c,d in db.execute('SELECT id,created,data FROM forms ORDER BY id DESC')])
    require(action=='read')
    i,c,d,p = db.execute('SELECT id,created,data,policy FROM forms WHERE id=?',(int(req['id']),)).fetchone()
    return dict(id=i,date=c[:10],data=json.loads(d),policy=p)


try:
    result = dict(ok=True,**run())
except Exception as exc:
    msg = str(exc) if type(exc) is ValueError and str(exc).startswith(('Проверьте','Обновите','Паспорт','Доли','Лимит','Доступ')) else 'Запрос не обработан'
    result = dict(ok=False,error='IMU: '+msg)
print('Content-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n',end='')
print(json.dumps(result))
