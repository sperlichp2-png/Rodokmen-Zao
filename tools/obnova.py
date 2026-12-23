#!/usr/bin/env python3
"""Ze souboru zálohy (zaloha-rodina-*.json) vytvoří SQL pro obnovu do prázdné databáze.
Postup: v novém projektu spustit supabase/schema.sql a potom výstup tohoto skriptu.
    python3 tools/obnova.py zaloha.json > obnova.sql
Soubory se zálohou a obnova.sql obsahují osobní údaje – nikdy je nedávejte do repozitáře."""
import json, sys

def q(v):
    if v is None: return 'null'
    return "'" + str(v).replace("'", "''") + "'"
def js(v): return q(json.dumps(v, ensure_ascii=False)) + '::jsonb'
def arr(v): return 'array[' + ','.join(q(x) for x in (v or [])) + ']::text[]'
def ts(ms): return f'to_timestamp({ms/1000})' if ms else 'now()'

z = json.load(open(sys.argv[1], encoding='utf-8'))
if z.get('type') != 'nase-rodina-zaloha': sys.exit('Tohle není soubor zálohy.')
sys.stdout.reconfigure(encoding='utf-8')
print('begin;')
def ins(table, cols, vals): print(f"insert into {table}({cols}) values ({', '.join(vals)}) on conflict do nothing;")
for k, d in z['people'].items(): ins('people', 'id, data', [q(k), js(d)])
for k, d in z['photos'].items(): ins('photos', 'person_id, data', [q(k), q(d)])
for m in z['memories']:
    ins('memories', 'id, person_id, author_id, text, at, reactions', [str(m['id']), q(m['p']), q(m['who']), q(m['text']), ts(m['t']), js(m['r'])])
for m in z['messages']:
    ins('messages', 'id, author_id, text, img, at, reactions', [str(m['id']), q(m['who']), q(m['text']), q(m['img']), ts(m['t']), js(m['r'])])
for d in z['docs']:
    ins('docs', 'id, people, title, img, author_id, at, text', [str(d['id']), arr(d['p']), q(d['title']), q(d['img']), q(d['who']), ts(d['t']), q(d['text'] or '')])
for s in z['stories']:
    ins('stories', 'id, title, cover, thumb, body, author_id, at, people, vis', [str(s['id']), q(s['title']), q(s['cover']), q(s['thumb']), q(s['body']), q(s['who']), ts(s['t']), arr(s['p']), 'null' if s.get('vis') is None else arr(s['vis'])])
for person, token in z['tokens'].items():
    ins('access_tokens', 'token, person_id, role', [q(token), q(person), q(z['roles'].get(person, 'member'))])
for t in ('memories', 'messages', 'docs', 'stories'):
    print(f"select setval(pg_get_serial_sequence('{t}','id'), coalesce((select max(id) from {t}),0)+1, false);")
print('commit;')
