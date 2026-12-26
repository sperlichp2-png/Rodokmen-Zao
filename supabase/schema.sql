-- Naše rodina – databáze (Supabase / PostgreSQL)
-- Spusťte celé v Supabase: SQL Editor → New query → vložit → Run.
-- Tabulky nejsou přímo přístupné z webu (RLS bez pravidel); vše jde přes funkce níže,
-- které ověřují přihlášení osobním kódem.

create table if not exists people (
  id text primary key check (id ~ '^[a-z0-9_]{1,40}$'),
  data jsonb not null,
  created_by text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists photos (
  person_id text primary key references people(id) on delete cascade,
  data text not null check (length(data) < 600000),
  by_id text,
  at timestamptz not null default now()
);
create table if not exists memories (
  id bigserial primary key,
  person_id text not null references people(id) on delete cascade,
  author_id text,
  text text not null check (length(text) < 20000),
  at timestamptz not null default now(),
  reactions jsonb not null default '{}'
);
create table if not exists messages (
  id bigserial primary key,
  author_id text,
  text text check (length(text) < 20000),
  img text check (length(img) < 900000),
  at timestamptz not null default now(),
  reactions jsonb not null default '{}'
);
create table if not exists access_tokens (
  token text primary key,
  person_id text not null references people(id) on delete cascade,
  role text not null default 'member',
  created_at timestamptz not null default now(),
  revoked boolean not null default false
);
create table if not exists sessions (
  sid text primary key,
  person_id text not null references people(id) on delete cascade,
  role text not null,
  device text,
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  revoked boolean not null default false
);
create table if not exists pairings (
  code text primary key,
  created_at timestamptz not null default now(),
  sid text,
  claimed boolean not null default false
);

-- role: reader = jen čtení (+ reakce), member = čtení i zápis, admin = správce
alter table access_tokens drop constraint if exists access_tokens_role_check;
alter table access_tokens add constraint access_tokens_role_check check (role in ('reader','member','admin'));

alter table messages add column if not exists edited_at timestamptz;
-- auto: null = podle celkového nastavení, true = bez schvalování, false = vždy schvalovat
alter table access_tokens add column if not exists auto boolean;
create table if not exists settings (key text primary key, value jsonb not null);
-- rodič spravuje profil dítěte do 15 let
create table if not exists managed (
  child_id text not null references people(id) on delete cascade,
  guardian_id text not null references people(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (child_id, guardian_id)
);
alter table managed enable row level security;
revoke all on managed from anon, authenticated;
alter table sessions add column if not exists guardian_id text;
insert into settings(key, value) values ('approve_new', 'true'), ('approve_edits', 'true') on conflict (key) do nothing;
alter table settings enable row level security;
revoke all on settings from anon, authenticated;

alter table people enable row level security;
alter table photos enable row level security;
alter table memories enable row level security;
alter table messages enable row level security;
alter table access_tokens enable row level security;
alter table sessions enable row level security;
alter table pairings enable row level security;
revoke all on people, photos, memories, messages, access_tokens, sessions, pairings from anon, authenticated;

-- dokumenty: skeny z matrik, staré fotky listin apod. (jeden obrázek může patřit k více osobám)
create table if not exists docs (
  id bigserial primary key,
  people text[] not null default '{}',
  title text not null default '',
  img text not null,
  author_id text,
  at timestamptz not null default now()
);
alter table docs add column if not exists text text not null default '';  -- věrný přepis
alter table docs enable row level security;
revoke all on docs from anon, authenticated;

-- ---------- pomocné ----------
create or replace function _rand(n int) returns text language sql volatile as $$
  select string_agg(substr('abcdefghjkmnpqrstuvwxyz23456789', 1 + (get_byte(uuid_send(gen_random_uuid()), 3) % 31), 1), '')
  from generate_series(1, n)
$$;

create or replace function _sess(p_sid text, out pid text, out prole text)
language plpgsql security definer set search_path = public as $$
begin
  select s.person_id, s.role into pid, prole from sessions s where s.sid = p_sid and not s.revoked;
  if pid is null then raise exception 'neprihlasen'; end if;
  update sessions set last_seen = now() where sid = p_sid and last_seen < now() - interval '5 minutes';
end $$;

create or replace function _admin(p_sid text) returns text
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  if s.prole <> 'admin' then raise exception 'jen_spravce'; end if;
  return s.pid;
end $$;

create or replace function _writer(p_sid text, out pid text, out prole text)
language plpgsql security definer set search_path = public as $$
begin
  select s.pid, s.prole into pid, prole from _sess(p_sid) s;
  if prole = 'reader' then raise exception 'jen_cteni'; end if;
end $$;

create or replace function _needs_approval(p_pid text, p_kind text) returns boolean
language plpgsql security definer set search_path = public as $$
declare t access_tokens;
begin
  select * into t from access_tokens where person_id = p_pid and not revoked limit 1;
  if t.role = 'admin' then return false; end if;
  if t.auto is not null then return not t.auto; end if;
  return coalesce((select (value)::text::boolean from settings where key = case when p_kind = 'new' then 'approve_new' else 'approve_edits' end), true);
end $$;

create or replace function _unlink(p_id text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update people set data = data - 'f' where data->>'f' = p_id;
  update people set data = data - 'm' where data->>'m' = p_id;
  update people set data = data - 'sib' where data->>'sib' = p_id;
  update people set data = jsonb_set(data, '{sp}',
      coalesce((select jsonb_agg(x) from jsonb_array_elements(data->'sp') x where x #>> '{}' <> p_id), '[]'::jsonb))
    where jsonb_typeof(data->'sp') = 'array' and data->'sp' ? p_id;
  delete from people where id = p_id;
end $$;

-- ---------- přihlášení ----------
create or replace function login(p_token text, p_device text default null) returns json
language plpgsql security definer set search_path = public as $$
declare t access_tokens; v text;
begin
  select * into t from access_tokens where token = p_token and not revoked;
  if not found then raise exception 'neplatny_kod'; end if;
  v := _rand(32);
  insert into sessions(sid, person_id, role, device) values (v, t.person_id, t.role, left(coalesce(p_device, ''), 120));
  return json_build_object('sid', v, 'me', t.person_id, 'role', t.role);
end $$;

create or replace function pair_create() returns text
language plpgsql security definer set search_path = public as $$
declare c text;
begin
  delete from pairings where created_at < now() - interval '15 minutes';
  c := _rand(12);
  insert into pairings(code) values (c);
  return c;
end $$;

create or replace function pair_claim(p_sid text, p_code text, p_device text default null) returns json
language plpgsql security definer set search_path = public as $$
declare s record; pr pairings; v text;
begin
  select * into s from _sess(p_sid);
  select * into pr from pairings where code = p_code and not claimed and created_at > now() - interval '5 minutes';
  if not found then raise exception 'kod_vyprsel'; end if;
  v := _rand(32);
  insert into sessions(sid, person_id, role, device) values (v, s.pid, s.prole, left(coalesce(p_device, 'počítač'), 120));
  update pairings set claimed = true, sid = v where code = p_code;
  return json_build_object('ok', true, 'me', s.pid);
end $$;

create or replace function pair_poll(p_code text) returns json
language plpgsql security definer set search_path = public as $$
declare pr pairings; s sessions;
begin
  select * into pr from pairings where code = p_code;
  if not found then return json_build_object('state', 'gone'); end if;
  if not pr.claimed then return json_build_object('state', 'wait'); end if;
  delete from pairings where code = p_code;
  select * into s from sessions where sid = pr.sid;
  return json_build_object('state', 'ok', 'sid', s.sid, 'me', s.person_id, 'role', s.role);
end $$;

create or replace function sessions_list(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return (select coalesce(json_agg(json_build_object('key', md5(sid), 'device', device, 'created', created_at,
            'seen', last_seen, 'current', sid = p_sid) order by last_seen desc), '[]')
          from sessions where person_id = s.pid and not revoked);
end $$;

create or replace function session_logout(p_sid text, p_key text) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  update sessions set revoked = true where person_id = s.pid and md5(sid) = p_key;
end $$;

-- ---------- čtení ----------
create or replace function get_all(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return json_build_object(
    'me', s.pid, 'role', s.prole,
    'managed', (select coalesce(json_agg(child_id), '[]') from managed where guardian_id = s.pid),
    'guardian', (select guardian_id from sessions where sid = p_sid),
    'roles', case when s.prole = 'admin' then (select coalesce(json_object_agg(person_id, role), '{}') from access_tokens where not revoked) else null end,
    'people', (select coalesce(json_object_agg(id, data), '{}') from people),
    'photos', (select coalesce(json_object_agg(person_id, floor(extract(epoch from at))), '{}') from photos),
    'memories', (select coalesce(json_agg(json_build_object('id', id, 'p', person_id, 'who', author_id, 'text', text,
                   't', floor(extract(epoch from at) * 1000), 'r', reactions) order by id), '[]') from memories),
    'messages', (select coalesce(json_agg(json_build_object('id', id, 'who', author_id, 'text', text, 'img', img is not null,
                   't', floor(extract(epoch from at) * 1000), 'r', reactions, 'e', edited_at is not null) order by id), '[]')
                 from (select * from messages order by id desc limit 300) m),
    'docs', (select coalesce(json_agg(json_build_object('id', id, 'p', people, 'title', title, 'text', text, 'who', author_id,
               't', floor(extract(epoch from at) * 1000)) order by id), '[]') from docs)
  );
end $$;

create or replace function get_messages(p_sid text, p_after bigint default 0) returns json
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return (select coalesce(json_agg(json_build_object('id', id, 'who', author_id, 'text', text, 'img', img is not null,
            't', floor(extract(epoch from at) * 1000), 'r', reactions, 'e', edited_at is not null) order by id), '[]') from messages where id > p_after);
end $$;

-- ---------- úpravy rodokmenu ----------
-- Člen rodiny: nová osoba = čeká na schválení; změna existující osoby si uloží původní hodnoty (orig),
-- takže správce může změnu zamítnout a údaje z bádání se vrátí.
-- p_changes: { id: { pole: hodnota | null } }. U existující osoby jen změněná pole (null = smazat pole),
-- u nové osoby celý záznam. Člen rodiny: nová osoba čeká na schválení (podle nastavení), změna údajů si
-- uloží původní hodnoty (orig) pro případné zamítnutí. Vazby (rodiče, partner) smí člen jen doplnit, ne měnit.
create or replace function save_people(p_sid text, p_changes jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare s record; k text; d jsonb; v jsonb; old jsonb; orig jsonb; f text; val jsonb;
begin
  select * into s from _writer(p_sid);
  for k, d in select key, value from jsonb_each(p_changes) loop
    if k !~ '^[a-z0-9_]{1,40}$' or jsonb_typeof(d) <> 'object' then raise exception 'spatna_data'; end if;
    select data into old from people where id = k;
    if not found then
      v := d;
      if not _needs_approval(s.pid, 'new') then v := (v - 'pending' - 'edited' - 'orig') || case when v->>'c' = 'a' then '{"c":"r"}'::jsonb else '{}'::jsonb end;
      else v := (v - 'edited' - 'orig') || jsonb_build_object('pending', true, 'c', 'a'); end if;
      insert into people(id, data, created_by) values (k, v || jsonb_build_object('by', s.pid), s.pid);
      continue;
    end if;
    -- sloučit jen změněná pole do aktuálního stavu (dva lidé si nepřepíšou změny)
    v := old;
    for f, val in select key, value from jsonb_each(d) loop
      if f in ('orig', 'edited', 'pending', 'by') and s.prole <> 'admin' then continue; end if;
      if jsonb_typeof(val) = 'null' then v := v - f; else v := v || jsonb_build_object(f, val); end if;
    end loop;
    if s.prole = 'admin' then
      update people set data = v, updated_at = now() where id = k;
      continue;
    end if;
    -- člen rodiny nesmí měnit ani mazat existující vazby, jen doplnit chybějící
    if (nullif(old->>'f','') is not null and (v->>'f') is distinct from (old->>'f'))
       or (nullif(old->>'m','') is not null and (v->>'m') is distinct from (old->>'m'))
       or (nullif(old->>'sib','') is not null and (v->>'sib') is distinct from (old->>'sib'))
       or exists(select 1 from jsonb_array_elements_text(coalesce(old->'sp','[]'::jsonb)) x
                 where not coalesce(v->'sp','[]'::jsonb) ? x) then
      raise exception 'vazbu_meni_spravce';
    end if;
    if coalesce((old->>'pending')::boolean, false) then
      update people set data = v || '{"pending":true}', updated_at = now() where id = k;
    elsif not _needs_approval(s.pid, 'edit') then
      update people set data = v, updated_at = now() where id = k;
    else
      orig := coalesce(old->'orig', '{}'::jsonb);
      for f in select key from jsonb_each(v) union select key from jsonb_each(old) loop
        if f in ('orig', 'edited', 'pending', 'by', 'f', 'm', 'sp', 'sib') then continue; end if;
        if (old->f) is distinct from (v->f) and not orig ? f then
          orig := orig || jsonb_build_object(f, coalesce(old->f, 'null'::jsonb));
        end if;
      end loop;
      if orig <> '{}'::jsonb then v := v || jsonb_build_object('orig', orig, 'edited', true); end if;
      update people set data = v, updated_at = now() where id = k;
    end if;
  end loop;
end $$;

create or replace function delete_person(p_sid text, p_id text) returns void
language plpgsql security definer set search_path = public as $$
declare s record; r people;
begin
  select * into s from _writer(p_sid);
  select * into r from people where id = p_id;
  if not found then return; end if;
  if s.prole <> 'admin' then
    if not coalesce((r.data->>'pending')::boolean, false) then raise exception 'jen_neschvalene'; end if;
    if r.created_by is distinct from s.pid then raise exception 'neni_vase'; end if;
  end if;
  perform _unlink(p_id);
end $$;

create or replace function approve(p_sid text, p_id text) returns void
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  update people set data = (case when data->>'c' = 'a' then data || '{"c":"r"}' else data end) - 'pending' - 'edited' - 'orig',
    updated_at = now() where id = p_id;
end $$;

create or replace function reject(p_sid text, p_id text) returns void
language plpgsql security definer set search_path = public as $$
declare d jsonb; f text; val jsonb;
begin
  perform _admin(p_sid);
  select data into d from people where id = p_id;
  if d is null then return; end if;
  if coalesce((d->>'pending')::boolean, false) then perform _unlink(p_id); return; end if;
  for f, val in select key, value from jsonb_each(coalesce(d->'orig', '{}'::jsonb)) loop
    if jsonb_typeof(val) = 'null' then d := d - f; else d := d || jsonb_build_object(f, val); end if;
  end loop;
  update people set data = d - 'orig' - 'edited', updated_at = now() where id = p_id;
end $$;

-- ---------- fotky, vzpomínky, vzkazy ----------
create or replace function set_photo(p_sid text, p_person text, p_data text) returns void
language plpgsql security definer set search_path = public as $$
declare s record; d jsonb; alive boolean;
begin
  select * into s from _writer(p_sid);
  select data into d from people where id = p_person;
  if d is null then raise exception 'neznama_osoba'; end if;
  alive := case when d ? 'alive' then coalesce((d->>'alive')::boolean, true)
                else coalesce((d->>'gen')::int, 1) < 0 or p_person = 'b1' end;
  if not (s.prole = 'admin' or p_person = s.pid or not alive
          or d->>'f' = s.pid or d->>'m' = s.pid
          or exists(select 1 from managed where child_id = p_person and guardian_id = s.pid)) then
    raise exception 'cizi_fotka';
  end if;
  if p_data is null then delete from photos where person_id = p_person; return; end if;
  if p_data !~ '^data:image/(jpeg|png|webp);base64,' then raise exception 'spatna_fotka'; end if;
  insert into photos(person_id, data, by_id) values (p_person, p_data, s.pid)
    on conflict (person_id) do update set data = excluded.data, by_id = excluded.by_id, at = now();
end $$;

create or replace function add_memory(p_sid text, p_person text, p_text text) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  insert into memories(person_id, author_id, text) values (p_person, s.pid, p_text);
end $$;

create or replace function add_message(p_sid text, p_text text, p_img text default null) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  if p_img is not null and p_img !~ '^data:image/(jpeg|png|webp);base64,' then raise exception 'spatna_fotka'; end if;
  insert into messages(author_id, text, img) values (s.pid, p_text, p_img);
end $$;

create or replace function get_photos(p_sid text, p_ids text[]) returns json
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return (select coalesce(json_object_agg(person_id, data), '{}') from photos where person_id = any(p_ids));
end $$;

create or replace function get_msg_img(p_sid text, p_id bigint) returns text
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return (select img from messages where id = p_id);
end $$;

create or replace function edit_memory(p_sid text, p_id bigint, p_text text) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  if coalesce(trim(p_text), '') = '' then raise exception 'prazdny_vzkaz'; end if;
  update memories set text = p_text where id = p_id and (author_id = s.pid or s.prole = 'admin');
  if not found then raise exception 'neni_vase'; end if;
end $$;

create or replace function edit_message(p_sid text, p_id bigint, p_text text) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  if coalesce(trim(p_text), '') = '' then raise exception 'prazdny_vzkaz'; end if;
  update messages set text = p_text, edited_at = now() where id = p_id and author_id = s.pid;
  if not found then raise exception 'neni_vase'; end if;
end $$;

create or replace function delete_item(p_sid text, p_kind text, p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  if p_kind = 'message' then delete from messages where id = p_id and (author_id = s.pid or s.prole = 'admin');
  elsif p_kind = 'memory' then delete from memories where id = p_id and (author_id = s.pid or s.prole = 'admin');
  elsif p_kind = 'doc' then delete from docs where id = p_id and (author_id = s.pid or s.prole = 'admin'); end if;
end $$;

create or replace function react(p_sid text, p_kind text, p_id bigint, p_emoji text) returns json
language plpgsql security definer set search_path = public as $$
declare s record; r jsonb; a jsonb;
begin
  select * into s from _sess(p_sid);
  if p_emoji not in ('h', 's', 'l', 't') then raise exception 'spatna_reakce'; end if;
  if p_kind = 'message' then select reactions into r from messages where id = p_id;
  else select reactions into r from memories where id = p_id; end if;
  if r is null then return null; end if;
  a := coalesce(r->p_emoji, '[]'::jsonb);
  if a ? s.pid then a := coalesce((select jsonb_agg(x) from jsonb_array_elements(a) x where x #>> '{}' <> s.pid), '[]'::jsonb);
  else a := a || to_jsonb(s.pid); end if;
  r := r || jsonb_build_object(p_emoji, a);
  if p_kind = 'message' then update messages set reactions = r where id = p_id;
  else update memories set reactions = r where id = p_id; end if;
  return r::json;
end $$;

-- ---------- správce: QR kódy ----------
create or replace function tokens_ensure(p_sid text, p_ids text[]) returns json
language plpgsql security definer set search_path = public as $$
declare i text;
begin
  perform _admin(p_sid);
  foreach i in array p_ids loop
    if exists(select 1 from people where id = i)
       and not exists(select 1 from access_tokens where person_id = i and not revoked) then
      insert into access_tokens(token, person_id) values (_rand(20), i);
    end if;
  end loop;
  return (select coalesce(json_object_agg(person_id, token), '{}') from access_tokens where not revoked and person_id = any(p_ids));
end $$;

create or replace function token_renew(p_sid text, p_person text) returns text
language plpgsql security definer set search_path = public as $$
declare t text; r text;
begin
  perform _admin(p_sid);
  select role into r from access_tokens where person_id = p_person and not revoked limit 1;
  update access_tokens set revoked = true where person_id = p_person;
  update sessions set revoked = true where person_id = p_person;
  t := _rand(20);
  insert into access_tokens(token, person_id, role) values (t, p_person, coalesce(r, 'member'));
  return t;
end $$;

create or replace function set_role(p_sid text, p_person text, p_role text) returns void
language plpgsql security definer set search_path = public as $$
declare me text;
begin
  me := _admin(p_sid);
  if p_role not in ('reader','member','admin') then raise exception 'spatna_role'; end if;
  if p_person = me and p_role <> 'admin' then raise exception 'sam_sebe'; end if;
  if not exists(select 1 from access_tokens where person_id = p_person and not revoked) then
    insert into access_tokens(token, person_id, role) values (_rand(20), p_person, p_role);
  else
    update access_tokens set role = p_role where person_id = p_person and not revoked;
  end if;
  update sessions set role = p_role where person_id = p_person and not revoked;
end $$;

create or replace function admin_overview(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  return json_build_object(
    'db_bytes', pg_database_size(current_database()),
    'photo_bytes', (select coalesce(sum(length(data)), 0) from photos),
    'photo_count', (select count(*) from photos),
    'chat_img_bytes', (select coalesce(sum(length(img)), 0) from messages),
    'chat_img_count', (select count(*) from messages where img is not null),
    'approve_new', (select (value)::text::boolean from settings where key = 'approve_new'),
    'approve_edits', (select (value)::text::boolean from settings where key = 'approve_edits'),
    'members', (select coalesce(json_object_agg(t.person_id, json_build_object('role', t.role, 'auto', t.auto,
        'seen', (select max(last_seen) from sessions x where x.person_id = t.person_id and not x.revoked),
        'devices', (select count(*) from sessions x where x.person_id = t.person_id and not x.revoked))), '{}')
      from access_tokens t where not t.revoked));
end $$;

create or replace function set_settings(p_sid text, p_new boolean, p_edits boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  insert into settings values ('approve_new', to_jsonb(p_new)) on conflict (key) do update set value = excluded.value;
  insert into settings values ('approve_edits', to_jsonb(p_edits)) on conflict (key) do update set value = excluded.value;
end $$;

-- hromadně: p_role null = neměnit; p_auto 'global' | 'yes' (bez schvalování) | 'no' (vždy schvalovat) | null = neměnit
create or replace function set_access(p_sid text, p_people text[], p_role text, p_auto text) returns void
language plpgsql security definer set search_path = public as $$
declare me text; i text;
begin
  me := _admin(p_sid);
  if p_role is not null and p_role not in ('reader','member','admin') then raise exception 'spatna_role'; end if;
  foreach i in array p_people loop
    if not exists(select 1 from people where id = i) then continue; end if;
    if i = me and p_role is not null and p_role <> 'admin' then continue; end if;
    if not exists(select 1 from access_tokens where person_id = i and not revoked) then
      insert into access_tokens(token, person_id, role) values (_rand(20), i, coalesce(p_role, 'member'));
    elsif p_role is not null then
      update access_tokens set role = p_role where person_id = i and not revoked;
      update sessions set role = p_role where person_id = i and not revoked;
    end if;
    if p_auto is not null then
      update access_tokens set auto = case p_auto when 'yes' then true when 'no' then false else null end
        where person_id = i and not revoked;
    end if;
  end loop;
end $$;

create or replace function approve_many(p_sid text, p_ids text[]) returns void
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  update people set data = (case when data->>'c' = 'a' then data || '{"c":"r"}' else data end) - 'pending' - 'edited' - 'orig',
    updated_at = now() where id = any(p_ids);
end $$;

-- Jen počet čekajících změn (bez jmen) – volá ho denní kontrola na GitHubu; zároveň drží databázi vzhůru
create or replace function pending_count() returns integer
language sql security definer set search_path = public as $$
  select count(*)::int from people where coalesce((data->>'pending')::boolean, false) or coalesce((data->>'edited')::boolean, false)
$$;

create or replace function _age(p_id text) returns int
language sql stable security definer set search_path = public as $$
  select extract(year from now())::int - (substring(data->>'b' from '(\d{4})'))::int from people where id = p_id
$$;

create or replace function manage_child(p_sid text, p_child text, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare s record; d jsonb; a int;
begin
  select * into s from _writer(p_sid);
  if exists(select 1 from sessions where sid = p_sid and guardian_id is not null) then raise exception 'jste_za_dite'; end if;
  select data into d from people where id = p_child;
  if d is null then raise exception 'neznama_osoba'; end if;
  if not p_on then delete from managed where child_id = p_child and guardian_id = s.pid; return; end if;
  if coalesce(d->>'f', '') <> s.pid and coalesce(d->>'m', '') <> s.pid then raise exception 'neni_vase_dite'; end if;
  a := _age(p_child);
  if a is not null and a >= 15 then raise exception 'dite_ma_15'; end if;
  insert into managed(child_id, guardian_id) values (p_child, s.pid) on conflict do nothing;
end $$;

create or replace function act_as_child(p_sid text, p_child text) returns json
language plpgsql security definer set search_path = public as $$
declare s record; v text; a int;
begin
  select * into s from _writer(p_sid);
  if not exists(select 1 from managed where child_id = p_child and guardian_id = s.pid) then raise exception 'nespravujete'; end if;
  a := _age(p_child);
  if a is not null and a >= 15 then raise exception 'dite_ma_15'; end if;
  v := _rand(32);
  insert into sessions(sid, person_id, role, device, guardian_id)
    values (v, p_child, 'member', 'spravuje rodič', s.pid);
  return json_build_object('sid', v, 'me', p_child);
end $$;

-- úklid: vazby se do 'orig' už neukládají (oprava chyby, kdy zamítnutí změny mohlo smazat rodiče)
update people set data = data #- '{orig,f}' #- '{orig,m}' #- '{orig,sp}' #- '{orig,sib}' where data ? 'orig';
update people set data = data - 'orig' - 'edited' where data->'orig' = '{}'::jsonb;

-- ---------- dokumenty ----------
create or replace function add_doc(p_sid text, p_people text[], p_title text, p_img text) returns bigint
language plpgsql security definer set search_path = public as $$
declare s record; i bigint;
begin
  select * into s from _writer(p_sid);
  if p_img is null or p_img not like 'data:image/%' or length(p_img) > 6000000 then raise exception 'spatny_obrazek'; end if;
  if coalesce(array_length(p_people, 1), 0) = 0 or exists(select 1 from unnest(p_people) x where not exists(select 1 from people where id = x)) then
    raise exception 'neznama_osoba'; end if;
  insert into docs(people, title, img, author_id) values (p_people, left(coalesce(p_title, ''), 300), p_img, s.pid) returning id into i;
  return i;
end $$;

create or replace function get_doc_img(p_sid text, p_id bigint) returns text
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _sess(p_sid);
  return (select img from docs where id = p_id);
end $$;

drop function if exists edit_doc(text, bigint, text, text[]);
create or replace function edit_doc(p_sid text, p_id bigint, p_title text, p_people text[], p_text text default null) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  if coalesce(array_length(p_people, 1), 0) = 0 then raise exception 'neznama_osoba'; end if;
  update docs set title = left(coalesce(p_title, ''), 300), people = p_people, text = coalesce(left(p_text, 20000), text)
    where id = p_id and (author_id = s.pid or s.prole = 'admin');
end $$;

-- Funkce volatelné z webu
revoke execute on function _age(text), _rand(int), _sess(text), _writer(text), _admin(text), _unlink(text), _needs_approval(text, text) from public, anon, authenticated;
grant execute on function login(text, text), pair_create(), pair_claim(text, text, text), pair_poll(text),
  sessions_list(text), session_logout(text, text), get_all(text), get_messages(text, bigint),
  save_people(text, jsonb), delete_person(text, text), approve(text, text), reject(text, text),
  set_photo(text, text, text), add_memory(text, text, text), add_message(text, text, text),
  delete_item(text, text, bigint), edit_message(text, bigint, text), get_photos(text, text[]), get_msg_img(text, bigint), edit_memory(text, bigint, text), react(text, text, bigint, text), tokens_ensure(text, text[]),
  token_renew(text, text), set_role(text, text, text), admin_overview(text), set_settings(text, boolean, boolean),
  set_access(text, text[], text, text), approve_many(text, text[]), pending_count(),
  manage_child(text, text, boolean), act_as_child(text, text),
  add_doc(text, text[], text, text), get_doc_img(text, bigint), edit_doc(text, bigint, text, text[], text) to anon, authenticated;

-- Rodinný deník
create table if not exists stories (
  id bigserial primary key,
  title text not null,
  cover text not null default '',
  thumb text not null default '',
  body text not null default '',
  author_id text,
  at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table stories enable row level security;
revoke all on stories from anon, authenticated;

create or replace function list_stories(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _sess(p_sid);
  return (select coalesce(json_agg(json_build_object('id', id, 'title', title, 'thumb', thumb, 'who', author_id,
    't', floor(extract(epoch from at) * 1000),
    'x', left(regexp_replace(regexp_replace(body, '<[^>]*>', ' ', 'g'), '\s+', ' ', 'g'), 160)) order by at desc), '[]') from stories);
end $$;

create or replace function get_story(p_sid text, p_id bigint) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _sess(p_sid);
  return (select json_build_object('id', id, 'title', title, 'cover', cover, 'body', body, 'who', author_id,
    't', floor(extract(epoch from at) * 1000)) from stories where id = p_id);
end $$;

create or replace function save_story(p_sid text, p_id bigint, p_title text, p_cover text, p_thumb text, p_body text) returns bigint
language plpgsql security definer set search_path = public as $$
declare s record; i bigint;
begin
  select * into s from _writer(p_sid);
  if coalesce(trim(p_title), '') = '' then raise exception 'chybi_nazev'; end if;
  if length(coalesce(p_body, '')) > 8000000 or length(coalesce(p_cover, '')) > 3000000 or length(coalesce(p_thumb, '')) > 500000 then
    raise exception 'pribeh_velky'; end if;
  if (coalesce(p_cover, '') <> '' and p_cover not like 'data:image/%') or (coalesce(p_thumb, '') <> '' and p_thumb not like 'data:image/%') then
    raise exception 'spatny_obrazek'; end if;
  if p_id is null then
    insert into stories(title, cover, thumb, body, author_id)
    values (left(trim(p_title), 200), coalesce(p_cover, ''), coalesce(p_thumb, ''), coalesce(p_body, ''), s.pid) returning id into i;
  else
    update stories set title = left(trim(p_title), 200), cover = coalesce(p_cover, cover), thumb = coalesce(p_thumb, thumb),
      body = coalesce(p_body, ''), updated_at = now()
    where id = p_id and (author_id = s.pid or s.prole = 'admin') returning id into i;
    if i is null then raise exception 'neni_vas_pribeh'; end if;
  end if;
  return i;
end $$;

create or replace function delete_story(p_sid text, p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  delete from stories where id = p_id and (author_id = s.pid or s.prole = 'admin');
end $$;

grant execute on function list_stories(text), get_story(text, bigint),
  save_story(text, bigint, text, text, text, text), delete_story(text, bigint) to anon, authenticated;

alter table stories add column if not exists people text[] not null default '{}';

create or replace function set_story_people(p_sid text, p_id bigint, p_people text[]) returns void
language plpgsql security definer set search_path = public as $$
declare s record;
begin
  select * into s from _writer(p_sid);
  update stories set people = coalesce(p_people, '{}') where id = p_id and (author_id = s.pid or s.prole = 'admin');
end $$;

create or replace function list_stories(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _sess(p_sid);
  return (select coalesce(json_agg(json_build_object('id', id, 'title', title, 'thumb', thumb, 'who', author_id, 'p', people,
    't', floor(extract(epoch from at) * 1000),
    'x', left(regexp_replace(regexp_replace(body, '<[^>]*>', ' ', 'g'), '\s+', ' ', 'g'), 160)) order by at desc), '[]') from stories);
end $$;

create or replace function get_story(p_sid text, p_id bigint) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _sess(p_sid);
  return (select json_build_object('id', id, 'title', title, 'cover', cover, 'body', body, 'who', author_id, 'p', people,
    't', floor(extract(epoch from at) * 1000)) from stories where id = p_id);
end $$;

grant execute on function set_story_people(text, bigint, text[]) to anon, authenticated;

-- Deník: kdo příběh uvidí (vis: null = všichni, {} = jen autor, jinak autor a vybraní)
alter table stories add column if not exists vis text[];

create or replace function list_stories(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
declare me text;
begin
  select pid into me from _sess(p_sid);
  return (select coalesce(json_agg(json_build_object('id', id, 'title', title, 'thumb', thumb, 'who', author_id, 'p', people, 'vis', vis,
    't', floor(extract(epoch from at) * 1000),
    'x', left(regexp_replace(regexp_replace(body, '<[^>]*>', ' ', 'g'), '\s+', ' ', 'g'), 160)) order by at desc), '[]')
    from stories where vis is null or author_id = me or me = any(vis));
end $$;

create or replace function get_story(p_sid text, p_id bigint) returns json
language plpgsql security definer set search_path = public as $$
declare me text;
begin
  select pid into me from _sess(p_sid);
  return (select json_build_object('id', id, 'title', title, 'cover', cover, 'body', body, 'who', author_id, 'p', people, 'vis', vis,
    't', floor(extract(epoch from at) * 1000)) from stories where id = p_id and (vis is null or author_id = me or me = any(vis)));
end $$;

-- uložení příběhu, osob i viditelnosti najednou (soukromý text nebude ani na chvíli veřejný)
create or replace function save_story2(p_sid text, p_id bigint, p_title text, p_cover text, p_thumb text, p_body text, p_people text[], p_vis text[]) returns bigint
language plpgsql security definer set search_path = public as $$
declare me text; i bigint;
begin
  select pid into me from _writer(p_sid);
  if p_id is not null and not exists (select 1 from stories where id = p_id and (vis is null or author_id = me)) then
    raise exception 'neni_vas_pribeh'; end if;
  i := save_story(p_sid, p_id, p_title, p_cover, p_thumb, p_body);
  update stories set people = coalesce(p_people, '{}') where id = i;
  update stories set vis = p_vis where id = i and author_id = me;  -- viditelnost mění jen autor
  return i;
end $$;

create or replace function backup_stories(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  return (select coalesce(json_agg(json_build_object('id', id, 'title', title, 'cover', cover, 'thumb', thumb, 'body', body,
    'who', author_id, 'p', people, 'vis', vis, 't', floor(extract(epoch from at) * 1000))), '[]') from stories);
end $$;

grant execute on function save_story2(text, bigint, text, text, text, text, text[], text[]), backup_stories(text) to anon, authenticated;
notify pgrst, 'reload schema';

-- Kdo je právě online: kdo měl aplikaci otevřenou v posledních 2 minutách
create or replace function online_now(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _sess(p_sid);
  update sessions set last_seen = now() where sid = p_sid;
  return (select coalesce(json_agg(distinct coalesce(guardian_id, person_id)), '[]')
          from sessions where not revoked and last_seen > now() - interval '2 minutes');
end $$;
grant execute on function online_now(text) to anon, authenticated;
notify pgrst, 'reload schema';

-- Přehled přihlášení – jen pro správce
create or replace function login_log(p_sid text) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform _admin(p_sid);
  return (select coalesce(json_agg(x), '[]') from (
    select person_id as who, guardian_id as parent, device,
           floor(extract(epoch from created_at) * 1000) as created,
           floor(extract(epoch from last_seen) * 1000) as seen, revoked
    from sessions order by last_seen desc limit 300) x);
end $$;
grant execute on function login_log(text) to anon, authenticated;
notify pgrst, 'reload schema';
