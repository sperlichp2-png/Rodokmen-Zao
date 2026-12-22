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
