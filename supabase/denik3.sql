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
