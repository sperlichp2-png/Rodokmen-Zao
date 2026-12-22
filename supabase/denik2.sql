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
