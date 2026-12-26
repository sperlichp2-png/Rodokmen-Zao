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
