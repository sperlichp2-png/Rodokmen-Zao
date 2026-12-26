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
