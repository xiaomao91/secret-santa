-- =====================================================================================
--  Secret Santa – database for Supabase
--
--  Safe to run more than once (it only creates what is missing and replaces functions).
--  All data lives in a private schema called "santa", which the public web API cannot see.
--  The web pages can only call the public.ss_* functions at the bottom of this file, and
--  every one of those checks the group password, the player's session token, or the admin
--  password before it does anything.
-- =====================================================================================

create extension if not exists pgcrypto with schema extensions;

create schema if not exists santa;
revoke all on schema santa from public;
alter default privileges in schema santa revoke execute on functions from public;

-- ---------- tables ----------
create table if not exists santa.settings (
  id                  int primary key default 1 check (id = 1),   -- exactly one row
  group_pw_hash       text not null,                              -- bcrypt of the shared password
  admin_pw_hash       text not null,                              -- bcrypt of the admin password
  admin_fails         int  not null default 0,
  admin_locked_until  timestamptz,
  drawn_at            timestamptz
);

create table if not exists santa.players (
  id                 uuid primary key default gen_random_uuid(),
  name               text not null,
  is_guest           boolean not null default false,              -- "not joining, just for fun"
  sort               int  not null default 0,
  pin_hash           text,                                        -- null until the member sets a PIN
  pin_fails          int  not null default 0,
  pin_locked_until   timestamptz,
  wishes             text[] not null default '{}',
  wishes_updated_at  timestamptz,
  joined_at          timestamptz,
  created_at         timestamptz not null default now()
);
create unique index if not exists players_name_key on santa.players (lower(name));

create table if not exists santa.sessions (                       -- one row per signed-in phone
  token_hash  text primary key,                                   -- sha256 of the token; the token itself is never stored
  player_id   uuid not null references santa.players(id) on delete cascade,
  created_at  timestamptz not null default now()
);

create table if not exists santa.assignments (                    -- who buys for whom
  giver_id     uuid primary key references santa.players(id) on delete cascade,
  receiver_id  uuid not null unique references santa.players(id) on delete cascade,
  revealed_at  timestamptz,
  check (giver_id <> receiver_id)
);

alter table santa.settings    enable row level security;
alter table santa.players     enable row level security;
alter table santa.sessions    enable row level security;
alter table santa.assignments enable row level security;

-- ---------- internal helpers (not callable from the web) ----------
create or replace function santa.clean_text(p text) returns text
language sql immutable set search_path = '' as $$
  select nullif(regexp_replace(regexp_replace(coalesce(p, ''), '[[:cntrl:]]', '', 'g'), '\s+', ' ', 'g'), ' ')
$$;

create or replace function santa.clean_name(p text) returns text
language sql immutable set search_path = '' as $$
  select nullif(trim(santa.clean_text(p)), '')
$$;

create or replace function santa.check_group_pw(p_pw text) returns boolean
language sql stable set search_path = '' as $$
  select exists (
    select 1 from santa.settings s
    where s.id = 1
      and s.group_pw_hash = extensions.crypt(lower(trim(coalesce(p_pw, ''))), s.group_pw_hash)
  )
$$;

create or replace function santa.player_from_token(p_token text) returns uuid
language sql stable set search_path = '' as $$
  select s.player_id from santa.sessions s
  where length(coalesce(p_token, '')) between 20 and 200
    and s.token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
$$;

create or replace function santa.new_session(p_player uuid) returns text
language plpgsql set search_path = '' as $$
declare v_token text := encode(extensions.gen_random_bytes(24), 'hex');
begin
  insert into santa.sessions (token_hash, player_id)
  values (encode(extensions.digest(v_token, 'sha256'), 'hex'), p_player);
  return v_token;
end $$;

create or replace function santa.err(p_code text) returns jsonb
language sql immutable set search_path = '' as $$ select jsonb_build_object('error', p_code) $$;

-- Draw: shuffle all members and give each one the next person in the loop.
-- One single loop means nobody draws themselves and nobody ends up swapping gifts with their own Santa.
create or replace function santa.admin_draw(p_force boolean) returns jsonb
language plpgsql set search_path = '' as $$
declare v_ids uuid[]; n int;
begin
  if exists (select 1 from santa.assignments) and not p_force then return santa.err('already_drawn'); end if;
  select array_agg(id order by random()) into v_ids from santa.players where not is_guest;
  n := coalesce(array_length(v_ids, 1), 0);
  if n < 2 then return santa.err('need_two'); end if;
  delete from santa.assignments;
  for i in 1..n loop
    insert into santa.assignments (giver_id, receiver_id) values (v_ids[i], v_ids[(i % n) + 1]);
  end loop;
  update santa.settings set drawn_at = now() where id = 1;
  return jsonb_build_object('ok', true, 'count', n);
end $$;

create or replace function santa.admin_overview() returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object(
    'ok', true,
    'drawn_at', (select drawn_at from santa.settings where id = 1),
    'members', coalesce((
      select jsonb_agg(jsonb_build_object(
               'name', p.name,
               'joined', p.pin_hash is not null,
               'locked', coalesce(p.pin_locked_until > now(), false),
               'wishes', to_jsonb(p.wishes),
               'wishes_at', p.wishes_updated_at,
               'revealed', a.revealed_at is not null)
             order by p.sort, p.name)
      from santa.players p left join santa.assignments a on a.giver_id = p.id
      where not p.is_guest), '[]'::jsonb),
    'guests', coalesce((
      select jsonb_agg(jsonb_build_object('name', p.name, 'joined_at', p.joined_at) order by p.joined_at)
      from santa.players p where p.is_guest), '[]'::jsonb))
$$;

-- One-time setup. Only runs from the Supabase SQL editor; the web cannot call it.
create or replace function santa.setup(p_group_pw text, p_admin_pw text, p_names text[]) returns text
language plpgsql set search_path = '' as $$
declare v_g text := lower(trim(coalesce(p_group_pw, ''))); v_a text := trim(coalesce(p_admin_pw, ''));
begin
  if v_g like 'change-me%' or lower(v_a) like 'change-me%' then raise exception 'Replace both CHANGE-ME passwords before running.'; end if;
  if length(v_g) < 4 then raise exception 'The group password must be at least 4 characters.'; end if;
  if length(v_a) < 8 then raise exception 'The admin password must be at least 8 characters.'; end if;
  if lower(v_a) = v_g then raise exception 'Use a different admin password from the group password.'; end if;
  insert into santa.settings (id, group_pw_hash, admin_pw_hash)
  values (1, extensions.crypt(v_g, extensions.gen_salt('bf', 8)), extensions.crypt(v_a, extensions.gen_salt('bf', 8)))
  on conflict (id) do update set group_pw_hash = excluded.group_pw_hash, admin_pw_hash = excluded.admin_pw_hash,
                                 admin_fails = 0, admin_locked_until = null;
  insert into santa.players (name, sort)
  select santa.clean_name(n), i from unnest(p_names) with ordinality u(n, i)
  where santa.clean_name(n) is not null and length(santa.clean_name(n)) <= 20
  on conflict ((lower(name))) do nothing;
  return format('Done! %s people are in the list.', (select count(*) from santa.players where not is_guest));
end $$;

-- =====================================================================================
--  Public functions (the only things the web pages can call)
--  Each returns JSON: either {"ok": true, ...} or {"error": "<code>"}.
--  Errors are returned, not raised, so that failed-attempt counters are actually saved.
-- =====================================================================================

-- Group password → list of names
create or replace function public.ss_names(p_group_pw text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from santa.settings) then return santa.err('not_setup'); end if;
  if not santa.check_group_pw(p_group_pw) then return santa.err('bad_password'); end if;
  return jsonb_build_object(
    'ok', true,
    'names', coalesce((select jsonb_agg(jsonb_build_object('name', p.name, 'claimed', p.pin_hash is not null)
                                        order by p.sort, p.name)
                       from santa.players p where not p.is_guest), '[]'::jsonb));
end $$;

-- Member signs in: first time sets the PIN, later times check it. Returns a session token.
create or replace function public.ss_claim(p_group_pw text, p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p santa.players%rowtype; v_first boolean;
begin
  if not santa.check_group_pw(p_group_pw) then return santa.err('bad_password'); end if;
  if coalesce(p_pin, '') !~ '^[0-9]{4}$' then return santa.err('bad_pin_format'); end if;
  select * into p from santa.players
   where lower(name) = lower(santa.clean_name(p_name)) and not is_guest for update;
  if not found then return santa.err('unknown_name'); end if;
  if p.pin_locked_until > now() then
    return jsonb_build_object('error', 'locked', 'minutes', ceil(extract(epoch from p.pin_locked_until - now()) / 60));
  end if;
  v_first := p.pin_hash is null;
  if v_first then
    update santa.players set pin_hash = extensions.crypt(p_pin, extensions.gen_salt('bf', 8)),
           pin_fails = 0, pin_locked_until = null, joined_at = coalesce(joined_at, now())
     where id = p.id;
  elsif p.pin_hash <> extensions.crypt(p_pin, p.pin_hash) then
    update santa.players
       set pin_fails        = case when p.pin_fails + 1 >= 5 then 0 else p.pin_fails + 1 end,
           pin_locked_until = case when p.pin_fails + 1 >= 5 then now() + interval '15 minutes' end
     where id = p.id;
    if p.pin_fails + 1 >= 5 then return jsonb_build_object('error', 'locked', 'minutes', 15); end if;
    return jsonb_build_object('error', 'wrong_pin', 'left', 4 - p.pin_fails);
  else
    update santa.players set pin_fails = 0, pin_locked_until = null where id = p.id;
  end if;
  return jsonb_build_object('ok', true, 'token', santa.new_session(p.id), 'name', p.name, 'first_time', v_first);
end $$;

-- "Not joining, but I want to join the fun" → guest session (no santee, no wishlist)
create or replace function public.ss_join_guest(p_group_pw text, p_nick text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_nick text := santa.clean_name(p_nick); v_id uuid; v_guest boolean;
begin
  if not santa.check_group_pw(p_group_pw) then return santa.err('bad_password'); end if;
  if v_nick is null or length(v_nick) > 20 then return santa.err('bad_nick'); end if;
  select id, is_guest into v_id, v_guest from santa.players where lower(name) = lower(v_nick);
  if found and not v_guest then return santa.err('name_taken'); end if;
  if not found then
    if (select count(*) from santa.players where is_guest) >= 50 then return santa.err('too_many_guests'); end if;
    insert into santa.players (name, is_guest, sort, joined_at) values (v_nick, true, 1000, now()) returning id into v_id;
  end if;
  return jsonb_build_object('ok', true, 'token', santa.new_session(v_id), 'name', v_nick);
end $$;

-- Who am I? (used when the page opens, to pick up where the player left off)
create or replace function public.ss_me(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); p santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  select * into p from santa.players where id = v_id;
  return jsonb_build_object(
    'ok', true, 'name', p.name, 'guest', p.is_guest, 'wishes', to_jsonb(p.wishes),
    'drawn', (select drawn_at is not null from santa.settings where id = 1),
    'revealed', exists (select 1 from santa.assignments a where a.giver_id = v_id and a.revealed_at is not null),
    'members', coalesce((select jsonb_agg(m.name order by m.sort, m.name) from santa.players m where not m.is_guest), '[]'::jsonb));
end $$;

-- Save my wishlist: at least 3 ideas, at most 5, each up to 60 characters
create or replace function public.ss_save_wishes(p_token text, p_wishes jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); v_clean text[];
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if (select is_guest from santa.players where id = v_id) then return santa.err('guest'); end if;
  if jsonb_typeof(p_wishes) is distinct from 'array' then return santa.err('need_three'); end if;
  if jsonb_array_length(p_wishes) > 5 then return santa.err('too_many'); end if;
  select coalesce(array_agg(w order by i), '{}') into v_clean
    from (select santa.clean_name(x) as w, i from jsonb_array_elements_text(p_wishes) with ordinality u(x, i)) q
   where w is not null;
  if exists (select 1 from unnest(v_clean) w where length(w) > 60) then return santa.err('too_long'); end if;
  if coalesce(array_length(v_clean, 1), 0) < 3 then return santa.err('need_three'); end if;
  update santa.players set wishes = v_clean, wishes_updated_at = now() where id = v_id;
  return jsonb_build_object('ok', true, 'wishes', to_jsonb(v_clean));
end $$;

-- After winning a game: who do I buy for, and what do they want?
create or replace function public.ss_reveal(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); v_recv uuid; r santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if (select is_guest from santa.players where id = v_id) then return santa.err('guest'); end if;
  select receiver_id into v_recv from santa.assignments where giver_id = v_id;
  if v_recv is null then return santa.err('not_drawn'); end if;
  update santa.assignments set revealed_at = coalesce(revealed_at, now()) where giver_id = v_id;
  select * into r from santa.players where id = v_recv;
  return jsonb_build_object('ok', true, 'santee', r.name, 'wishes', to_jsonb(r.wishes));
end $$;

-- Sign out this phone
create or replace function public.ss_logout(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  delete from santa.sessions where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
  return jsonb_build_object('ok', true);
end $$;

-- Admin: every action checks the admin password. 5 wrong tries locks the admin page for 15 minutes.
create or replace function public.ss_admin(p_admin_pw text, p_action text, p_arg jsonb default '{}'::jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s santa.settings%rowtype; v_name text; v_pw text; n int;
begin
  select * into s from santa.settings where id = 1 for update;
  if not found then return santa.err('not_setup'); end if;
  if s.admin_locked_until > now() then
    return jsonb_build_object('error', 'locked', 'minutes', ceil(extract(epoch from s.admin_locked_until - now()) / 60));
  end if;
  if s.admin_pw_hash <> extensions.crypt(trim(coalesce(p_admin_pw, '')), s.admin_pw_hash) then
    update santa.settings
       set admin_fails        = case when s.admin_fails + 1 >= 5 then 0 else s.admin_fails + 1 end,
           admin_locked_until = case when s.admin_fails + 1 >= 5 then now() + interval '15 minutes' end
     where id = 1;
    if s.admin_fails + 1 >= 5 then return jsonb_build_object('error', 'locked', 'minutes', 15); end if;
    return jsonb_build_object('error', 'bad_password', 'left', 4 - s.admin_fails);
  end if;
  update santa.settings set admin_fails = 0, admin_locked_until = null where id = 1;

  p_arg  := coalesce(p_arg, '{}'::jsonb);
  v_name := santa.clean_name(p_arg ->> 'name');
  v_pw   := trim(coalesce(p_arg ->> 'password', ''));

  case coalesce(p_action, '')
    when 'overview' then
      return santa.admin_overview();

    when 'pairings' then
      return jsonb_build_object('ok', true, 'pairs', coalesce((
        select jsonb_agg(jsonb_build_object('giver', g.name, 'receiver', r.name, 'revealed', a.revealed_at is not null)
                         order by g.sort, g.name)
        from santa.assignments a
        join santa.players g on g.id = a.giver_id
        join santa.players r on r.id = a.receiver_id), '[]'::jsonb));

    when 'draw' then
      return santa.admin_draw(coalesce((p_arg ->> 'force')::boolean, false));

    when 'undraw' then
      delete from santa.assignments;
      update santa.settings set drawn_at = null where id = 1;
      return jsonb_build_object('ok', true);

    when 'add_member' then
      if exists (select 1 from santa.assignments) then return santa.err('draw_exists'); end if;
      if v_name is null or length(v_name) > 20 then return santa.err('bad_name'); end if;
      if exists (select 1 from santa.players where lower(name) = lower(v_name)) then return santa.err('name_taken'); end if;
      insert into santa.players (name, sort)
      values (v_name, coalesce((select max(sort) from santa.players where not is_guest), 0) + 1);
      return jsonb_build_object('ok', true);

    when 'remove_member' then
      if exists (select 1 from santa.assignments) then return santa.err('draw_exists'); end if;
      delete from santa.players where lower(name) = lower(v_name) and not is_guest;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    when 'reset_player' then          -- forgot PIN / changed phone: clears the PIN and signs them out everywhere
      update santa.players set pin_hash = null, pin_fails = 0, pin_locked_until = null
       where lower(name) = lower(v_name) and not is_guest;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      delete from santa.sessions where player_id = (select id from santa.players where lower(name) = lower(v_name));
      return jsonb_build_object('ok', true);

    when 'remove_guest' then
      delete from santa.players where lower(name) = lower(v_name) and is_guest;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    when 'set_group_password' then
      if length(v_pw) < 4 then return santa.err('too_short'); end if;
      update santa.settings set group_pw_hash = extensions.crypt(lower(v_pw), extensions.gen_salt('bf', 8)) where id = 1;
      return jsonb_build_object('ok', true);

    when 'set_admin_password' then
      if length(v_pw) < 8 then return santa.err('too_short'); end if;
      update santa.settings set admin_pw_hash = extensions.crypt(v_pw, extensions.gen_salt('bf', 8)) where id = 1;
      return jsonb_build_object('ok', true);

    else
      return santa.err('unknown_action');
  end case;
end $$;

-- ---------- permissions: lock everything down, then open only the public functions ----------
revoke all on all tables    in schema santa from public, anon, authenticated;
revoke all on all functions in schema santa from public, anon, authenticated;

revoke execute on function public.ss_names(text)                  from public;
revoke execute on function public.ss_claim(text, text, text)      from public;
revoke execute on function public.ss_join_guest(text, text)       from public;
revoke execute on function public.ss_me(text)                     from public;
revoke execute on function public.ss_save_wishes(text, jsonb)     from public;
revoke execute on function public.ss_reveal(text)                 from public;
revoke execute on function public.ss_logout(text)                 from public;
revoke execute on function public.ss_admin(text, text, jsonb)     from public;

grant execute on function public.ss_names(text)                   to anon, authenticated;
grant execute on function public.ss_claim(text, text, text)       to anon, authenticated;
grant execute on function public.ss_join_guest(text, text)        to anon, authenticated;
grant execute on function public.ss_me(text)                      to anon, authenticated;
grant execute on function public.ss_save_wishes(text, jsonb)      to anon, authenticated;
grant execute on function public.ss_reveal(text)                  to anon, authenticated;
grant execute on function public.ss_logout(text)                  to anon, authenticated;
grant execute on function public.ss_admin(text, text, jsonb)      to anon, authenticated;
