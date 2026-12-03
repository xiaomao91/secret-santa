-- =====================================================================================
--  Secret Santa – database for Supabase
--
--  v2 adds clues, hints and the gamble. v3 adds venue passes (a QR image per attendee) and a host flag.
--  v4 adds the party details (venue, address, time, note) shown to signed-in people only.
--  v5 adds the Memory Wall: photos posted by signed-in people, seen only by signed-in people.
--  Running this whole file again upgrades an existing database and keeps all players, PINs, wishlists,
--  clues and the draw.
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

-- v2: a clue pair per player, and hint/gamble progress per giver
alter table santa.players     add column if not exists clue1 text,
                              add column if not exists clue2 text;
alter table santa.assignments add column if not exists hints_at   timestamptz,           -- first time the giver saw hints
                              add column if not exists can_gamble boolean not null default false,
                              add column if not exists gambled_at timestamptz;
-- v3: venue pass (a QR image the organiser uploads), and who is hosting (needs no pass)
alter table santa.players     add column if not exists is_host  boolean not null default false,
                              add column if not exists pass_img text,                -- data:image/...;base64,...
                              add column if not exists pass_at  timestamptz;
-- v4: party details (venue, address, when, note) – never in the public web page, only sent after sign-in
alter table santa.settings    add column if not exists party jsonb not null default '{}'::jsonb;
-- v5: Memory Wall photos, and whether to show who posted them (hidden by default so the secret stays safe)
alter table santa.settings    add column if not exists wall_names boolean not null default false;
create table if not exists santa.photos (
  id          uuid primary key default gen_random_uuid(),
  player_id   uuid not null references santa.players(id) on delete cascade,
  img         text not null,                                   -- data:image/jpeg;base64,... (shrunk on the phone)
  caption     text,
  created_at  timestamptz not null default now()
);
create index if not exists photos_created_idx on santa.photos (created_at desc);

alter table santa.settings    enable row level security;
alter table santa.players     enable row level security;
alter table santa.sessions    enable row level security;
alter table santa.assignments enable row level security;
alter table santa.photos      enable row level security;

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
  perform pg_advisory_xact_lock(7355608);
  if exists (select 1 from santa.assignments) and not p_force then return santa.err('already_drawn'); end if;
  select array_agg(id order by random()) into v_ids from santa.players where not is_guest;
  n := coalesce(array_length(v_ids, 1), 0);
  if n < 2 then return santa.err('need_two'); end if;
  delete from santa.assignments where true;   -- "where true": Supabase's API rejects DELETE without a WHERE
  for i in 1..n loop
    insert into santa.assignments (giver_id, receiver_id) values (v_ids[i], v_ids[(i % n) + 1]);
  end loop;
  update santa.settings set drawn_at = now() where id = 1;
  return jsonb_build_object('ok', true, 'count', n);
end $$;

-- Admin: redo ONE person's draw (e.g. husband and wife drew each other). That person swaps Santees with someone
-- else who has not unwrapped yet. The swap never gives anyone themselves and never makes two people each other's Santa.
create or replace function santa.admin_redraw_one(p_name text) returns jsonb
language plpgsql set search_path = '' as $$
declare v_x uuid; a santa.assignments%rowtype; b santa.assignments%rowtype; v_y uuid;
begin
  perform pg_advisory_xact_lock(7355608);
  select id into v_x from santa.players where lower(name) = lower(p_name) and not is_guest;
  if v_x is null then return santa.err('unknown_name'); end if;
  select * into a from santa.assignments where giver_id = v_x;
  if not found then return santa.err('not_drawn'); end if;
  if a.revealed_at is not null then return santa.err('already_revealed'); end if;
  if a.hints_at is not null then return santa.err('already_seen'); end if;
  select y.giver_id into v_y
  from santa.assignments y
  where y.giver_id <> v_x
    and y.revealed_at is null
    and y.hints_at is null                   -- they must not have seen their clues either
    and y.receiver_id <> v_x                 -- I would draw myself
    and a.receiver_id <> y.giver_id          -- they would draw themselves
    and not exists (select 1 from santa.assignments c where c.giver_id = y.receiver_id and c.receiver_id = v_x)          -- my new Santee would draw me back
    and not exists (select 1 from santa.assignments c where c.giver_id = a.receiver_id and c.receiver_id = y.giver_id)   -- their new Santee would draw them back
  order by random() limit 1;
  if v_y is null then return santa.err('no_partner'); end if;
  select * into b from santa.assignments where giver_id = v_y;
  delete from santa.assignments where giver_id in (v_x, v_y);
  insert into santa.assignments (giver_id, receiver_id) values (v_x, b.receiver_id);
  insert into santa.assignments (giver_id, receiver_id) values (v_y, a.receiver_id);
  return jsonb_build_object('ok', true);
end $$;

create or replace function santa.admin_overview() returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object(
    'ok', true,
    'drawn_at', (select drawn_at from santa.settings where id = 1),
    'party', (select party from santa.settings where id = 1),
    'wall_names', (select wall_names from santa.settings where id = 1),
    'photo_count', (select count(*) from santa.photos),
    'members', coalesce((
      select jsonb_agg(jsonb_build_object(
               'name', p.name,
               'joined', p.pin_hash is not null,
               'locked', coalesce(p.pin_locked_until > now(), false),
               'wishes', to_jsonb(p.wishes),
               'wishes_at', p.wishes_updated_at,
               'clue1', p.clue1, 'clue2', p.clue2,
               'gambled', a.gambled_at is not null,
               'hinted', a.hints_at is not null,
               'host', p.is_host,
               'has_pass', p.pass_img is not null,
               'pass_at', p.pass_at,
               'revealed', a.revealed_at is not null)
             order by p.sort, p.name)
      from santa.players p left join santa.assignments a on a.giver_id = p.id
      where not p.is_guest), '[]'::jsonb),
    'guests', coalesce((
      select jsonb_agg(jsonb_build_object('name', p.name, 'joined_at', p.joined_at,
                                          'has_pass', p.pass_img is not null, 'pass_at', p.pass_at) order by p.joined_at)
      from santa.players p where p.is_guest), '[]'::jsonb))
$$;

-- Venue pass images must be a PNG/JPEG/WEBP data URL and stay small (the admin page shrinks them before upload).
create or replace function santa.valid_pass(p text) returns boolean
language sql immutable set search_path = '' as $$
  select p is not null and length(p) <= 450000
     and p ~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$'
$$;

-- Memory Wall photos: a JPEG/PNG/WEBP data URL, shrunk on the phone before upload (max ~400 KB)
create or replace function santa.valid_photo(p text) returns boolean
language sql immutable set search_path = '' as $$
  select p is not null and length(p) <= 420000
     and p ~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$'
$$;

-- The wall as everyone sees it: newest first, a page at a time. Names only when the organiser reveals them.
create or replace function santa.wall_page(p_viewer uuid, p_before timestamptz, p_limit int, p_admin boolean) returns jsonb
language sql stable set search_path = '' as $$
  select jsonb_build_object('ok', true,
    'names', (select wall_names from santa.settings where id = 1),
    'total', (select count(*) from santa.photos),
    'photos', coalesce((select jsonb_agg(x order by x->>'at' desc) from (
        select jsonb_build_object(
          'id', ph.id, 'img', ph.img, 'caption', ph.caption, 'at', ph.created_at,
          'mine', p_viewer is not null and ph.player_id = p_viewer,
          'by', case when p_admin or (select wall_names from santa.settings where id = 1) then pl.name end) as x
        from santa.photos ph join santa.players pl on pl.id = ph.player_id
        where p_before is null or ph.created_at < p_before
        order by ph.created_at desc
        limit greatest(1, least(coalesce(p_limit, 12), 24))) q), '[]'::jsonb))
$$;

-- Gamble: find someone to swap Santees with. They must not have seen hints or unwrapped yet, and after the swap
-- neither of you may end up with yourself. Swaps that would make two people each other's Santa are tried last.
create or replace function santa.pick_partner(p_giver uuid) returns uuid
language sql set search_path = '' as $$
  select b.giver_id
  from santa.assignments a
  join santa.assignments b on b.giver_id <> a.giver_id
  where a.giver_id = p_giver
    and b.hints_at is null and b.revealed_at is null
    and b.receiver_id <> a.giver_id
    and a.receiver_id <> b.giver_id
  order by (exists (select 1 from santa.assignments c
                    where (c.giver_id = b.receiver_id and c.receiver_id = a.giver_id)
                       or (c.giver_id = a.receiver_id and c.receiver_id = b.giver_id))),
           random()
  limit 1
$$;

-- One-time clue loader. Only runs from the Supabase SQL editor; the web cannot call it.
create or replace function santa.set_clues(p_clues jsonb) returns text
language plpgsql set search_path = '' as $$
declare e jsonb; n int := 0; v_total int := 0; v_miss text[] := '{}'; v_c1 text; v_c2 text;
begin
  if jsonb_typeof(p_clues) is distinct from 'array' then raise exception 'Clues must be a list.'; end if;
  for e in select * from jsonb_array_elements(p_clues) loop
    v_total := v_total + 1;
    v_c1 := santa.clean_name(e ->> 'clue1'); v_c2 := santa.clean_name(e ->> 'clue2');
    if length(coalesce(v_c1, '')) > 200 or length(coalesce(v_c2, '')) > 200 then raise exception 'A clue is longer than 200 characters.'; end if;
    update santa.players set clue1 = v_c1, clue2 = v_c2
     where lower(name) = lower(santa.clean_name(e ->> 'name')) and not is_guest;
    if found then n := n + 1; else v_miss := v_miss || coalesce(e ->> 'name', '?'); end if;
  end loop;
  return format('Clues saved for %s of %s people.', n, v_total)
      || case when array_length(v_miss, 1) > 0 then ' Names not found: ' || array_to_string(v_miss, ', ') || '.' else '' end;
end $$;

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
    'hinted',   exists (select 1 from santa.assignments a where a.giver_id = v_id and a.hints_at is not null and a.revealed_at is null),
    'has_pass', p.pass_img is not null,
    'host',     p.is_host,
    'party',    (select party from santa.settings where id = 1),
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

-- Step 1 after a game: clues about my Santee (never the name). A win (p_won) earns one gamble; 3 fails do not.
-- The server cannot see the game, so p_won is the phone's word. The worst a cheat gains is one gamble.
create or replace function public.ss_hint(p_token text, p_won boolean) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); a santa.assignments%rowtype; r santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if (select is_guest from santa.players where id = v_id) then return santa.err('guest'); end if;
  perform pg_advisory_xact_lock(7355608);
  select * into a from santa.assignments where giver_id = v_id;
  if not found then return santa.err('not_drawn'); end if;
  if a.revealed_at is not null then return santa.err('already_revealed'); end if;
  -- the FIRST game result after the draw decides the gamble, so closing the page during the countdown and replaying does not earn one
  update santa.assignments
     set can_gamble = case when hints_at is null then coalesce(p_won, false) else can_gamble end,
         hints_at   = coalesce(hints_at, now())
   where giver_id = v_id returning * into a;
  select * into r from santa.players where id = a.receiver_id;
  return jsonb_build_object('ok', true, 'clue1', r.clue1, 'clue2', r.clue2,
    'can_gamble', a.can_gamble and a.gambled_at is null,
    'swap_possible', santa.pick_partner(v_id) is not null);
end $$;

-- Step 2 (optional): gamble. Swaps my Santee with a random person who has not seen hints yet, and unwraps it. Final.
create or replace function public.ss_gamble(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); a santa.assignments%rowtype; b santa.assignments%rowtype;
        v_b uuid; r santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if (select is_guest from santa.players where id = v_id) then return santa.err('guest'); end if;
  perform pg_advisory_xact_lock(7355608);
  select * into a from santa.assignments where giver_id = v_id;
  if not found then return santa.err('not_drawn'); end if;
  if a.revealed_at is not null then return santa.err('already_revealed'); end if;
  if a.hints_at is null or not a.can_gamble or a.gambled_at is not null then return santa.err('no_gamble'); end if;
  v_b := santa.pick_partner(v_id);
  if v_b is null then return santa.err('no_partner'); end if;
  select * into b from santa.assignments where giver_id = v_b;
  -- delete and re-insert, so the "one giver per receiver" rule is never broken half-way through the swap
  delete from santa.assignments where giver_id in (v_id, v_b);
  insert into santa.assignments (giver_id, receiver_id, revealed_at, hints_at, can_gamble, gambled_at)
  values (v_id, b.receiver_id, now(), a.hints_at, a.can_gamble, now());
  insert into santa.assignments (giver_id, receiver_id) values (v_b, a.receiver_id);
  select * into r from santa.players where id = b.receiver_id;
  return jsonb_build_object('ok', true, 'santee', r.name, 'wishes', to_jsonb(r.wishes), 'gambled', true);
end $$;

-- Step 3: unwrap. Who do I buy for, and what do they want? Also used by the "My Secret Santee" page.
create or replace function public.ss_reveal(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); a santa.assignments%rowtype; r santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if (select is_guest from santa.players where id = v_id) then return santa.err('guest'); end if;
  perform pg_advisory_xact_lock(7355608);
  select * into a from santa.assignments where giver_id = v_id;
  if not found then return santa.err('not_drawn'); end if;
  update santa.assignments set revealed_at = coalesce(revealed_at, now()) where giver_id = v_id;
  select * into r from santa.players where id = a.receiver_id;
  return jsonb_build_object('ok', true, 'santee', r.name, 'wishes', to_jsonb(r.wishes), 'gambled', a.gambled_at is not null);
end $$;

-- My venue pass: the QR image the organiser uploaded for me (only ever my own)
create or replace function public.ss_my_pass(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); p santa.players%rowtype;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  select * into p from santa.players where id = v_id;
  if p.pass_img is null then return santa.err('no_pass'); end if;
  return jsonb_build_object('ok', true, 'name', p.name, 'image', p.pass_img, 'at', p.pass_at);
end $$;

-- Memory Wall: post a photo (members and guests). Up to 10 photos each, 60 on the wall in total.
create or replace function public.ss_post_photo(p_token text, p_img text, p_caption text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); v_cap text := santa.clean_name(p_caption);
begin
  if v_id is null then return santa.err('bad_token'); end if;
  if not santa.valid_photo(p_img) then return santa.err('bad_image'); end if;
  if length(coalesce(v_cap, '')) > 140 then return santa.err('too_long'); end if;
  perform pg_advisory_xact_lock(7355609);
  if (select count(*) from santa.photos where player_id = v_id) >= 10 then return santa.err('too_many_mine'); end if;
  if (select count(*) from santa.photos) >= 60 then return santa.err('wall_full'); end if;
  insert into santa.photos (player_id, img, caption) values (v_id, p_img, v_cap);
  return jsonb_build_object('ok', true);
end $$;

-- Memory Wall: see the photos (signed-in people only)
create or replace function public.ss_wall(p_token text, p_before timestamptz default null) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token);
begin
  if v_id is null then return santa.err('bad_token'); end if;
  return santa.wall_page(v_id, p_before, 12, false);
end $$;

-- Memory Wall: remove one of my own photos
create or replace function public.ss_delete_photo(p_token text, p_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id uuid := santa.player_from_token(p_token); n int;
begin
  if v_id is null then return santa.err('bad_token'); end if;
  delete from santa.photos where id = p_id and player_id = v_id;
  get diagnostics n = row_count;
  if n = 0 then return santa.err('not_yours'); end if;
  return jsonb_build_object('ok', true);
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
        select jsonb_agg(jsonb_build_object('giver', g.name, 'receiver', r.name, 'revealed', a.revealed_at is not null,
                                            'gambled', a.gambled_at is not null, 'hinted', a.hints_at is not null)
                         order by g.sort, g.name)
        from santa.assignments a
        join santa.players g on g.id = a.giver_id
        join santa.players r on r.id = a.receiver_id), '[]'::jsonb));

    when 'draw' then
      return santa.admin_draw(coalesce((p_arg ->> 'force')::boolean, false));

    when 'redraw_player' then
      return santa.admin_redraw_one(v_name);

    when 'undraw' then
      perform pg_advisory_xact_lock(7355608);
      delete from santa.assignments where true;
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

    when 'set_clue' then
      if length(coalesce(p_arg ->> 'clue1', '')) > 200 or length(coalesce(p_arg ->> 'clue2', '')) > 200 then return santa.err('too_long'); end if;
      update santa.players set clue1 = santa.clean_name(p_arg ->> 'clue1'), clue2 = santa.clean_name(p_arg ->> 'clue2')
       where lower(name) = lower(v_name) and not is_guest;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    -- venue passes (members and guests alike; names are unique across both)
    when 'set_pass' then
      if not santa.valid_pass(p_arg ->> 'image') then return santa.err('bad_image'); end if;
      update santa.players set pass_img = p_arg ->> 'image', pass_at = now() where lower(name) = lower(v_name);
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    when 'remove_pass' then
      update santa.players set pass_img = null, pass_at = null where lower(name) = lower(v_name);
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    when 'get_pass' then
      return coalesce((select jsonb_build_object('ok', true, 'name', name, 'image', pass_img, 'at', pass_at)
                         from santa.players where lower(name) = lower(v_name) and pass_img is not null),
                      santa.err('no_pass'));

    when 'set_host' then
      update santa.players set is_host = (p_arg ->> 'host') = 'true' where lower(name) = lower(v_name) and not is_guest;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_name'); end if;
      return jsonb_build_object('ok', true);

    -- party details, shown to signed-in people on their invitation page
    when 'set_party' then
      if length(coalesce(p_arg ->> 'venue', '')) > 80 or length(coalesce(p_arg ->> 'address', '')) > 200
         or length(coalesce(p_arg ->> 'when', '')) > 80 or length(coalesce(p_arg ->> 'note', '')) > 300 then
        return santa.err('too_long');
      end if;
      update santa.settings set party = jsonb_strip_nulls(jsonb_build_object(
          'venue',   santa.clean_name(p_arg ->> 'venue'),
          'address', santa.clean_name(p_arg ->> 'address'),
          'when',    santa.clean_name(p_arg ->> 'when'),
          'note',    santa.clean_name(p_arg ->> 'note')))
       where id = 1;
      return jsonb_build_object('ok', true, 'party', (select party from santa.settings where id = 1));

    -- Memory Wall moderation
    when 'wall' then
      return santa.wall_page(null, nullif(p_arg ->> 'before', '')::timestamptz, 24, true);

    when 'delete_photo' then
      delete from santa.photos where id = nullif(p_arg ->> 'id', '')::uuid;
      get diagnostics n = row_count;
      if n = 0 then return santa.err('unknown_photo'); end if;
      return jsonb_build_object('ok', true);

    when 'set_wall_names' then
      update santa.settings set wall_names = (p_arg ->> 'show') = 'true' where id = 1;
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
revoke execute on function public.ss_hint(text, boolean)                from public;
revoke execute on function public.ss_gamble(text)                        from public;
revoke execute on function public.ss_my_pass(text)                       from public;
revoke execute on function public.ss_post_photo(text, text, text)        from public;
revoke execute on function public.ss_wall(text, timestamptz)             from public;
revoke execute on function public.ss_delete_photo(text, uuid)            from public;

grant execute on function public.ss_names(text)                   to anon, authenticated;
grant execute on function public.ss_claim(text, text, text)       to anon, authenticated;
grant execute on function public.ss_join_guest(text, text)        to anon, authenticated;
grant execute on function public.ss_me(text)                      to anon, authenticated;
grant execute on function public.ss_save_wishes(text, jsonb)      to anon, authenticated;
grant execute on function public.ss_reveal(text)                  to anon, authenticated;
grant execute on function public.ss_logout(text)                  to anon, authenticated;
grant execute on function public.ss_admin(text, text, jsonb)      to anon, authenticated;
grant execute on function public.ss_hint(text, boolean)                 to anon, authenticated;
grant execute on function public.ss_gamble(text)                         to anon, authenticated;
grant execute on function public.ss_my_pass(text)                        to anon, authenticated;
grant execute on function public.ss_post_photo(text, text, text)         to anon, authenticated;
grant execute on function public.ss_wall(text, timestamptz)              to anon, authenticated;
grant execute on function public.ss_delete_photo(text, uuid)             to anon, authenticated;
