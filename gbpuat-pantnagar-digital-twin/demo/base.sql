-- What Supabase gives every project, made small enough for a test. Only what the files in supabase/migrations touch is here.
-- Where this may differ from the real service is written down in README.md, next to this file.

-- The three roles of the web API. service_role is the server's own key and passes over row level security.
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;

-- Supabase opens everything new in `public` to all three. A migration that forgets `revoke` is therefore open, and must be so here too.
grant usage on schema public to anon, authenticated, service_role;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;

-- Accounts. The web API puts the signed token into the setting `request.jwt.claims`; the tests do the same.
create schema auth;
grant usage on schema auth to anon, authenticated, service_role;
create table auth.users (
  id uuid primary key default gen_random_uuid(), email text, phone text, encrypted_password text, email_confirmed_at timestamptz,
  raw_app_meta_data jsonb not null default '{}', raw_user_meta_data jsonb not null default '{}', created_at timestamptz not null default now());
create table auth.identities (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users (id) on delete cascade,
  provider text not null, provider_id text not null, identity_data jsonb not null default '{}', unique (provider, provider_id));
create function auth.jwt() returns jsonb language sql stable as $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
create function auth.uid() returns uuid language sql stable as $$ select (auth.jwt() ->> 'sub')::uuid $$;
create function auth.role() returns text language sql stable as $$ select auth.jwt() ->> 'role' $$;
create function auth.email() returns text language sql stable as $$ select auth.jwt() ->> 'email' $$;

-- Files. The storage service turns each upload, list, download and delete into a query on storage.objects as the person who asks.
create schema storage;
grant usage on schema storage to anon, authenticated, service_role;
create table storage.buckets (id text primary key, name text not null unique, public boolean not null default false, file_size_limit bigint, allowed_mime_types text[], created_at timestamptz not null default now());
create table storage.objects (
  id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets (id), name text, owner uuid, owner_id text, metadata jsonb,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(), unique (bucket_id, name));
alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
grant all on storage.buckets, storage.objects to anon, authenticated, service_role;
create function storage.foldername(name text) returns text[] language sql immutable as $$ select (string_to_array(name, '/'))[1 : cardinality(string_to_array(name, '/')) - 1] $$;
create function storage.filename(name text) returns text language sql immutable as $$ select (string_to_array(name, '/'))[cardinality(string_to_array(name, '/'))] $$;
create function storage.extension(name text) returns text language sql immutable as $$ select reverse(split_part(reverse(storage.filename(name)), '.', 1)) $$;

-- Live updates and calls to a web address: nothing leaves the computer. What would have been sent is kept, so that a test can look at it.
create schema realtime;
create table realtime.sent (id bigint generated always as identity primary key, payload jsonb, event text, topic text, private boolean);
create function realtime.send(payload jsonb, event text, topic text, private boolean default true) returns void language sql as $$
  insert into realtime.sent (payload, event, topic, private) values (payload, event, topic, private) $$;
create schema net;
create table net.sent (id bigint generated always as identity primary key, url text, body jsonb, headers jsonb);
create function net.http_post(url text, body jsonb default '{}', params jsonb default '{}', headers jsonb default '{}', timeout_milliseconds integer default 5000) returns bigint language sql as $$
  insert into net.sent (url, body, headers) values (url, body, headers) returning id $$;

-- Pantnagar Campus: people, a shared market, private messages about an offer, and reports.
-- Access rules live here, not in the app: the app's key is public.

create schema if not exists private;
revoke all on schema private from anon, authenticated;

-- People -------------------------------------------------------------------------------------------------------
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  name text not null default '' check (char_length(name) <= 60),
  email text not null default '',
  university_email boolean not null default false,
  college text not null default '' check (char_length(college) <= 80),
  year text not null default '' check (char_length(year) <= 20),
  ready boolean not null default false,       -- has filled in name, college and year
  installed boolean not null default false,   -- has opened the installed app
  blocked boolean not null default false,     -- set by hand to stop someone from posting
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now()
);
comment on table public.profiles is 'One row per person who signed in. Each person can read and change only their own row.';
alter table public.profiles enable row level security;
create policy "read own profile" on public.profiles for select to authenticated using (id = (select auth.uid()));
create policy "change own profile" on public.profiles for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (name, college, year, ready, installed, last_seen) on public.profiles to authenticated;

create function private.add_profile() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, name, email, university_email)
  values (new.id, left(coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', ''), 60), coalesce(new.email, ''),
    new.email_confirmed_at is not null and lower(coalesce(new.email, '')) ~ '@(gbpuat\.ac\.in|gbpuat-tech\.ac\.in)$')
  on conflict (id) do update set email = excluded.email, university_email = excluded.university_email;
  return new;
end $$;
create trigger add_profile after insert or update of email, email_confirmed_at on auth.users for each row execute function private.add_profile();

create function private.may_post() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.ready and not p.blocked and p.name <> '')
$$;

-- Market -------------------------------------------------------------------------------------------------------
create table public.offers (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  by_name text not null default '',
  kind text not null check (kind in ('skill', 'product', 'service')),
  title text not null check (char_length(btrim(title)) between 2 and 80),
  note text not null default '' check (char_length(note) <= 400),
  place text not null default '' check (char_length(place) <= 60),
  price numeric check (price between 0 and 1000000),
  unit text not null default 'all' check (unit in ('all', 'hour', 'each', 'gram', 'day')),
  photo text not null default '' check (photo = '' or photo ~ '^[0-9a-f-]{36}/[0-9a-z-]{1,60}\.jpg$'),
  open boolean not null default true,
  hidden boolean not null default false,      -- by three reports, or by hand
  created_at timestamptz not null default now()
);
create index offers_new on public.offers (created_at desc) where not hidden;
create index offers_owner on public.offers (owner);
alter table public.offers enable row level security;
create policy "read offers" on public.offers for select to authenticated using (not hidden or owner = (select auth.uid()));
create policy "add own offer" on public.offers for insert to authenticated with check (owner = (select auth.uid()) and private.may_post());
create policy "change own offer" on public.offers for update to authenticated using (owner = (select auth.uid())) with check (owner = (select auth.uid()) and private.may_post());
create policy "delete own offer" on public.offers for delete to authenticated using (owner = (select auth.uid()));
revoke all on public.offers from anon, authenticated;
grant select, delete on public.offers to authenticated;
grant insert (kind, title, note, place, price, unit, photo, open) on public.offers to authenticated;
grant update (kind, title, note, place, price, unit, photo, open) on public.offers to authenticated;

create function private.check_offer() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  select name into new.by_name from public.profiles where id = new.owner;
  if new.title || ' ' || new.note || ' ' || new.place ~ '(^|[^0-9])[6-9]([ -]?[0-9]){9}([^0-9]|$)' then raise exception 'phone number in offer' using errcode = 'P0001'; end if;
  if new.photo <> '' and split_part(new.photo, '/', 1) <> new.owner::text then raise exception 'not your photo' using errcode = 'P0001'; end if;
  if tg_op = 'INSERT' and (select count(*) from public.offers where owner = new.owner and created_at > now() - interval '1 day') >= 15 then raise exception 'too many offers today' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger check_offer before insert or update of title, note, place, photo on public.offers for each row execute function private.check_offer();

-- Messages: one conversation for each offer and each person who asks about it ----------------------------------
create table public.messages (
  id bigint generated always as identity primary key,
  offer uuid not null references public.offers (id) on delete cascade,
  buyer uuid not null references public.profiles (id) on delete cascade,
  seller uuid not null references public.profiles (id) on delete cascade,
  sender uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  buyer_name text not null default '',
  body text not null check (char_length(btrim(body)) between 1 and 500),
  read boolean not null default false,
  created_at timestamptz not null default now()
);
create index messages_buyer on public.messages (buyer, id desc);
create index messages_seller on public.messages (seller, id desc);
create index messages_talk on public.messages (offer, buyer, id);
create index messages_sender on public.messages (sender, created_at desc);
alter table public.messages enable row level security;
create policy "read own messages" on public.messages for select to authenticated using ((select auth.uid()) in (buyer, seller));
create policy "write a message" on public.messages for insert to authenticated with check (sender = (select auth.uid()) and (select auth.uid()) in (buyer, seller) and private.may_post());
create policy "mark as read" on public.messages for update to authenticated using ((select auth.uid()) in (buyer, seller) and sender <> (select auth.uid())) with check ((select auth.uid()) in (buyer, seller));
revoke all on public.messages from anon, authenticated;
grant select on public.messages to authenticated;
grant insert (offer, buyer, body) on public.messages to authenticated;
grant update (read) on public.messages to authenticated;

create function private.check_message() returns trigger language plpgsql security definer set search_path = '' as $$
declare o public.offers;
begin
  select * into o from public.offers where id = new.offer;
  if o.id is null then raise exception 'offer is gone' using errcode = 'P0001'; end if;
  new.seller := o.owner;
  if new.buyer = o.owner then raise exception 'this is your own offer' using errcode = 'P0001'; end if;
  -- The seller can only answer; only the buyer can begin, and only about an offer that can be seen.
  if new.sender = o.owner then
    if not exists (select 1 from public.messages m where m.offer = new.offer and m.buyer = new.buyer) then raise exception 'nobody asked' using errcode = 'P0001'; end if;
  elsif new.sender = new.buyer then
    if o.hidden then raise exception 'offer is gone' using errcode = 'P0001'; end if;
  else raise exception 'not your conversation' using errcode = 'P0001'; end if;
  if (select count(*) from public.messages m where m.sender = new.sender and m.created_at > now() - interval '1 hour') >= 60 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  select name into new.buyer_name from public.profiles where id = new.buyer;
  new.read := false;
  return new;
end $$;
create trigger check_message before insert on public.messages for each row execute function private.check_message();

-- Reports: three different people hide an offer until someone looks at it -------------------------------------
create table public.reports (
  offer uuid not null references public.offers (id) on delete cascade,
  reporter uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  reason text not null default '' check (char_length(reason) <= 200),
  created_at timestamptz not null default now(),
  primary key (offer, reporter)
);
create index reports_reporter on public.reports (reporter);
alter table public.reports enable row level security;
create policy "report an offer" on public.reports for insert to authenticated with check (reporter = (select auth.uid()) and private.may_post());
revoke all on public.reports from anon, authenticated;
grant insert (offer, reason) on public.reports to authenticated;
create function private.after_report() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.reports where offer = new.offer) >= 3 then update public.offers set hidden = true where id = new.offer; end if;
  return null;
end $$;
create trigger after_report after insert on public.reports for each row execute function private.after_report();

-- A person can delete their account and everything in it --------------------------------------------------------
create function public.delete_me() returns void language sql security definer set search_path = '' as $$
  delete from auth.users where id = (select auth.uid());
$$;
revoke all on function public.delete_me() from public, anon;
grant execute on function public.delete_me() to authenticated;

grant usage on schema private to authenticated;
revoke all on all functions in schema private from public, anon, authenticated;
grant execute on function private.may_post() to authenticated;

-- Photos of offers ----------------------------------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('offers', 'offers', true, 400000, array['image/jpeg']);
create policy "add own photo" on storage.objects for insert to authenticated with check (bucket_id = 'offers' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_post());
create policy "see own photos" on storage.objects for select to authenticated using (bucket_id = 'offers' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "delete own photo" on storage.objects for delete to authenticated using (bucket_id = 'offers' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Notifications: about a new message, to the other person; and notices, written by an admin, to everybody.
-- A trigger hands the row's id to the "push" Edge Function, which asks the database what to send and to whom.


-- The signing key is made by the function on first use and never leaves the server. The hook proves that a request comes from here.
create table private.push_config (one boolean primary key default true check (one), hook uuid not null default gen_random_uuid(), public_key text, private_key jsonb);
insert into private.push_config default values;

alter table public.profiles add column admin boolean not null default false;  -- set by hand; may send notices to everybody
create function private.is_admin() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.admin and not p.blocked)
$$;

-- One row for each phone that said yes. Only real push services are allowed as an address.
create table public.push_subs (
  endpoint text primary key check (char_length(endpoint) < 1000 and endpoint ~ '^https://(fcm\.googleapis\.com|[a-z0-9.-]+\.push\.apple\.com|[a-z0-9.-]+\.push\.services\.mozilla\.com|[a-z0-9.-]+\.notify\.windows\.com)/'),
  person uuid not null references public.profiles (id) on delete cascade,
  p256dh text not null check (p256dh ~ '^[A-Za-z0-9_-]{87}$'),
  auth text not null check (auth ~ '^[A-Za-z0-9_-]{22}$'),
  created_at timestamptz not null default now()
);
create index push_subs_person on public.push_subs (person, created_at);
alter table public.push_subs enable row level security;   -- no policies: reached only through the functions below
revoke all on public.push_subs from anon, authenticated;

-- A phone belongs to whoever is signed in on it now. Six phones for one person at most.
create function public.push_on(e text, k text, a text) returns void language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then raise exception 'sign in'; end if;
  delete from public.push_subs where endpoint = e;
  insert into public.push_subs (endpoint, person, p256dh, auth) values (e, (select auth.uid()), k, a);
  delete from public.push_subs where endpoint in (select endpoint from public.push_subs where person = (select auth.uid()) order by created_at desc offset 6);
end $$;
create function public.push_off(e text) returns void language sql security definer set search_path = '' as $$
  delete from public.push_subs where endpoint = e and person = (select auth.uid());
$$;
revoke all on function public.push_on(text, text, text), public.push_off(text) from public, anon;
grant execute on function public.push_on(text, text, text), public.push_off(text) to authenticated;

create table public.notices (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(btrim(title)) between 3 and 60),
  body text not null default '' check (char_length(body) <= 240),
  by uuid default auth.uid() references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);
create index notices_new on public.notices (created_at desc);
create index notices_by on public.notices (by);
alter table public.notices enable row level security;
create policy "read notices" on public.notices for select to authenticated using (true);
create policy "admins write notices" on public.notices for insert to authenticated with check (private.is_admin());
create policy "admins delete notices" on public.notices for delete to authenticated using (private.is_admin());
revoke all on public.notices from anon, authenticated;
grant select (id, title, body, created_at), delete on public.notices to authenticated;
grant insert (title, body) on public.notices to authenticated;

-- Hands work to the Edge Function. A failure here must never stop a message from being saved.
create function private.push_out(what text, row_id text, page int) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform net.http_post(url := 'https://demo.invalid/functions/v1/push', body := jsonb_build_object('what', what, 'id', row_id, 'page', page),
    headers := jsonb_build_object('Content-Type', 'application/json', 'x-hook', (select hook from private.push_config)), timeout_milliseconds := 20000);
exception when others then raise warning 'push: %', sqlerrm;
end $$;
create function private.push_message() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if exists (select 1 from public.push_subs where person = case when new.sender = new.buyer then new.seller else new.buyer end) then perform private.push_out('message', new.id::text, 0); end if;
  return null;
end $$;
create trigger push_message after insert on public.messages for each row execute function private.push_message();
create function private.push_notice() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.notices where created_at > now() - interval '1 day') > 3 then raise exception 'too many notices today' using errcode = 'P0001'; end if;
  for n in 0 .. ((select count(*) from public.push_subs) - 1) / 200 loop perform private.push_out('notice', new.id::text, n::int); end loop;
  return null;
end $$;
create trigger push_notice after insert on public.notices for each row execute function private.push_notice();

-- For the Edge Function only.
create function public.push_config() returns jsonb language sql security definer set search_path = '' as $$
  select jsonb_build_object('hook', hook, 'public', public_key, 'private', private_key) from private.push_config
$$;
create function public.push_set_key(pub text, priv jsonb) returns text language sql security definer set search_path = '' as $$
  update private.push_config set public_key = coalesce(public_key, pub), private_key = case when public_key is null then priv else private_key end where one returning public_key
$$;
-- What to show, where a tap leads, and the phones. The text of a message stays out of it: it would show on a locked screen.
create function public.push_job(what text, row_id text, page int) returns jsonb language sql stable security definer set search_path = '' as $$
  select case what
    when 'message' then (select jsonb_build_object('title', 'Message from ' || coalesce(nullif(p.name, ''), 'someone'), 'body', 'About: ' || o.title, 'url', '#chats/' || m.offer || '.' || m.buyer, 'tag', m.offer || '.' || m.buyer,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = case when m.sender = m.buyer then m.seller else m.buyer end))
      from public.messages m join public.offers o on o.id = m.offer join public.profiles p on p.id = m.sender where m.id::text = row_id)
    when 'notice' then (select jsonb_build_object('title', n.title, 'body', n.body, 'url', '#news', 'tag', n.id,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', x.endpoint, 'k', x.p256dh, 'a', x.auth)), '[]') from (select * from public.push_subs order by endpoint limit 200 offset page * 200) x))
      from public.notices n where n.id::text = row_id)
  end
$$;
create function public.push_gone(list text[]) returns void language sql security definer set search_path = '' as $$ delete from public.push_subs where endpoint = any (list) $$;
revoke all on function public.push_config(), public.push_set_key(text, jsonb), public.push_job(text, text, int), public.push_gone(text[]) from public, anon, authenticated;
grant execute on function public.push_config(), public.push_set_key(text, jsonb), public.push_job(text, text, int), public.push_gone(text[]) to service_role;
revoke all on function private.push_out(text, text, int), private.push_message(), private.push_notice(), private.is_admin() from public, anon, authenticated;
grant execute on function private.is_admin() to authenticated;

-- People may register with an email address and a password, without a confirmation email.
-- Such an address is only claimed, not proven, so it never earns the university mark. A Google account does.
create or replace function private.add_profile() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, name, email, university_email)
  values (new.id, left(coalesce(new.raw_user_meta_data ->> 'full_name', new.raw_user_meta_data ->> 'name', ''), 60), coalesce(new.email, ''),
    new.email_confirmed_at is not null and coalesce(new.raw_app_meta_data ->> 'provider', '') = 'google'
      and lower(coalesce(new.email, '')) ~ '@(gbpuat\.ac\.in|gbpuat-tech\.ac\.in)$')
  on conflict (id) do update set email = excluded.email, university_email = excluded.university_email;
  return new;
end $$;

-- Posting, messaging and reporting need a complete registration, checked here and not only in the app.
create or replace function private.may_post() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.ready and not p.blocked
    and char_length(btrim(p.name)) >= 3 and p.college <> '' and p.year <> '')
$$;

-- Who a person is (student, alumni, teacher, retired teacher, staff), and shared groups that follow from it.
-- What a person says about themselves is a claim. Groups for teachers, retired teachers and staff therefore open only after
-- somebody confirmed the person; every other group is open to anyone whose answers match it.

alter table public.profiles
  add column role text not null default '' check (role in ('', 'student', 'alumni', 'teacher', 'retired', 'staff', 'driver')),
  add column degree text not null default '' check (char_length(degree) <= 40),
  add column department text not null default '' check (char_length(department) <= 80),
  add column lab text not null default '' check (char_length(lab) <= 80),
  add column work text not null default '' check (char_length(work) <= 80),
  add column from_year int check (from_year between 1950 and 2100),
  add column to_year int check (to_year between 1950 and 2100),
  add column listed boolean not null default false,     -- has seen that their name and studies are shown to their groups, and said yes
  add column confirmed boolean not null default false;  -- set only by private rules below
grant update (role, degree, department, lab, work, from_year, to_year, listed) on public.profiles to authenticated;

-- A new name or a new role has to be confirmed again.
create function private.recheck() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if new.role <> old.role or new.name <> old.name or new.college <> old.college then new.confirmed := false; end if;
  return new;
end $$;
create trigger recheck before update of role, name, college on public.profiles for each row execute function private.recheck();

create table public.spaces (
  id uuid primary key default gen_random_uuid(),
  key text not null unique,
  kind text not null check (kind in ('campus', 'class', 'batch', 'department', 'college', 'alumni', 'teachers', 'retired', 'staff')),
  name text not null check (char_length(name) <= 160),
  created_at timestamptz not null default now()
);
create table public.space_members (
  space uuid not null references public.spaces (id) on delete cascade,
  person uuid not null references public.profiles (id) on delete cascade,
  primary key (space, person)
);
create index space_members_person on public.space_members (person);

create function private.in_space(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.space_members m where m.space = s and m.person = (select auth.uid()))
$$;
create function private.line(p public.profiles) returns text language sql immutable set search_path = '' as $$
  select case p.role
    when 'student' then concat_ws(', ', nullif(p.degree, ''), nullif(p.department, ''), p.year)
    when 'alumni' then concat_ws(', ', nullif(concat_ws(' ', nullif(p.degree, ''), p.to_year::text), ''), nullif(p.department, ''), nullif(p.work, ''))
    when 'teacher' then concat_ws(', ', coalesce(nullif(p.work, ''), 'Teacher'), nullif(p.department, ''))
    when 'retired' then concat_ws(', ', 'Retired teacher', nullif(p.department, ''))
    when 'staff' then concat_ws(', ', coalesce(nullif(p.work, ''), 'Staff'), nullif(p.department, ''))
    else '' end
$$;

-- Puts a person in the groups that follow from their answers, and takes them out of the others.
create function private.place() returns trigger language plpgsql security definer set search_path = '' as $$
declare want jsonb := '[]'; slug text := lower(regexp_replace(new.department, '[^[:alnum:]]+', '', 'g')); g jsonb; s uuid; keep uuid[] := '{}';
begin
  if new.ready and new.listed and not new.blocked and new.role not in ('', 'driver') then
    want := want || jsonb_build_object('k', 'campus', 't', 'campus', 'n', 'Everyone at Pantnagar');
    if slug <> '' and new.role <> 'staff' then want := want || jsonb_build_object('k', 'department:' || slug, 't', 'department', 'n', new.department); end if;
    if new.role = 'student' then
      want := want || jsonb_build_object('k', 'class:' || lower(new.college || ':' || new.degree || ':' || new.year || ':' || slug), 't', 'class', 'n', concat_ws(', ', nullif(new.degree, ''), nullif(new.department, ''), new.year));
      want := want || jsonb_build_object('k', 'college:' || lower(new.college), 't', 'college', 'n', 'College: ' || new.college);
    elsif new.role = 'alumni' then
      want := want || jsonb_build_object('k', 'alumni', 't', 'alumni', 'n', 'Pantnagar alumni');
      if new.to_year is not null then want := want || jsonb_build_object('k', 'batch:' || lower(new.college) || ':' || new.to_year, 't', 'batch', 'n', new.college || ', class of ' || new.to_year); end if;
    elsif new.role = 'teacher' then
      want := want || jsonb_build_object('k', 'college:' || lower(new.college), 't', 'college', 'n', 'College: ' || new.college);
      if new.confirmed then want := want || jsonb_build_object('k', 'teachers', 't', 'teachers', 'n', 'Teachers'); end if;
    elsif new.role = 'retired' and new.confirmed then
      want := want || jsonb_build_object('k', 'retired', 't', 'retired', 'n', 'Retired teachers');
    elsif new.role = 'staff' and new.confirmed then
      want := want || jsonb_build_object('k', 'staff', 't', 'staff', 'n', 'University staff');
    end if;
  end if;
  for g in select * from jsonb_array_elements(want) loop
    insert into public.spaces (key, kind, name) values (g ->> 'k', g ->> 't', g ->> 'n') on conflict (key) do nothing;
    select id into s from public.spaces where key = g ->> 'k';
    insert into public.space_members (space, person) values (s, new.id) on conflict do nothing;
    keep := keep || s;
  end loop;
  delete from public.space_members where person = new.id and space <> all (keep);
  return null;
end $$;
create trigger place after update of name, role, degree, department, college, year, to_year, ready, listed, confirmed, blocked on public.profiles for each row execute function private.place();

create table public.posts (
  id bigint generated always as identity primary key,
  space uuid not null references public.spaces (id) on delete cascade,
  author uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  by_name text not null default '',
  by_line text not null default '',
  by_ok boolean not null default false,
  body text not null check (char_length(btrim(body)) between 1 and 1000),
  hidden boolean not null default false,
  created_at timestamptz not null default now()
);
create index posts_space on public.posts (space, id desc);
create index posts_author on public.posts (author, created_at desc);
create function private.check_post() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  select p.name, private.line(p), p.confirmed into new.by_name, new.by_line, new.by_ok from public.profiles p where p.id = new.author;
  if (select count(*) from public.posts where author = new.author and created_at > now() - interval '1 hour') >= 60 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger check_post before insert on public.posts for each row execute function private.check_post();

create table public.post_reports (
  post bigint not null references public.posts (id) on delete cascade,
  reporter uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (post, reporter)
);
create index post_reports_reporter on public.post_reports (reporter);
create function private.after_post_report() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.post_reports where post = new.post) >= 3 then update public.posts set hidden = true where id = new.post; end if;
  return null;
end $$;
create trigger after_post_report after insert on public.post_reports for each row execute function private.after_post_report();

alter table public.spaces enable row level security;
alter table public.space_members enable row level security;  -- no policies: read only through the functions below
alter table public.posts enable row level security;
alter table public.post_reports enable row level security;
revoke all on public.spaces, public.space_members, public.posts, public.post_reports from anon, authenticated;
create policy "see own groups" on public.spaces for select to authenticated using (private.in_space(id));
create policy "read posts" on public.posts for select to authenticated using (private.in_space(space) and (not hidden or author = (select auth.uid())));
create policy "write posts" on public.posts for insert to authenticated with check (author = (select auth.uid()) and private.in_space(space) and private.may_post());
create policy "delete posts" on public.posts for delete to authenticated using (author = (select auth.uid()) or private.is_admin());
create policy "report posts" on public.post_reports for insert to authenticated with check (reporter = (select auth.uid()) and private.may_post() and exists (select 1 from public.posts p where p.id = post));
grant select on public.spaces to authenticated;
grant select, delete on public.posts to authenticated;
grant insert (space, body) on public.posts to authenticated;
grant insert (post) on public.post_reports to authenticated;

-- My groups with how many people are in them and the newest message.
create function public.my_spaces() returns table (id uuid, kind text, name text, people bigint, last_id bigint, last_by text, last_body text, last_at timestamptz) language sql stable security definer set search_path = '' as $$
  select s.id, s.kind, s.name, (select count(*) from public.space_members x where x.space = s.id), p.id, p.by_name, left(p.body, 120), p.created_at
  from public.space_members m join public.spaces s on s.id = m.space
  left join lateral (select * from public.posts q where q.space = s.id and not q.hidden order by q.id desc limit 1) p on true
  where m.person = (select auth.uid())
$$;
-- The people in one of my groups. Never an email address or a phone number.
create function public.space_people(s uuid) returns table (name text, line text, lab text, ok boolean) language sql stable security definer set search_path = '' as $$
  select p.name, private.line(p), p.lab, p.confirmed from public.space_members m join public.profiles p on p.id = m.person
  where m.space = s and private.in_space(s) order by p.confirmed desc, p.name limit 500
$$;
-- Confirming teachers, retired teachers and staff: an admin, or a confirmed teacher of the same college.
create function private.may_confirm(p public.profiles) returns boolean language sql stable security definer set search_path = '' as $$
  select p.id <> (select auth.uid()) and (private.is_admin() or exists (select 1 from public.profiles me where me.id = (select auth.uid()) and me.role = 'teacher' and me.confirmed and not me.blocked and me.college = p.college))
$$;
create function public.people_waiting() returns table (id uuid, name text, line text, college text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.college from public.profiles p where p.role in ('teacher', 'retired', 'staff') and p.listed and not p.confirmed and not p.blocked and private.may_confirm(p) order by p.created_at limit 200
$$;
create function public.confirm_person(who uuid) returns boolean language plpgsql security definer set search_path = '' as $$
declare p public.profiles;
begin
  select * into p from public.profiles where id = who;
  if p.id is null or p.role not in ('teacher', 'retired', 'staff') or not private.may_confirm(p) then raise exception 'not allowed' using errcode = '42501'; end if;
  update public.profiles set confirmed = true where id = who;
  return true;
end $$;
revoke all on function public.my_spaces(), public.space_people(uuid), public.people_waiting(), public.confirm_person(uuid) from public, anon;
grant execute on function public.my_spaces(), public.space_people(uuid), public.people_waiting(), public.confirm_person(uuid) to authenticated;
revoke all on function private.recheck(), private.place(), private.check_post(), private.after_post_report(), private.in_space(uuid), private.line(public.profiles), private.may_confirm(public.profiles) from public, anon, authenticated;
grant execute on function private.in_space(uuid) to authenticated;

-- Public or private accounts, a short profile, feedback, how many people are here, and a dashboard for admins.

alter table public.profiles
  add column seen_as text not null default '' check (seen_as in ('', 'public', 'private')),  -- '' = never asked: only their own groups see them, as before
  add column about text not null default '' check (char_length(about) <= 300),
  add column skills text not null default '' check (char_length(skills) <= 200),
  add column link text not null default '' check (char_length(link) <= 200 and (link = '' or link ~ '^https://[^[:space:]<>"]+$'));
grant update (seen_as, about, skills, link) on public.profiles to authenticated;

-- People in one of my groups: private people are left out, and a public person's page can be opened.
drop function public.space_people(uuid);
create function public.space_people(s uuid) returns table (id uuid, name text, line text, lab text, ok boolean) language sql stable security definer set search_path = '' as $$
  select case when p.seen_as = 'public' then p.id end, p.name, private.line(p), p.lab, p.confirmed from public.space_members m join public.profiles p on p.id = m.person
  where m.space = s and private.in_space(s) and (p.seen_as <> 'private' or p.id = (select auth.uid())) order by p.confirmed desc, p.name limit 500
$$;

-- One person's page. Only for people who chose to be public, and yourself. Never an email address or a phone number.
create function public.person(who uuid) returns table (id uuid, name text, line text, college text, lab text, ok boolean, about text, skills text, link text, seen_as text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.college, p.lab, p.confirmed, p.about, p.skills, p.link, p.seen_as from public.profiles p
  where p.id = who and p.ready and not p.blocked and (p.id = (select auth.uid()) or p.seen_as = 'public')
$$;

-- Public people of one department, for the page of that department.
create function public.department_people(dept text) returns table (id uuid, name text, line text, ok boolean) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.confirmed from public.profiles p
  where p.seen_as = 'public' and p.listed and p.ready and not p.blocked and p.department <> ''
    and lower(regexp_replace(p.department, '[^[:alnum:]]+', '', 'g')) = lower(regexp_replace(dept, '[^[:alnum:]]+', '', 'g'))
  order by p.confirmed desc, p.name limit 200
$$;

create table public.feedback (
  id bigint generated always as identity primary key,
  person uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  mood int not null check (mood between 1 and 5),
  body text not null default '' check (char_length(body) <= 600),
  created_at timestamptz not null default now()
);
create index feedback_person on public.feedback (person, created_at desc);
create function private.check_feedback() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.feedback where person = new.person and created_at > now() - interval '1 day') >= 10 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger check_feedback before insert on public.feedback for each row execute function private.check_feedback();
alter table public.feedback enable row level security;
revoke all on public.feedback from anon, authenticated;
create policy "give feedback" on public.feedback for insert to authenticated with check (person = (select auth.uid()) and private.may_post());
grant insert (mood, body) on public.feedback to authenticated;

create function public.people_count() returns bigint language sql stable security definer set search_path = '' as $$
  select count(*) from public.profiles where ready and not blocked
$$;

-- For admins only. Names and studies, never contact details.
create function public.dashboard() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  return jsonb_build_object(
    'people', (select count(*) from public.profiles where ready),
    'today', (select count(*) from public.profiles where ready and (created_at at time zone 'Asia/Kolkata')::date = (now() at time zone 'Asia/Kolkata')::date),
    'active', (select count(*) from public.profiles where ready and last_seen > now() - interval '7 days'),
    'installed', (select count(*) from public.profiles where ready and installed),
    'answered', (select count(*) from public.profiles where ready and role <> '' and listed),
    'notified', (select count(distinct person) from public.push_subs),
    'offers', (select count(*) from public.offers where not hidden),
    'posts', (select count(*) from public.posts where not hidden),
    'waiting', (select count(*) from public.profiles where role in ('teacher', 'retired', 'staff') and listed and not confirmed and not blocked),
    'roles', (select coalesce(jsonb_object_agg(r, n), '{}') from (select case when year = 'Driver' then 'driver' when role = '' then 'not said' else role end r, count(*) n from public.profiles where ready group by 1) x),
    'days', (select jsonb_agg(jsonb_build_object('d', d::date, 'n', (select count(*) from public.profiles p where p.ready and (p.created_at at time zone 'Asia/Kolkata')::date = d::date)) order by d) from generate_series((now() at time zone 'Asia/Kolkata')::date - 13, (now() at time zone 'Asia/Kolkata')::date, interval '1 day') d),
    'newest', (select coalesce(jsonb_agg(x), '[]') from (select p.name, private.line(p) line, p.college, p.created_at, p.last_seen, p.installed from public.profiles p where p.ready order by p.created_at desc limit 300) x),
    'feedback', (select coalesce(jsonb_agg(x), '[]') from (select f.mood, f.body, f.created_at, p.name from public.feedback f join public.profiles p on p.id = f.person order by f.id desc limit 100) x)
  );
end $$;

revoke all on function public.space_people(uuid), public.person(uuid), public.department_people(text), public.people_count(), public.dashboard() from public, anon;
grant execute on function public.space_people(uuid), public.person(uuid), public.department_people(text), public.people_count(), public.dashboard() to authenticated;
revoke all on function private.check_feedback() from public, anon, authenticated;

-- A picture or icon for each person, finding public people, groups that people start themselves, and surveys written by admins.

alter table public.profiles add column icon text not null default '' check (icon ~ '^([a-z]{0,20}|[0-9a-f-]{36}/face-[0-9a-z]{1,40}\.jpg)$');
grant update (icon) on public.profiles to authenticated;
-- A photo must be the person's own.
create function private.check_icon() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if position('/' in new.icon) > 0 and split_part(new.icon, '/', 1) <> new.id::text then raise exception 'not allowed' using errcode = '42501'; end if;
  return new;
end $$;
create trigger check_icon before update of icon on public.profiles for each row execute function private.check_icon();

drop function public.space_people(uuid); drop function public.person(uuid); drop function public.department_people(text);
create function public.space_people(s uuid) returns table (id uuid, name text, line text, lab text, ok boolean, icon text) language sql stable security definer set search_path = '' as $$
  select case when p.seen_as = 'public' then p.id end, p.name, private.line(p), p.lab, p.confirmed, p.icon from public.space_members m join public.profiles p on p.id = m.person
  where m.space = s and private.in_space(s) and (p.seen_as <> 'private' or p.id = (select auth.uid())) order by p.confirmed desc, p.name limit 500
$$;
create function public.person(who uuid) returns table (id uuid, name text, line text, college text, lab text, ok boolean, about text, skills text, link text, seen_as text, icon text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.college, p.lab, p.confirmed, p.about, p.skills, p.link, p.seen_as, p.icon from public.profiles p
  where p.id = who and p.ready and not p.blocked and (p.id = (select auth.uid()) or p.seen_as = 'public')
$$;
create function public.department_people(dept text) returns table (id uuid, name text, line text, ok boolean, icon text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.confirmed, p.icon from public.profiles p
  where p.seen_as = 'public' and p.listed and p.ready and not p.blocked and p.department <> ''
    and lower(regexp_replace(p.department, '[^[:alnum:]]+', '', 'g')) = lower(regexp_replace(dept, '[^[:alnum:]]+', '', 'g'))
  order by p.confirmed desc, p.name limit 200
$$;
-- Everybody who chose to be public. Each word typed must be somewhere in their name, studies or skills.
create function public.find_people(q text) returns table (id uuid, name text, line text, ok boolean, icon text, skills text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.confirmed, p.icon, p.skills from public.profiles p
  where p.seen_as = 'public' and p.listed and p.ready and not p.blocked and (select auth.uid()) is not null
    and not exists (select 1 from regexp_split_to_table(lower(left(btrim(q), 60)), '\s+') w where w <> '' and position(w in lower(concat_ws(' ', p.name, private.line(p), p.college, p.lab, p.skills, p.about))) = 0)
  order by p.last_seen desc limit 100
$$;

-- Groups that people start: to study, for a project, for a research question, or to get help.
alter table public.spaces drop constraint spaces_kind_check;
alter table public.spaces add constraint spaces_kind_check check (kind in ('campus', 'class', 'batch', 'department', 'college', 'alumni', 'teachers', 'retired', 'staff', 'made'));
alter table public.spaces add column purpose text not null default '' check (purpose in ('', 'study', 'project', 'research', 'help')),
  add column about text not null default '' check (char_length(about) <= 240),
  add column owner uuid references public.profiles (id) on delete set null;
create index spaces_owner on public.spaces (owner);
-- As before, but changing your studies no longer takes you out of a group you joined yourself.
create or replace function private.place() returns trigger language plpgsql security definer set search_path = '' as $$
declare want jsonb := '[]'; slug text := lower(regexp_replace(new.department, '[^[:alnum:]]+', '', 'g')); g jsonb; s uuid; keep uuid[] := '{}';
begin
  if new.ready and new.listed and not new.blocked and new.role not in ('', 'driver') then
    want := want || jsonb_build_object('k', 'campus', 't', 'campus', 'n', 'Everyone at Pantnagar');
    if slug <> '' and new.role <> 'staff' then want := want || jsonb_build_object('k', 'department:' || slug, 't', 'department', 'n', new.department); end if;
    if new.role = 'student' then
      want := want || jsonb_build_object('k', 'class:' || lower(new.college || ':' || new.degree || ':' || new.year || ':' || slug), 't', 'class', 'n', concat_ws(', ', nullif(new.degree, ''), nullif(new.department, ''), new.year));
      want := want || jsonb_build_object('k', 'college:' || lower(new.college), 't', 'college', 'n', 'College: ' || new.college);
    elsif new.role = 'alumni' then
      want := want || jsonb_build_object('k', 'alumni', 't', 'alumni', 'n', 'Pantnagar alumni');
      if new.to_year is not null then want := want || jsonb_build_object('k', 'batch:' || lower(new.college) || ':' || new.to_year, 't', 'batch', 'n', new.college || ', class of ' || new.to_year); end if;
    elsif new.role = 'teacher' then
      want := want || jsonb_build_object('k', 'college:' || lower(new.college), 't', 'college', 'n', 'College: ' || new.college);
      if new.confirmed then want := want || jsonb_build_object('k', 'teachers', 't', 'teachers', 'n', 'Teachers'); end if;
    elsif new.role = 'retired' and new.confirmed then
      want := want || jsonb_build_object('k', 'retired', 't', 'retired', 'n', 'Retired teachers');
    elsif new.role = 'staff' and new.confirmed then
      want := want || jsonb_build_object('k', 'staff', 't', 'staff', 'n', 'University staff');
    end if;
  end if;
  for g in select * from jsonb_array_elements(want) loop
    insert into public.spaces (key, kind, name) values (g ->> 'k', g ->> 't', g ->> 'n') on conflict (key) do nothing;
    select id into s from public.spaces where key = g ->> 'k';
    insert into public.space_members (space, person) values (s, new.id) on conflict do nothing;
    keep := keep || s;
  end loop;
  delete from public.space_members m where m.person = new.id and m.space <> all (keep) and (new.blocked or exists (select 1 from public.spaces x where x.id = m.space and x.kind <> 'made'));
  return null;
end $$;
create function public.start_group(title text, why text, about_it text) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); s uuid; t text := btrim(regexp_replace(title, '\s+', ' ', 'g'));
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if char_length(t) not between 3 and 60 or why not in ('study', 'project', 'research', 'help') then raise exception 'not valid' using errcode = '22023'; end if;
  if (select count(*) from public.spaces where owner = me and created_at > now() - interval '1 day') >= 5 then raise exception 'too many groups' using errcode = 'P0001'; end if;
  insert into public.spaces (key, kind, name, purpose, about, owner) values ('made:' || gen_random_uuid(), 'made', t, why, left(btrim(about_it), 240), me) returning id into s;
  insert into public.space_members (space, person) values (s, me);
  return s;
end $$;
create function public.join_group(s uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.may_post() or not exists (select 1 from public.spaces where id = s and kind = 'made') then raise exception 'not allowed' using errcode = '42501'; end if;
  insert into public.space_members (space, person) values (s, (select auth.uid())) on conflict do nothing;
end $$;
create function public.leave_group(s uuid) returns void language sql security definer set search_path = '' as $$
  delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'made' and m.space = s and m.person = (select auth.uid())
$$;
create function public.close_group(s uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from public.spaces where id = s and kind = 'made' and (owner = (select auth.uid()) or private.is_admin());
  if not found then raise exception 'not allowed' using errcode = '42501'; end if;
end $$;
create function public.made_groups() returns table (id uuid, name text, purpose text, about text, people bigint, joined boolean, mine boolean, by_name text) language sql stable security definer set search_path = '' as $$
  select s.id, s.name, s.purpose, s.about, (select count(*) from public.space_members m where m.space = s.id), exists (select 1 from public.space_members m where m.space = s.id and m.person = (select auth.uid())), coalesce(s.owner = (select auth.uid()), false), coalesce(p.name, '')
  from public.spaces s left join public.profiles p on p.id = s.owner where s.kind = 'made' and (select auth.uid()) is not null order by s.created_at desc limit 200
$$;

-- Surveys ------------------------------------------------------------------------------------------------------
create table public.surveys (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(btrim(title)) between 3 and 80),
  questions jsonb not null check (case when jsonb_typeof(questions) = 'array' then jsonb_array_length(questions) between 1 and 12 else false end and octet_length(questions::text) < 12000),
  audience jsonb not null default '{}' check (jsonb_typeof(audience) = 'object' and octet_length(audience::text) < 1000),   -- {"roles": [...], "college": "..."}; empty = everybody
  open boolean not null default true,
  by uuid default auth.uid() references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);
create index surveys_by on public.surveys (by);
create table public.survey_answers (
  survey uuid not null references public.surveys (id) on delete cascade,
  person uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  answers jsonb not null check (jsonb_typeof(answers) = 'array' and octet_length(answers::text) < 16000),
  created_at timestamptz not null default now(),
  primary key (survey, person)
);
create index survey_answers_person on public.survey_answers (person);
create function private.fits(p public.profiles, a jsonb) returns boolean language sql immutable set search_path = '' as $$
  select p.ready and not p.blocked and (coalesce(a -> 'roles', '[]') = '[]' or a -> 'roles' ? p.role) and (coalesce(a ->> 'college', '') = '' or a ->> 'college' = p.college)
$$;
create function private.asked(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.surveys v join public.profiles p on p.id = (select auth.uid()) where v.id = s and v.open and private.fits(p, v.audience))
$$;
alter table public.surveys enable row level security;
alter table public.survey_answers enable row level security;
revoke all on public.surveys, public.survey_answers from anon, authenticated;
create policy "admins read surveys" on public.surveys for select to authenticated using (private.is_admin());
create policy "admins write surveys" on public.surveys for insert to authenticated with check (private.is_admin());
create policy "admins close surveys" on public.surveys for update to authenticated using (private.is_admin()) with check (private.is_admin());
create policy "admins delete surveys" on public.surveys for delete to authenticated using (private.is_admin());
create policy "answer once" on public.survey_answers for insert to authenticated with check (person = (select auth.uid()) and private.asked(survey));
grant select, delete on public.surveys to authenticated;
grant insert (title, questions, audience), update (open) on public.surveys to authenticated;
grant insert (survey, answers) on public.survey_answers to authenticated;
-- Open surveys meant for me that I have not answered.
create function public.my_surveys() returns table (id uuid, title text, questions jsonb, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select v.id, v.title, v.questions, v.created_at from public.surveys v join public.profiles p on p.id = (select auth.uid())
  where v.open and private.fits(p, v.audience) and not exists (select 1 from public.survey_answers a where a.survey = v.id and a.person = p.id) order by v.created_at desc limit 20
$$;
create function public.audience_size(a jsonb) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  return (select jsonb_build_object('people', count(*), 'phones', count(*) filter (where exists (select 1 from public.push_subs s where s.person = p.id))) from public.profiles p where private.fits(p, a));
end $$;
create function public.survey_results(s uuid) returns table (name text, line text, answers jsonb, created_at timestamptz) language plpgsql stable security definer set search_path = '' as $$
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  return query select p.name, private.line(p), a.answers, a.created_at from public.survey_answers a join public.profiles p on p.id = a.person where a.survey = s order by a.created_at desc limit 5000;
end $$;
create function private.push_survey() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.surveys where created_at > now() - interval '1 day') > 5 then raise exception 'too many surveys today' using errcode = 'P0001'; end if;
  for n in 0 .. ((select count(*) from public.push_subs s join public.profiles p on p.id = s.person where private.fits(p, new.audience)) - 1) / 200 loop perform private.push_out('survey', new.id::text, n::int); end loop;
  return null;
end $$;
create trigger push_survey after insert on public.surveys for each row execute function private.push_survey();
create or replace function public.push_job(what text, row_id text, page int) returns jsonb language sql stable security definer set search_path = '' as $$
  select case what
    when 'message' then (select jsonb_build_object('title', 'Message from ' || coalesce(nullif(p.name, ''), 'someone'), 'body', 'About: ' || o.title, 'url', '#chats/' || m.offer || '.' || m.buyer, 'tag', m.offer || '.' || m.buyer,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = case when m.sender = m.buyer then m.seller else m.buyer end))
      from public.messages m join public.offers o on o.id = m.offer join public.profiles p on p.id = m.sender where m.id::text = row_id)
    when 'notice' then (select jsonb_build_object('title', n.title, 'body', n.body, 'url', '#news', 'tag', n.id,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', x.endpoint, 'k', x.p256dh, 'a', x.auth)), '[]') from (select * from public.push_subs order by endpoint limit 200 offset page * 200) x))
      from public.notices n where n.id::text = row_id)
    when 'survey' then (select jsonb_build_object('title', v.title, 'body', 'A short survey. Tap to answer.', 'url', '#survey/' || v.id, 'tag', v.id,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', x.endpoint, 'k', x.p256dh, 'a', x.auth)), '[]') from (select s.* from public.push_subs s join public.profiles p on p.id = s.person where private.fits(p, v.audience) order by s.endpoint limit 200 offset page * 200) x))
      from public.surveys v where v.id::text = row_id and v.open)
  end
$$;

revoke all on function public.space_people(uuid), public.person(uuid), public.department_people(text), public.find_people(text), public.start_group(text, text, text), public.join_group(uuid), public.leave_group(uuid), public.close_group(uuid), public.made_groups(), public.my_surveys(), public.audience_size(jsonb), public.survey_results(uuid) from public, anon;
grant execute on function public.space_people(uuid), public.person(uuid), public.department_people(text), public.find_people(text), public.start_group(text, text, text), public.join_group(uuid), public.leave_group(uuid), public.close_group(uuid), public.made_groups(), public.my_surveys(), public.audience_size(jsonb), public.survey_results(uuid) to authenticated;
revoke all on function private.check_icon(), private.fits(public.profiles, jsonb), private.asked(uuid), private.push_survey() from public, anon, authenticated;
grant execute on function private.asked(uuid) to authenticated;

-- Talk: one public feed for students, alumni and teachers. Words appear at once. Photos, reels and links wait until an admin
-- has seen that they are from Pantnagar. The tables are closed; everything goes through the functions below.

-- One layer over everything that others can read: words on this list hold a post back until an admin has looked at it.
-- Admins change the list inside the app. Nothing is thrown away because of a word: "rolling chair" only waits.
create table private.held_words (word text primary key check (char_length(word) between 2 and 40));
insert into private.held_words (word) select unnest(array['tansen', 'rolling', 'gutkha', 'gutka', 'khaini', 'tambaku', 'tobacco', 'cigarette', 'cigar', 'bidi', 'beedi', 'hookah', 'vape', 'ganja', 'charas', 'bhang', 'smack', 'heroin', 'cocaine', 'mdma', 'lsd', 'daru', 'daaru', 'sharab', 'whisky', 'whiskey', 'vodka', 'rum', 'beer', 'alcohol', 'liquor', 'pistol', 'porn', 'nude', 'escort', 'casino', 'betting', 'satta',
  'fuck', 'fucker', 'fucking', 'motherfucker', 'bitch', 'slut', 'whore', 'asshole', 'bastard', 'chutiya', 'chutiye', 'madarchod', 'behenchod', 'bhenchod', 'bhosdike', 'gandu', 'randi', 'lavda', 'lanja', 'lanjakodaka', 'तानसेन', 'तंबाकू', 'गुटखा', 'गांजा', 'चरस', 'दारू', 'शराब', 'చూతియా', 'మాదర్చోద్', 'తాన్సేన్', 'గంజా', 'గుట్కా', 'సిగరెట్', 'లంజ']);
create function private.squash(t text) returns text language sql immutable set search_path = '' as $$ select regexp_replace(t, '(.)\1+', '\1', 'g') $$;
create function private.unfit(t text) returns boolean language sql stable security definer set search_path = '' as $$
  with a as (select translate(lower(coalesce(t, '')), '013457@$!' || chr(8203) || chr(8204) || chr(8205), 'oieastasi') s),
    b as (select s || ' ' || regexp_replace(s, '(?<=(^|[^a-z])[a-z])[^a-z]+(?=[a-z]([^a-z]|$))', '', 'g') s from a),  -- also "t a n s e n" and "r.o.l.l.i.n.g"
    w as (select distinct x from b, regexp_split_to_table(b.s, '[[:space:]!-/:-@\[-`{-~।॥]+') x where x <> '')
  select exists (select 1 from w join private.held_words h on w.x = h.word or w.x = h.word || 's' or (char_length(h.word) >= 5 and private.squash(w.x) in (private.squash(h.word), private.squash(h.word || 's'))))
$$;
create function private.tell_admins() returns void language plpgsql security definer set search_path = '' as $$
begin
  if exists (select 1 from public.push_subs s join public.profiles p on p.id = s.person where p.admin) then perform private.push_out('look', 'x', 0); end if;
end $$;

create table public.talk (
  id uuid primary key default gen_random_uuid(),
  person uuid not null references public.profiles (id) on delete cascade,
  parent uuid references public.talk (id) on delete cascade,             -- a reply; replies have no replies of their own
  body text not null default '' check (char_length(body) <= 500),
  files text[] not null default '{}',                                    -- one to four photos, or a reel and its still picture
  link text not null default '',                                         -- a post on Instagram, YouTube or Facebook
  spot text not null default '' check (char_length(spot) <= 60),
  taken int check (taken between 1960 and 2100),
  ok boolean not null default true,
  hidden boolean not null default false,
  created_at timestamptz not null default now()
);
create index talk_new on public.talk (created_at desc) where parent is null;
create index talk_parent on public.talk (parent, created_at);
create index talk_person on public.talk (person, created_at desc);
create table public.talk_likes (post uuid not null references public.talk (id) on delete cascade, person uuid not null references public.profiles (id) on delete cascade, primary key (post, person));
create index talk_likes_person on public.talk_likes (person);
create table public.talk_reports (post uuid not null references public.talk (id) on delete cascade, person uuid not null references public.profiles (id) on delete cascade, primary key (post, person));
create index talk_reports_person on public.talk_reports (person);
alter table public.talk enable row level security;
alter table public.talk_likes enable row level security;
alter table public.talk_reports enable row level security;
revoke all on public.talk, public.talk_likes, public.talk_reports from public, anon, authenticated;

-- Can this person see this post? Waiting and hidden posts: only the writer and admins.
create function private.sees(t public.talk) returns boolean language sql stable security definer set search_path = '' as $$
  select (t.ok and not t.hidden) or t.person = (select auth.uid()) or private.is_admin()
$$;

-- tab: home (everything), all and alumni (discussions: words only), media (photos, reels, links), mine, waiting; or one post with its replies when `post` is given.
create function public.talk_list(tab text, before timestamptz default null, post uuid default null) returns table (
  id uuid, parent uuid, body text, files text[], link text, spot text, taken int, ok boolean, hidden boolean, created_at timestamptz,
  who uuid, name text, line text, icon text, role text, sure boolean, mine boolean, likes bigint, liked boolean, replies bigint
) language sql stable security definer set search_path = '' as $$
  select t.id, t.parent, t.body, t.files, t.link, t.spot, t.taken, t.ok, t.hidden, t.created_at,
    case when p.seen_as = 'public' or p.id = (select auth.uid()) then p.id end, p.name, private.line(p), p.icon, p.role, p.confirmed, p.id = (select auth.uid()),
    (select count(*) from public.talk_likes l where l.post = t.id), exists (select 1 from public.talk_likes l where l.post = t.id and l.person = (select auth.uid())),
    (select count(*) from public.talk r where r.parent = t.id and r.ok and not r.hidden)
  from public.talk t join public.profiles p on p.id = t.person
  where private.may_post() and not p.blocked and private.sees(t)
    and case when talk_list.post is not null then t.id = talk_list.post or t.parent = talk_list.post
      else (t.parent is null or tab = 'waiting') and (talk_list.before is null or t.created_at < talk_list.before) and case tab
        when 'alumni' then t.ok and not t.hidden and p.role in ('alumni', 'retired') and cardinality(t.files) = 0 and t.link = ''
        when 'all' then not t.hidden and cardinality(t.files) = 0 and t.link = ''
        when 'media' then not t.hidden and (t.ok or t.person = (select auth.uid())) and (cardinality(t.files) > 0 or t.link <> '')
        when 'mine' then t.person = (select auth.uid())
        when 'waiting' then private.is_admin() and (not t.ok or t.hidden)
        else t.ok and not t.hidden end end
  order by case when talk_list.post is not null then t.created_at end, t.created_at desc limit case when talk_list.post is not null then 300 else 20 end
$$;

create function public.talk_say(words text, pics text[], url text, place text, year int, reply_to uuid) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); n int := coalesce(cardinality(pics), 0); w text := btrim(coalesce(words, '')); u text := btrim(coalesce(url, '')); up public.talk; made uuid; f text;
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if (select count(*) from public.talk where person = me and created_at > now() - interval '1 day') >= 60 or (select count(*) from public.talk where person = me and created_at > now() - interval '1 minute') >= 6 then raise exception 'too many posts today' using errcode = 'P0001'; end if;
  if reply_to is not null then
    select * into up from public.talk where id = reply_to;
    if up.id is null or not up.ok or up.hidden then raise exception 'not found' using errcode = 'P0002'; end if;
    if w = '' or n > 0 or u <> '' then raise exception 'words only' using errcode = '22023'; end if;
    insert into public.talk (person, parent, body, ok) values (me, coalesce(up.parent, up.id), w, not private.unfit(w)) returning id into made;
    return made;
  end if;
  if w = '' and n = 0 and u = '' then raise exception 'empty' using errcode = '22023'; end if;
  if n > 0 then
    foreach f in array pics loop
      if split_part(f, '/', 1) <> me::text or f !~ '^[0-9a-f-]{36}/[0-9a-z]+\.(jpg|mp4|webm)$' then raise exception 'not allowed' using errcode = '42501'; end if;
    end loop;
    if not ((n <= 4 and not exists (select 1 from unnest(pics) x where x !~ '\.jpg$')) or (n = 2 and pics[1] ~ '\.(mp4|webm)$' and pics[2] ~ '\.jpg$')) then raise exception 'files' using errcode = '22023'; end if;
  end if;
  if u <> '' and (char_length(u) > 300 or u !~ '^https://(www\.|m\.)?(instagram\.com|youtube\.com|youtu\.be|facebook\.com|fb\.watch)/[^[:space:]<>"]+$') then raise exception 'link' using errcode = '22023'; end if;
  if (n > 0 or u <> '') and (char_length(btrim(coalesce(place, ''))) < 2 or year is null or year > extract(year from now())::int) then raise exception 'place and year' using errcode = '22023'; end if;
  insert into public.talk (person, body, files, link, spot, taken, ok)
    values (me, w, coalesce(pics, '{}'), u, case when n > 0 or u <> '' then btrim(place) else '' end, case when n > 0 or u <> '' then year end, (n = 0 and u = '' and not private.unfit(w)) or private.is_admin()) returning id into made;
  return made;
end $$;

create function public.talk_like(post uuid) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not private.may_post() or not exists (select 1 from public.talk t where t.id = talk_like.post and t.ok and not t.hidden) then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.talk_likes l where l.post = talk_like.post and l.person = (select auth.uid());
  if found then return false; end if;
  insert into public.talk_likes (post, person) values (talk_like.post, (select auth.uid())) on conflict do nothing;
  return true;
end $$;

-- Three reports hide a post until an admin looks.
create function public.talk_report(post uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  insert into public.talk_reports (post, person) values (talk_report.post, (select auth.uid())) on conflict do nothing;
  if (select count(*) from public.talk_reports r where r.post = talk_report.post) >= 3 then update public.talk t set hidden = true where t.id = talk_report.post; end if;
end $$;

-- Gives back the files, so the app can remove them too.
create function public.talk_drop(post uuid) returns text[] language plpgsql security definer set search_path = '' as $$
declare f text[];
begin
  delete from public.talk t where t.id = talk_drop.post and (t.person = (select auth.uid()) or private.is_admin()) returning t.files into f;
  if f is null then raise exception 'not allowed' using errcode = '42501'; end if;
  return f;
end $$;

create function public.talk_ok(post uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.talk_reports r where r.post = talk_ok.post;
  update public.talk t set ok = true, hidden = false where t.id = talk_ok.post;
end $$;

-- Notifications: a reply goes to the writer, something waiting goes to the admins.
create function private.push_talk() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if not new.ok then perform private.tell_admins();
  elsif new.parent is not null and exists (select 1 from public.talk t join public.push_subs s on s.person = t.person where t.id = new.parent and t.person <> new.person) then perform private.push_out('reply', new.id::text, 0); end if;
  return null;
end $$;
create trigger push_talk after insert on public.talk for each row execute function private.push_talk();

create or replace function public.push_job(what text, row_id text, page int) returns jsonb language sql stable security definer set search_path = '' as $$
  select case what
    when 'message' then (select jsonb_build_object('title', 'Message from ' || coalesce(nullif(p.name, ''), 'someone'), 'body', 'About: ' || o.title, 'url', '#chats/' || m.offer || '.' || m.buyer, 'tag', m.offer || '.' || m.buyer,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = case when m.sender = m.buyer then m.seller else m.buyer end))
      from public.messages m join public.offers o on o.id = m.offer join public.profiles p on p.id = m.sender where m.id::text = row_id)
    when 'notice' then (select jsonb_build_object('title', n.title, 'body', n.body, 'url', '#news', 'tag', n.id,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', x.endpoint, 'k', x.p256dh, 'a', x.auth)), '[]') from (select * from public.push_subs order by endpoint limit 200 offset page * 200) x))
      from public.notices n where n.id::text = row_id)
    when 'survey' then (select jsonb_build_object('title', v.title, 'body', 'A short survey. Tap to answer.', 'url', '#survey/' || v.id, 'tag', v.id,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', x.endpoint, 'k', x.p256dh, 'a', x.auth)), '[]') from (select s.* from public.push_subs s join public.profiles p on p.id = s.person where private.fits(p, v.audience) order by s.endpoint limit 200 offset page * 200) x))
      from public.surveys v where v.id::text = row_id and v.open)
    when 'reply' then (select jsonb_build_object('title', p.name || ' replied to you', 'body', left(r.body, 140), 'url', '#talk/' || r.parent, 'tag', r.parent,
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = t.person))
      from public.talk r join public.talk t on t.id = r.parent join public.profiles p on p.id = r.person where r.id::text = row_id)
    when 'look' then (select jsonb_build_object('title', 'Something is waiting for you', 'body', 'A post, photo or offer has to be checked before others see it.', 'url', '#talk/waiting', 'tag', 'waiting',
        'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s join public.profiles a on a.id = s.person where a.admin)))
  end
$$;

-- The same layer over the market and the groups.
alter table public.offers add column held boolean not null default false;
alter table public.posts add column held boolean not null default false;
create function private.hold_offer() returns trigger language plpgsql security definer set search_path = '' as $$
declare bad boolean := private.unfit(new.title || ' ' || new.note || ' ' || new.place);
begin
  if bad and not (tg_op = 'UPDATE' and old.title = new.title and old.note = new.note and old.place = new.place) then
    new.hidden := true; new.held := true; perform private.tell_admins();
  elsif not bad and new.held then new.held := false; new.hidden := (select count(*) from public.reports r where r.offer = new.id) >= 3; end if;
  return new;
end $$;
create trigger hold_offer before insert or update of title, note, place on public.offers for each row execute function private.hold_offer();
create function private.hold_post() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if private.unfit(new.body) then new.hidden := true; new.held := true; perform private.tell_admins(); end if;
  return new;
end $$;
create trigger hold_post before insert on public.posts for each row execute function private.hold_post();
-- The name of a group and the words on a person's page are refused at once.
create function private.refuse_words() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_table_name = 'spaces' then if private.unfit(new.name || ' ' || new.about) then raise exception 'unfit words' using errcode = 'P0001'; end if;
  elsif private.unfit(new.about || ' ' || new.skills || ' ' || new.work) then raise exception 'unfit words' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger refuse_words before insert on public.spaces for each row execute function private.refuse_words();
create trigger refuse_words before update of about, skills, work on public.profiles for each row execute function private.refuse_words();
-- An offer always carries the name of the account that sells, also after the name is changed.
create function private.offer_names() returns trigger language plpgsql security definer set search_path = '' as $$
begin update public.offers set by_name = new.name where owner = new.id and by_name <> new.name; return null; end $$;
create trigger offer_names after update of name on public.profiles for each row when (old.name is distinct from new.name) execute function private.offer_names();
update public.offers o set by_name = p.name from public.profiles p where p.id = o.owner and o.by_name <> p.name;

-- For admins: what is held in the market and the groups, and what to do with it. Talk has its own list above.
create function public.held_list() returns table (kind text, id text, who text, line text, body text, photo text, why text, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select 'offer', o.id::text, p.name, private.line(p), concat_ws(E'\n', o.title, nullif(o.note, ''), nullif(o.place, '')), o.photo, case when o.held then 'words' else 'reports' end, o.created_at
    from public.offers o join public.profiles p on p.id = o.owner where private.is_admin() and o.hidden and (o.held or (select count(*) from public.reports r where r.offer = o.id) >= 3)
  union all
  select 'post', m.id::text, p.name, 'In the group ' || s.name, m.body, '', case when m.held then 'words' else 'reports' end, m.created_at
    from public.posts m join public.profiles p on p.id = m.author join public.spaces s on s.id = m.space where private.is_admin() and m.hidden and (m.held or (select count(*) from public.post_reports r where r.post = m.id) >= 3)
  order by 8 desc limit 100
$$;
-- what: keep, remove, or block (remove, and the person can no longer write anything). Gives back files of a talk post to take away.
create function public.held_decide(kind text, id text, what text) returns text[] language plpgsql security definer set search_path = '' as $$
declare them uuid; f text[] := '{}'; k text := held_decide.kind; i text := held_decide.id;
begin
  if not private.is_admin() or what not in ('keep', 'remove', 'block') then raise exception 'not allowed' using errcode = '42501'; end if;
  if k = 'offer' then
    update public.offers o set hidden = (what <> 'keep'), held = false where o.id::text = i returning o.owner into them; delete from public.reports r where r.offer::text = i;
  elsif k = 'post' then
    update public.posts m set hidden = (what <> 'keep'), held = false where m.id::text = i returning m.author into them; delete from public.post_reports r where r.post::text = i;
  elsif k = 'talk' and what = 'keep' then perform public.talk_ok(i::uuid); return f;
  elsif k = 'talk' then delete from public.talk t where t.id::text = i returning t.person, t.files into them, f; end if;
  if them is null then raise exception 'not found' using errcode = 'P0002'; end if;
  if what = 'block' then update public.profiles p set blocked = true where p.id = them and not p.admin; end if;
  return f;
end $$;
create function public.held_words() returns setof text language sql stable security definer set search_path = '' as $$ select word from private.held_words where private.is_admin() order by word $$;
create function public.held_word(w text, on_list boolean) returns void language plpgsql security definer set search_path = '' as $$
declare x text := btrim(lower(w));
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  if x ~ '[[:space:][:punct:]]' or char_length(x) not between 2 and 40 then raise exception 'one word' using errcode = '22023'; end if;
  if on_list then insert into private.held_words values (x) on conflict do nothing; else delete from private.held_words where word = x; end if;
end $$;
alter table private.held_words enable row level security;
revoke all on private.held_words from public, anon, authenticated;
revoke all on function private.squash(text), private.unfit(text), private.tell_admins(), private.hold_offer(), private.hold_post(), private.refuse_words(), private.offer_names() from public, anon, authenticated;
revoke all on function public.held_list(), public.held_decide(text, text, text), public.held_words(), public.held_word(text, boolean) from public, anon;
grant execute on function public.held_list(), public.held_decide(text, text, text), public.held_words(), public.held_word(text, boolean) to authenticated;

revoke all on function private.sees(public.talk), private.push_talk() from public, anon, authenticated;
revoke all on function public.talk_list(text, timestamptz, uuid), public.talk_say(text, text[], text, text, int, uuid), public.talk_like(uuid), public.talk_report(uuid), public.talk_drop(uuid), public.talk_ok(uuid) from public, anon;
grant execute on function public.talk_list(text, timestamptz, uuid), public.talk_say(text, text[], text, text, int, uuid), public.talk_like(uuid), public.talk_report(uuid), public.talk_drop(uuid), public.talk_ok(uuid) to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('talk', 'talk', true, 20000000, array['image/jpeg', 'video/mp4', 'video/webm']);
create policy "add own talk files" on storage.objects for insert to authenticated with check (bucket_id = 'talk' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_post());
create policy "see own talk files" on storage.objects for select to authenticated using (bucket_id = 'talk' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.is_admin()));
create policy "delete own talk files" on storage.objects for delete to authenticated using (bucket_id = 'talk' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.is_admin()));

-- Photos, reels and links appear at once, like words do. Only a post with a held word waits for an admin.
create or replace function public.talk_say(words text, pics text[], url text, place text, year int, reply_to uuid) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); n int := coalesce(cardinality(pics), 0); w text := btrim(coalesce(words, '')); u text := btrim(coalesce(url, '')); up public.talk; made uuid; f text;
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if (select count(*) from public.talk where person = me and created_at > now() - interval '1 day') >= 60 or (select count(*) from public.talk where person = me and created_at > now() - interval '1 minute') >= 6 then raise exception 'too many posts today' using errcode = 'P0001'; end if;
  if reply_to is not null then
    select * into up from public.talk where id = reply_to;
    if up.id is null or not up.ok or up.hidden then raise exception 'not found' using errcode = 'P0002'; end if;
    if w = '' or n > 0 or u <> '' then raise exception 'words only' using errcode = '22023'; end if;
    insert into public.talk (person, parent, body, ok) values (me, coalesce(up.parent, up.id), w, not private.unfit(w)) returning id into made;
    return made;
  end if;
  if w = '' and n = 0 and u = '' then raise exception 'empty' using errcode = '22023'; end if;
  if n > 0 then
    foreach f in array pics loop
      if split_part(f, '/', 1) <> me::text or f !~ '^[0-9a-f-]{36}/[0-9a-z]+\.(jpg|mp4|webm)$' then raise exception 'not allowed' using errcode = '42501'; end if;
    end loop;
    if not ((n <= 4 and not exists (select 1 from unnest(pics) x where x !~ '\.jpg$')) or (n = 2 and pics[1] ~ '\.(mp4|webm)$' and pics[2] ~ '\.jpg$')) then raise exception 'files' using errcode = '22023'; end if;
  end if;
  if u <> '' and (char_length(u) > 300 or u !~ '^https://(www\.|m\.)?(instagram\.com|youtube\.com|youtu\.be|facebook\.com|fb\.watch)/[^[:space:]<>"]+$') then raise exception 'link' using errcode = '22023'; end if;
  if (n > 0 or u <> '') and (char_length(btrim(coalesce(place, ''))) < 2 or year is null or year > extract(year from now())::int) then raise exception 'place and year' using errcode = '22023'; end if;
  insert into public.talk (person, body, files, link, spot, taken, ok)
    values (me, w, coalesce(pics, '{}'), u, case when n > 0 or u <> '' then btrim(place) else '' end, case when n > 0 or u <> '' then year end, not private.unfit(w || ' ' || coalesce(place, '')) or private.is_admin()) returning id into made;
  return made;
end $$;

-- Wanted: a person says what they want made or done, others send an offer with a price and days, and the person picks one.
-- It is a row in public.offers of the kind 'want', so photos, held words, reports, names and messages work as for any offer.
-- For a want, `price` is the most the person wants to pay, or empty.
alter table public.offers drop constraint offers_kind_check, add constraint offers_kind_check check (kind in ('skill', 'product', 'service', 'want'));
alter table public.offers add column need_by date, add column bids int not null default 0;   -- `bids` is counted here, never by the app
grant insert (need_by), update (need_by) on public.offers to authenticated;

create table public.bids (
  want uuid not null references public.offers (id) on delete cascade,
  bidder uuid not null references public.profiles (id) on delete cascade,
  by_name text not null default '',
  price numeric not null check (price between 0 and 1000000),
  days int not null check (days between 1 and 365),
  note text not null default '' check (char_length(note) <= 300),
  picked boolean not null default false,
  created_at timestamptz not null default now(),
  primary key (want, bidder)
);
create index bids_bidder on public.bids (bidder, created_at desc);
alter table public.bids enable row level security;
-- An offer is seen by the person who made it and the person who asked. Everyone else sees only how many there are.
create policy "read bids" on public.bids for select to authenticated using (bidder = (select auth.uid()) or exists (select 1 from public.offers o where o.id = want and o.owner = (select auth.uid())));
create policy "take back own bid" on public.bids for delete to authenticated using (bidder = (select auth.uid()) and not picked);
revoke all on public.bids from anon, authenticated;
grant select, delete on public.bids to authenticated;   -- written only through the functions below

create function private.count_bids() returns trigger language plpgsql security definer set search_path = '' as $$
declare w uuid := case when tg_op = 'DELETE' then old.want else new.want end;
begin update public.offers set bids = (select count(*) from public.bids b where b.want = w) where id = w; return null; end $$;
create trigger count_bids after insert or delete on public.bids for each row execute function private.count_bids();

-- A want stays a want, and opening it again forgets who was picked.
create function private.check_want() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (old.kind = 'want') <> (new.kind = 'want') then raise exception 'kind cannot change' using errcode = 'P0001'; end if;
  if new.kind = 'want' and new.open and not old.open then update public.bids set picked = false where want = new.id and picked; end if;
  return new;
end $$;
create trigger check_want before update of kind, open on public.offers for each row execute function private.check_want();

create function private.bid_words(price numeric, days int) returns text language sql immutable set search_path = '' as $$
  select case when price = 0 then 'free' else '₹' || trim_scale(price)::text end || ', ready in ' || days || case when days = 1 then ' day' else ' days' end
$$;

-- Send an offer, or change it. It also opens the conversation, so the other person gets a message and a notification.
create function public.make_bid(w uuid, amount numeric, in_days int, words text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); o public.offers; again boolean; t text := btrim(coalesce(words, ''));
begin
  if me is null or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  select * into o from public.offers where id = w and kind = 'want' for update;
  if o.id is null or o.hidden then raise exception 'offer is gone' using errcode = 'P0001'; end if;
  if o.owner = me then raise exception 'this is your own offer' using errcode = 'P0001'; end if;
  if not o.open then raise exception 'want is closed' using errcode = 'P0001'; end if;
  if private.unfit(t) then raise exception 'unfit words' using errcode = 'P0001'; end if;
  again := exists (select 1 from public.bids b where b.want = w and b.bidder = me);
  if not again and (select count(*) from public.bids b where b.bidder = me and b.created_at > now() - interval '1 day') >= 30 then raise exception 'too many bids' using errcode = 'P0001'; end if;
  insert into public.bids (want, bidder, by_name, price, days, note) values (w, me, (select p.name from public.profiles p where p.id = me), amount, in_days, t)
    on conflict (want, bidder) do update set by_name = excluded.by_name, price = excluded.price, days = excluded.days, note = excluded.note, created_at = now();
  insert into public.messages (offer, buyer, sender, body) values (w, me, me, case when again then 'My new offer: ' else 'My offer: ' end || private.bid_words(amount, in_days) || '.' || case when t = '' then '' else E'\n' || t end);
end $$;

-- The person who asked picks one offer. The want closes and the picked person is told.
create function public.pick_bid(w uuid, who uuid) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); o public.offers; b public.bids;
begin
  if me is null or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  select * into o from public.offers where id = w and kind = 'want' and owner = me for update;
  if o.id is null then raise exception 'not allowed' using errcode = '42501'; end if;
  if not o.open then raise exception 'want is closed' using errcode = 'P0001'; end if;
  select * into b from public.bids where want = w and bidder = who;
  if b.want is null then raise exception 'bid is gone' using errcode = 'P0001'; end if;
  update public.offers set open = false where id = w;
  update public.bids set picked = (bidder = who) where want = w;
  insert into public.messages (offer, buyer, sender, body) values (w, who, me, 'I pick your offer: ' || private.bid_words(b.price, b.days) || '. Let us settle the details here.');
end $$;

create function private.bid_names() returns trigger language plpgsql security definer set search_path = '' as $$
begin update public.bids set by_name = new.name where bidder = new.id and by_name <> new.name; return null; end $$;
create trigger bid_names after update of name on public.profiles for each row when (old.name is distinct from new.name) execute function private.bid_names();

revoke all on function public.make_bid(uuid, numeric, int, text), public.pick_bid(uuid, uuid) from public, anon;
grant execute on function public.make_bid(uuid, numeric, int, text), public.pick_bid(uuid, uuid) to authenticated;
revoke all on function private.count_bids(), private.check_want(), private.bid_words(numeric, int), private.bid_names() from public, anon, authenticated;

-- Proofreading of study guides, messages between two people, and papers students add to a class.

create table public.guide_reviews (
  course text not null check (course ~ '^[A-Z]{2,6}[0-9]{3}[A-Z]?$'),
  person uuid not null references public.profiles (id) on delete cascade,
  as_a text not null check (as_a in ('student', 'teacher')),
  ok boolean not null,
  created_at timestamptz not null default now(),
  primary key (course, person)
);
alter table public.guide_reviews enable row level security;
revoke all on public.guide_reviews from anon, authenticated;

create table public.direct (
  id bigint generated always as identity primary key,
  a uuid not null references public.profiles (id) on delete cascade,
  b uuid not null references public.profiles (id) on delete cascade,
  sender uuid not null,
  about text not null default '' check (char_length(about) <= 120),
  body text not null check (char_length(body) between 1 and 1000),
  read boolean not null default false,
  created_at timestamptz not null default now(),
  check (a < b and sender in (a, b))
);
create index direct_pair on public.direct (a, b, id desc);
create index direct_b on public.direct (b);
create index direct_sender on public.direct (sender, created_at);
alter table public.direct enable row level security;
revoke all on public.direct from anon, authenticated;

create table private.direct_blocks (by uuid not null references public.profiles (id) on delete cascade, who uuid not null references public.profiles (id) on delete cascade, created_at timestamptz not null default now(), primary key (by, who));

create table public.class_papers (
  class text not null check (class ~ '^[a-z]{2,20}$'),
  year integer not null check (year between 1 and 6),
  code text not null check (code ~ '^[A-Z]{2,6}[0-9]{3}[A-Z]?$'),
  person uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (class, year, code)
);
alter table public.class_papers enable row level security;
revoke all on public.class_papers from anon, authenticated;
grant select, delete on public.class_papers to authenticated;
grant insert (class, year, code) on public.class_papers to authenticated;
create policy "read class papers" on public.class_papers for select to authenticated using (true);
create policy "add class papers" on public.class_papers for insert to authenticated with check (person = (select auth.uid()) and private.may_post());
create policy "remove own class papers" on public.class_papers for delete to authenticated using (person = (select auth.uid()) or private.is_admin());
create function private.check_paper() returns trigger language plpgsql security definer set search_path to '' as $$
begin
  if (select count(*) from public.class_papers where person = new.person) >= 20 then raise exception 'too many papers' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger check_paper before insert on public.class_papers for each row execute function private.check_paper();

-- One may write first to somebody who chose to be seen, who proofreads a guide, or who runs the app. Everybody may answer.
create function private.may_write_to(other uuid) returns boolean language sql stable security definer set search_path to '' as $$
  select other <> (select auth.uid()) and private.may_post()
    and not exists (select 1 from private.direct_blocks k where (k.by = other and k.who = (select auth.uid())) or (k.by = (select auth.uid()) and k.who = other))
    and exists (select 1 from public.profiles p where p.id = other and p.ready and not p.blocked and (p.seen_as = 'public' or p.admin or private.is_admin()
      or exists (select 1 from public.guide_reviews r where r.person = other)
      or exists (select 1 from public.direct d where d.sender = other and d.a = least(other, (select auth.uid())) and d.b = greatest(other, (select auth.uid())))))
$$;

create function public.dm_send(other uuid, words text, regarding text default '') returns bigint language plpgsql security definer set search_path to '' as $$
declare me uuid := (select auth.uid()); n bigint;
begin
  if me is null or not private.may_write_to(other) then raise exception 'cannot write to this person' using errcode = 'P0001'; end if;
  if (select count(*) from public.direct where sender = me and created_at > now() - interval '1 hour') >= 60 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  if not exists (select 1 from public.direct where a = least(me, other) and b = greatest(me, other))
    and (select count(distinct case when d.a = me then d.b else d.a end) from public.direct d where d.sender = me and d.created_at > now() - interval '1 day') >= 15 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  insert into public.direct (a, b, sender, about, body) values (least(me, other), greatest(me, other), me, left(btrim(coalesce(regarding, '')), 120), left(btrim(words), 1000)) returning id into n;
  return n;
end $$;

create function public.dm_list() returns table (other uuid, name text, line text, body text, mine boolean, at timestamptz, unread integer) language sql stable security definer set search_path to '' as $$
  with me as (select (select auth.uid()) id), m as (select d.*, case when d.a = me.id then d.b else d.a end o from public.direct d, me where me.id in (d.a, d.b)),
    l as (select distinct on (m.o) m.* from m order by m.o, m.id desc)
  select l.o, p.name, private.line(p), l.body, l.sender = me.id, l.created_at, (select count(*)::int from m where m.o = l.o and m.sender = l.o and not m.read)
  from l join public.profiles p on p.id = l.o cross join me order by l.id desc limit 200
$$;

-- The conversation with one person. Opening it marks what they wrote as read.
create function public.dm_with(other uuid) returns jsonb language plpgsql security definer set search_path to '' as $$
declare me uuid := (select auth.uid()); p public.profiles; l jsonb;
begin
  if me is null then return null; end if;
  select jsonb_agg(jsonb_build_object('id', x.id, 'mine', x.sender = me, 'about', x.about, 'body', x.body, 'at', x.created_at) order by x.id) into l from (select * from public.direct where a = least(me, other) and b = greatest(me, other) order by id desc limit 300) x;
  if l is null and not private.may_write_to(other) then return null; end if;
  update public.direct set read = true where a = least(me, other) and b = greatest(me, other) and sender = other and not read;
  select * into p from public.profiles where id = other;
  return jsonb_build_object('name', p.name, 'line', private.line(p), 'can', private.may_write_to(other), 'blocked', exists (select 1 from private.direct_blocks where by = me and who = other), 'list', coalesce(l, '[]'));
end $$;

create function public.dm_block(other uuid, yes boolean) returns void language plpgsql security definer set search_path to '' as $$
begin
  if (select auth.uid()) is null then raise exception 'sign in'; end if;
  if yes then insert into private.direct_blocks (by, who) values ((select auth.uid()), other) on conflict do nothing;
  else delete from private.direct_blocks where by = (select auth.uid()) and who = other; end if;
end $$;

create function public.dm_unread() returns integer language sql stable security definer set search_path to '' as $$
  select count(*)::int from public.direct where (select auth.uid()) in (a, b) and sender <> (select auth.uid()) and not read
$$;

-- "sure" is true only for a teacher whose account was confirmed; anyone else is shown as what they say they are.
create function public.guide_checks(c text) returns jsonb language sql stable security definer set search_path to '' as $$
  select jsonb_build_object(
    'ok', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'line', private.line(p), 'as_a', r.as_a, 'sure', p.role = 'teacher' and p.confirmed, 'me', p.id = (select auth.uid())) order by r.created_at) from public.guide_reviews r join public.profiles p on p.id = r.person where r.course = c and r.ok and not p.blocked), '[]'),
    'changes', (select count(*) from public.guide_reviews r where r.course = c and not r.ok),
    'mine', (select r.ok from public.guide_reviews r where r.course = c and r.person = (select auth.uid())))
  where (select auth.uid()) is not null
$$;

-- What somebody wants changed goes to the person who runs the app, as a message.
create function public.guide_check(c text, who_as text, yes boolean, words text default '') returns void language plpgsql security definer set search_path to '' as $$
declare me uuid := (select auth.uid()); boss uuid;
begin
  if me is null or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if not yes and char_length(btrim(words)) < 3 then raise exception 'say what to change' using errcode = 'P0001'; end if;
  insert into public.guide_reviews (course, person, as_a, ok) values (c, me, who_as, yes)
    on conflict (course, person) do update set as_a = excluded.as_a, ok = excluded.ok, created_at = now();
  if not yes then
    select id into boss from public.profiles where admin and not blocked order by created_at limit 1;
    if boss is not null and boss <> me then
      if (select count(*) from public.direct where sender = me and created_at > now() - interval '1 hour') >= 60 then raise exception 'too many messages' using errcode = 'P0001'; end if;
      insert into public.direct (a, b, sender, about, body) values (least(me, boss), greatest(me, boss), me, 'Change in ' || c || ', from a ' || who_as, left(btrim(words), 1000));
    end if;
  end if;
end $$;

create function private.push_direct() returns trigger language plpgsql security definer set search_path to '' as $$
begin
  if exists (select 1 from public.push_subs where person = case when new.sender = new.a then new.b else new.a end) then perform private.push_out('direct', new.id::text, 0); end if;
  return null;
end $$;
create trigger push_direct after insert on public.direct for each row execute function private.push_direct();

alter function public.push_job(text, text, integer) rename to push_job_before_direct;
alter function public.push_job_before_direct(text, text, integer) set schema private;
create function public.push_job(what text, row_id text, page integer) returns jsonb language sql stable security definer set search_path to '' as $$
  select case when what = 'direct' then (select jsonb_build_object('title', 'Message from ' || coalesce(nullif(p.name, ''), 'someone'), 'body', coalesce(nullif(d.about, ''), 'Tap to read it'), 'url', '#chats/p.' || d.sender, 'tag', 'p.' || d.sender,
      'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = case when d.sender = d.a then d.b else d.a end))
    from public.direct d join public.profiles p on p.id = d.sender where d.id::text = row_id)
  else private.push_job_before_direct(what, row_id, page) end
$$;
revoke all on function public.push_job(text, text, integer) from public, anon, authenticated;
grant execute on function public.push_job(text, text, integer) to service_role;

revoke all on function private.check_paper(), private.may_write_to(uuid), private.push_direct() from public, anon;
revoke all on function public.dm_send(uuid, text, text), public.dm_list(), public.dm_with(uuid), public.dm_block(uuid, boolean), public.dm_unread(), public.guide_checks(text), public.guide_check(text, text, boolean, text) from public, anon;
grant execute on function public.dm_send(uuid, text, text), public.dm_list(), public.dm_with(uuid), public.dm_block(uuid, boolean), public.dm_unread(), public.guide_checks(text), public.guide_check(text, text, boolean, text) to authenticated;

-- Hostel groups, societies, groups that let people in one by one, and faces next to names.
alter table public.spaces drop constraint if exists spaces_kind_check, drop constraint if exists spaces_purpose_check;
alter table public.spaces
  add constraint spaces_kind_check check (kind in ('campus', 'class', 'batch', 'department', 'college', 'alumni', 'teachers', 'retired', 'staff', 'made', 'hostel')),
  add constraint spaces_purpose_check check (purpose in ('', 'study', 'project', 'research', 'help', 'society', 'friends', 'sport')),
  add column gate boolean not null default false;   -- somebody inside has to let a person in
create table public.space_asks (space uuid not null references public.spaces(id) on delete cascade, person uuid not null references public.profiles(id) on delete cascade, created_at timestamptz not null default now(), primary key (space, person));
create index space_asks_person on public.space_asks (person);
alter table public.space_asks enable row level security;   -- no policy: only the functions below read and write it
revoke all on public.space_asks from anon, authenticated;

insert into public.spaces (key, kind, name, gate)
select 'hostel:' || k, 'hostel', n, g from (values
  ('gandhi','Gandhi Bhawan',true),('subhash','Subhash Bhawan',true),('sarojini','Sarojini Bhawan',true),('kasturba','Kasturba Bhawan',true),('ambedkar','Ambedkar Bhawan',true),('saraswati','Saraswati Bhawan',true),
  ('mandakini-1','Mandakini Bhawan I',true),('mandakini-2','Mandakini Bhawan II',true),('yamunotri','Yamunotri Bhawan',true),('gangotri','Gangotri Bhawan',true),('golden-jubilee','Golden Jubilee Bhawan',true),('acharya','Acharya Bhawan',true),
  ('chitranjan-1','Chitranjan Bhawan I',false),('chitranjan-2','Chitranjan Bhawan II',false),('nehru','Nehru Bhawan',false),('pant','Pant Bhawan',false),('shastri','Shastri Bhawan',false),('vivekanand','Vivekanand Bhawan',false),
  ('vishvesharya','Vishvesharya Bhawan',false),('silver-jubilee','Silver Jubilee Bhawan',false),('patel','Patel Bhawan',false),('tagore','Tagore Bhawan',false),('shivalik','Shivalik Bhawan',false),('meenakshi','Meenakshi Bhawan',false),
  ('bipin-rawat','General Bipin Singh Rawat Bhawan',false)) v(k, n, g) on conflict (key) do nothing;
insert into public.spaces (key, kind, name, purpose, about)
select 'society:' || k, 'made', n, 'society', a from (values
  ('veterinary','Veterinary Society','Culture, literature and sports, College of Veterinary and Animal Sciences.'),
  ('kaizen-vet','Kaizen Vet Society','Speaking, writing and interviews.'),
  ('cbsh','CBSH Society','College of Basic Sciences and Humanities.'),
  ('agriculture','Agriculture Society','College of Agriculture.'),
  ('engineering','Engineering and Technology Society','College of Technology.'),
  ('robotics','The Robotics Club','Robots, code and competitions.'),
  ('media-cabm','Media Cell, CABM','College of Agribusiness Management.'),
  ('ncc-air','NCC Air Wing','Cadets of the air squadron.'),
  ('nss','NSS','National Service Scheme volunteers.')) v(k, n, a) on conflict (key) do nothing;

-- As before; a hostel group is also one that a person joins, so changing your studies does not take you out of it.
create or replace function private.stays(k text) returns boolean language sql immutable set search_path = '' as $$ select k in ('made', 'hostel') $$;
do $$ declare d text; begin
  select pg_get_functiondef('private.place()'::regprocedure) into d;
  if position('x.kind <> ''made''' in d) = 0 then raise exception 'place() is not as expected'; end if;
  execute replace(d, 'x.kind <> ''made''', 'not private.stays(x.kind)');
end $$;

-- Who may let people in: the one who started the group; in a hostel, anybody inside; and in a hostel or a society without an owner, the people who run the app.
create function private.may_let(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.spaces x where x.id = s and x.gate and (x.owner = (select auth.uid()) or (x.kind = 'hostel' and (private.in_space(s) or private.is_admin())) or (x.owner is null and private.is_admin())))
$$;

create function public.open_groups() returns table (id uuid, key text, kind text, name text, purpose text, about text, people bigint, joined boolean, asked boolean, mine boolean, gate boolean, by_name text)
language sql stable security definer set search_path = '' as $$
  select s.id, case when s.key like 'made:%' then '' else s.key end, s.kind, s.name, s.purpose, s.about, (select count(*) from public.space_members m where m.space = s.id),
    exists (select 1 from public.space_members m where m.space = s.id and m.person = (select auth.uid())), exists (select 1 from public.space_asks a where a.space = s.id and a.person = (select auth.uid())),
    coalesce(s.owner = (select auth.uid()), false), s.gate, coalesce(p.name, '')
  from public.spaces s left join public.profiles p on p.id = s.owner
  where private.stays(s.kind) and private.may_post() order by 7 desc, s.created_at desc limit 500
$$;

drop function public.join_group(uuid);
create function public.join_group(s uuid) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); x public.spaces;
begin
  select * into x from public.spaces where id = s;
  if not private.may_post() or x.id is null or not private.stays(x.kind) then raise exception 'not allowed' using errcode = '42501'; end if;
  if exists (select 1 from public.space_members where space = s and person = me) then return 'in'; end if;
  if x.kind = 'hostel' then
    if not exists (select 1 from public.profiles where id = me and role = 'student') then raise exception 'students only' using errcode = 'P0001'; end if;
    delete from public.space_asks a using public.spaces h where h.id = a.space and h.kind = 'hostel' and a.person = me and a.space <> s;
    if not x.gate then delete from public.space_members m using public.spaces h where h.id = m.space and h.kind = 'hostel' and m.person = me; end if;
  end if;
  if x.gate then
    if (select count(*) from public.space_asks where person = me) >= 10 then raise exception 'too many asks' using errcode = 'P0001'; end if;
    insert into public.space_asks (space, person) values (s, me) on conflict do nothing; return 'asked';
  end if;
  insert into public.space_members (space, person) values (s, me) on conflict do nothing; return 'in';
end $$;

create function public.group_asks() returns table (space uuid, group_name text, person uuid, name text, line text, icon text) language sql stable security definer set search_path = '' as $$
  select a.space, s.name, p.id, p.name, private.line(p), p.icon from public.space_asks a join public.spaces s on s.id = a.space join public.profiles p on p.id = a.person
  where not p.blocked and private.may_let(a.space) order by a.created_at limit 200
$$;
create function public.group_let(s uuid, who uuid, yes boolean) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.may_let(s) or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.space_asks where space = s and person = who; if not found then return; end if;
  if yes then
    if (select kind from public.spaces where id = s) = 'hostel' then delete from public.space_members m using public.spaces h where h.id = m.space and h.kind = 'hostel' and m.person = who; end if;
    insert into public.space_members (space, person) values (s, who) on conflict do nothing;
  end if;
end $$;
create or replace function public.leave_group(s uuid) returns void language sql security definer set search_path = '' as $$
  with gone as (delete from public.space_asks where space = s and person = (select auth.uid()))
  delete from public.space_members m using public.spaces x where x.id = m.space and private.stays(x.kind) and m.space = s and m.person = (select auth.uid())
$$;

drop function public.start_group(text, text, text);
create function public.start_group(title text, why text, about_it text, closed boolean default false) returns uuid language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); s uuid; t text := btrim(regexp_replace(title, '\s+', ' ', 'g'));
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if char_length(t) not between 3 and 60 or why not in ('study', 'project', 'research', 'help', 'society', 'friends', 'sport') then raise exception 'not valid' using errcode = '22023'; end if;
  if (select count(*) from public.spaces where owner = me and created_at > now() - interval '1 day') >= 5 then raise exception 'too many groups' using errcode = 'P0001'; end if;
  insert into public.spaces (key, kind, name, purpose, about, owner, gate) values ('made:' || gen_random_uuid(), 'made', t, why, left(btrim(about_it), 240), me, coalesce(closed, false)) returning id into s;
  insert into public.space_members (space, person) values (s, me);
  return s;
end $$;

-- The pictures of people whose name I can already see: public people, those who wrote in a group of mine, those I write with, and sellers.
create function public.faces(who uuid[]) returns table (id uuid, icon text) language sql stable security definer set search_path = '' as $$
  select p.id, p.icon from public.profiles p, (select (select auth.uid()) id) me
  where private.may_post() and p.id = any (who[1:200]) and p.icon <> '' and p.ready and not p.blocked and (p.id = me.id or p.seen_as = 'public'
    or exists (select 1 from public.posts q join public.space_members m on m.space = q.space and m.person = me.id where q.author = p.id and not q.hidden)
    or exists (select 1 from public.direct d where d.a = least(p.id, me.id) and d.b = greatest(p.id, me.id))
    or exists (select 1 from public.messages g where (g.buyer = p.id and g.seller = me.id) or (g.seller = p.id and g.buyer = me.id))
    or exists (select 1 from public.offers o where o.owner = p.id and o.open and not o.hidden))
$$;

revoke all on function private.stays(text), private.may_let(uuid) from public, anon, authenticated;
revoke all on function public.open_groups(), public.join_group(uuid), public.group_asks(), public.group_let(uuid, uuid, boolean), public.start_group(text, text, text, boolean), public.faces(uuid[]) from public, anon;
grant execute on function public.open_groups(), public.join_group(uuid), public.group_asks(), public.group_let(uuid, uuid, boolean), public.start_group(text, text, text, boolean), public.faces(uuid[]) to authenticated;

-- Course outlines and old question papers that students give. The files are private: only people who are logged in and ready can open them.
create table public.study_papers (
  id uuid primary key default gen_random_uuid(),
  code text not null check (code ~ '^[A-Z0-9/&-]{4,24}$'),
  kind text not null check (kind in ('outline', 'paper')),
  exam text not null default '' check (exam in ('', 'end', 'mid', 'prefinal', 'quiz')),
  year integer check (year between 2000 and 2100),          -- the year the academic year began: 2025 means 2025-26
  body text not null default '' check (char_length(body) <= 20000),
  files text[] not null default '{}' check (cardinality(files) <= 6),
  person uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  by_name text not null default '',
  hidden boolean not null default false,
  created_at timestamptz not null default now(),
  check (cardinality(files) > 0 or char_length(body) >= 20),
  check ((kind = 'outline' and exam = '') or (kind = 'paper' and exam <> '' and year is not null))
);
create index study_papers_code on public.study_papers (code, created_at desc);
create index study_papers_person on public.study_papers (person);
create table public.study_reports (
  paper uuid not null references public.study_papers (id) on delete cascade,
  person uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (paper, person)
);
create index study_reports_person on public.study_reports (person);
alter table public.study_papers enable row level security;
alter table public.study_reports enable row level security;
revoke all on public.study_papers, public.study_reports from anon, authenticated;
grant select, delete on public.study_papers to authenticated;
grant insert (code, kind, exam, year, body, files) on public.study_papers to authenticated;
grant insert (paper) on public.study_reports to authenticated;
create policy "read study papers" on public.study_papers for select to authenticated using ((select private.may_post()) and (not hidden or person = (select auth.uid()) or (select private.is_admin())));
create policy "give study papers" on public.study_papers for insert to authenticated with check (person = (select auth.uid()) and (select private.may_post()));
create policy "take back study papers" on public.study_papers for delete to authenticated using (person = (select auth.uid()) or (select private.is_admin()));
create policy "report study papers" on public.study_reports for insert to authenticated with check (person = (select auth.uid()) and (select private.may_post()));

create function private.check_study() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  select name into new.by_name from public.profiles where id = new.person;
  if exists (select 1 from unnest(new.files) f where f !~ ('^' || new.person::text || '/[0-9a-z]{8,40}\.(jpg|png|pdf)$')) then raise exception 'not your file' using errcode = 'P0001'; end if;
  if new.body ~ '(^|[^0-9])[6-9]([ -]?[0-9]){9}([^0-9]|$)' then raise exception 'phone number in paper' using errcode = 'P0001'; end if;
  if private.unfit(new.body) then raise exception 'unfit words' using errcode = 'P0001'; end if;
  -- An end-term paper of the running year is not a previous paper until those exams are over (the last one is on 13 January 2027).
  if new.kind = 'paper' and (new.year > 2026 or (new.exam = 'end' and new.year = 2026 and now() < '2027-01-20')) then raise exception 'exam not over' using errcode = 'P0001'; end if;
  if (select count(*) from public.study_papers where person = new.person and created_at > now() - interval '1 day') >= 20 then raise exception 'too many study papers' using errcode = 'P0001'; end if;
  return new;
end $$;
create trigger check_study before insert on public.study_papers for each row execute function private.check_study();
create function private.after_study_report() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.study_reports where paper = new.paper) >= 3 then update public.study_papers set hidden = true where id = new.paper; end if;
  return null;
end $$;
create trigger after_study_report after insert on public.study_reports for each row execute function private.after_study_report();
revoke all on function private.check_study(), private.after_study_report() from public, anon, authenticated;

-- How many outlines and old papers there are for each course.
create function public.study_have() returns table (code text, outlines bigint, papers bigint) language sql stable security invoker set search_path = '' as $$
  select s.code, count(*) filter (where s.kind = 'outline'), count(*) filter (where s.kind = 'paper') from public.study_papers s where not s.hidden group by s.code
$$;
revoke all on function public.study_have() from public, anon;
grant execute on function public.study_have() to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('study', 'study', false, 8000000, array['image/jpeg', 'image/png', 'application/pdf']);
create policy "give own study files" on storage.objects for insert to authenticated with check (bucket_id = 'study' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_post());
create policy "open study files" on storage.objects for select to authenticated using (bucket_id = 'study' and ((storage.foldername(name))[1] = (select auth.uid())::text or exists (select 1 from public.study_papers p where name = any (p.files))));
create policy "delete own study files" on storage.objects for delete to authenticated using (bucket_id = 'study' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.is_admin()));

-- A student says once: ID number, joining year, woman or man, and hostel, with a photo of the ID card. The card is private: only the student and
-- the people who run the app can open it, and it is deleted when it has been looked at. Hostel groups then hold women or men only.
alter table public.spaces add column sex text not null default '' check (sex in ('', 'f', 'm'));
insert into public.spaces (key, kind, name, gate) values ('hostel:mandakini-3', 'hostel', 'Mandakini Bhawan III', true) on conflict (key) do nothing;
update public.spaces set sex = case when key = 'hostel:acharya' then '' when gate then 'f' else 'm' end where kind = 'hostel';

create table public.student_ids (
  person uuid primary key references public.profiles(id) on delete cascade,
  num text not null check (num ~ '^[0-9]{4,7}$'), joined integer not null check (joined between 2015 and 2035), sex text not null check (sex in ('f', 'm')), lateral_entry boolean not null default false,
  space uuid references public.spaces(id) on delete set null, card text not null default '', state text not null default 'waiting' check (state in ('waiting', 'ok', 'no')), why text not null default '' check (char_length(why) <= 120),
  created_at timestamptz not null default now(), decided_at timestamptz);
create index student_ids_num on public.student_ids (num); create index student_ids_space on public.student_ids (space); create index student_ids_state on public.student_ids (state, created_at);
alter table public.student_ids enable row level security;   -- no policy: only the functions below read and write it
revoke all on public.student_ids from anon, authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('cards', 'cards', false, 3000000, array['image/jpeg']);
create policy "give own card" on storage.objects for insert to authenticated with check (bucket_id = 'cards' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_post());
create policy "open own card or as admin" on storage.objects for select to authenticated using (bucket_id = 'cards' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.is_admin()));
create policy "delete own card or as admin" on storage.objects for delete to authenticated using (bucket_id = 'cards' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.is_admin()));

-- Puts a person into one hostel, and out of the others.
create function private.into_hostel(who uuid, h uuid) returns void language sql security definer set search_path = '' as $$
  delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = who;
  delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = who and m.space <> h;
  insert into public.space_members (space, person) values (h, who) on conflict do nothing;
$$;
create function private.fits_hostel(h uuid, s text) returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.spaces where id = h and kind = 'hostel' and sex in ('', s)) $$;

create function public.id_save(num text, joined integer, sex text, lateral_entry boolean, hostel uuid, card text) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); was public.student_ids; same boolean; st text;
begin
  if not private.may_post() or not exists (select 1 from public.profiles where id = me and role = 'student') then raise exception 'students only' using errcode = 'P0001'; end if;
  if not private.fits_hostel(hostel, id_save.sex) then raise exception 'not valid' using errcode = '22023'; end if;
  select * into was from public.student_ids i where i.person = me;
  same := was.person is not null and was.num = id_save.num and was.joined = id_save.joined and was.sex = id_save.sex and was.state <> 'no';
  if coalesce(card, '') = '' then if not same then raise exception 'card missing' using errcode = 'P0001'; end if;
  elsif card !~ ('^' || me || '/[0-9a-z]{1,40}\.jpg$') then raise exception 'not valid' using errcode = '22023'; end if;
  st := case when same and coalesce(card, '') = '' then was.state else 'waiting' end;
  if st = 'waiting' and not exists (select 1 from public.student_ids i where i.state = 'waiting' and i.person <> me) and exists (select 1 from public.push_subs s join public.profiles p on p.id = s.person where p.admin) then perform private.push_out('card', 'x', 0); end if;
  insert into public.student_ids as i (person, num, joined, sex, lateral_entry, space, card, state) values (me, id_save.num, id_save.joined, id_save.sex, coalesce(id_save.lateral_entry, false), hostel, coalesce(card, ''), st)
    on conflict (person) do update set num = excluded.num, joined = excluded.joined, sex = excluded.sex, lateral_entry = excluded.lateral_entry, space = excluded.space, card = case when excluded.card = '' then i.card else excluded.card end, state = excluded.state, why = '', created_at = now();
  -- A men's hostel opens at once; a women's hostel opens when the card is checked or somebody who lives there lets the person in.
  if st = 'ok' or not (select gate from public.spaces where id = hostel) then perform private.into_hostel(me, hostel);
  elsif not private.in_space(hostel) then
    delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = me;
    delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = me;
    insert into public.space_asks (space, person) values (hostel, me) on conflict do nothing;
  end if;
  return st;
end $$;
create function public.id_mine() returns table (num text, joined integer, sex text, lateral_entry boolean, hostel uuid, hostel_name text, state text, why text, inside boolean) language sql stable security definer set search_path = '' as $$
  select i.num, i.joined, i.sex, i.lateral_entry, i.space, coalesce(s.name, ''), i.state, i.why, private.in_space(i.space) from public.student_ids i left join public.spaces s on s.id = i.space where i.person = (select auth.uid())
$$;
create function public.id_list() returns table (person uuid, name text, line text, num text, joined integer, sex text, lateral_entry boolean, hostel_name text, card text, twin boolean, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), i.num, i.joined, i.sex, i.lateral_entry, coalesce(s.name, ''), i.card, exists (select 1 from public.student_ids o where o.num = i.num and o.person <> i.person), i.created_at
  from public.student_ids i join public.profiles p on p.id = i.person left join public.spaces s on s.id = i.space where i.state = 'waiting' and private.is_admin() order by i.sex, i.created_at limit 100
$$;
create function public.id_counts() returns table (joined integer, sex text, hostel_name text, n bigint, checked bigint) language sql stable security definer set search_path = '' as $$
  select i.joined, i.sex, coalesce(s.name, ''), count(*), count(*) filter (where i.state = 'ok') from public.student_ids i left join public.spaces s on s.id = i.space where private.is_admin() and i.state <> 'no' group by 1, 2, 3 order by 1 desc, 2, 3
$$;
-- Gives back the address of the card, so that the file can be deleted at once.
create function public.id_decide(who uuid, yes boolean, reason text) returns text language plpgsql security definer set search_path = '' as $$
declare i public.student_ids;
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  select * into i from public.student_ids x where x.person = who for update; if i.person is null then return ''; end if;
  update public.student_ids x set state = case when yes then 'ok' else 'no' end, why = case when yes then '' else left(btrim(coalesce(reason, '')), 120) end, card = '', decided_at = now() where x.person = who;
  if yes and i.space is not null then perform private.into_hostel(who, i.space);
  elsif not yes then
    delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = who;
    delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = who;
  end if;
  if exists (select 1 from public.push_subs where person = who) then perform private.push_out('cardback', who::text, 0); end if;
  return i.card;
end $$;

-- Hostels now need the student ID first, and fit women or men.
create or replace function public.join_group(s uuid) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); x public.spaces; i public.student_ids;
begin
  select * into x from public.spaces where id = s;
  if not private.may_post() or x.id is null or not private.stays(x.kind) then raise exception 'not allowed' using errcode = '42501'; end if;
  if exists (select 1 from public.space_members where space = s and person = me) then return 'in'; end if;
  if x.kind = 'hostel' then
    if not exists (select 1 from public.profiles where id = me and role = 'student') then raise exception 'students only' using errcode = 'P0001'; end if;
    select * into i from public.student_ids where person = me;
    if i.person is null or i.state = 'no' then raise exception 'id first' using errcode = 'P0001'; end if;
    if not private.fits_hostel(s, i.sex) then raise exception 'not allowed' using errcode = '42501'; end if;
    perform public.id_save(i.num, i.joined, i.sex, i.lateral_entry, s, '');
    return case when exists (select 1 from public.space_members where space = s and person = me) then 'in' else 'asked' end;
  end if;
  if x.gate then
    if (select count(*) from public.space_asks where person = me) >= 10 then raise exception 'too many asks' using errcode = 'P0001'; end if;
    insert into public.space_asks (space, person) values (s, me) on conflict do nothing; return 'asked';
  end if;
  insert into public.space_members (space, person) values (s, me) on conflict do nothing; return 'in';
end $$;

drop function public.open_groups();
create function public.open_groups() returns table (id uuid, key text, kind text, name text, purpose text, about text, people bigint, joined boolean, asked boolean, mine boolean, gate boolean, by_name text, sex text)
language sql stable security definer set search_path = '' as $$
  select s.id, case when s.key like 'made:%' then '' else s.key end, s.kind, s.name, s.purpose, s.about, (select count(*) from public.space_members m where m.space = s.id),
    exists (select 1 from public.space_members m where m.space = s.id and m.person = (select auth.uid())), exists (select 1 from public.space_asks a where a.space = s.id and a.person = (select auth.uid())),
    coalesce(s.owner = (select auth.uid()), false), s.gate, coalesce(p.name, ''), s.sex
  from public.spaces s left join public.profiles p on p.id = s.owner left join public.student_ids i on i.person = (select auth.uid())
  where private.stays(s.kind) and private.may_post() and (s.sex = '' or i.sex is null or s.sex = i.sex) order by 7 desc, s.created_at desc limit 500
$$;

-- Notifications: to the people who run the app when the first card waits, and to the student when it has been looked at.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_cards;
create function public.push_job(what text, row_id text, page integer) returns jsonb language sql stable security definer set search_path = '' as $$
  select case what
    when 'card' then (select jsonb_build_object('title', 'Student IDs are waiting', 'body', 'Look at them, so that hostel groups open.', 'url', '#ids', 'tag', 'ids',
      'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s join public.profiles a on a.id = s.person where a.admin)))
    when 'cardback' then (select jsonb_build_object('title', case when i.state = 'ok' then 'Your hostel group is open' else 'Your student ID needs another look' end, 'body', case when i.state = 'ok' then coalesce(h.name, 'Tap to see it') else coalesce(nullif(i.why, ''), 'Tap to send it again') end, 'url', case when i.state = 'ok' then '#groups' else '#id' end, 'tag', 'myid',
      'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = i.person)) from public.student_ids i left join public.spaces h on h.id = i.space where i.person::text = row_id)
    else private.push_job_before_cards(what, row_id, page) end
$$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_cards(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

revoke all on function private.into_hostel(uuid, uuid), private.fits_hostel(uuid, text) from public, anon, authenticated;
revoke all on function public.id_save(text, integer, text, boolean, uuid, text), public.id_mine(), public.id_list(), public.id_counts(), public.id_decide(uuid, boolean, text), public.open_groups() from public, anon;
grant execute on function public.id_save(text, integer, text, boolean, uuid, text), public.id_mine(), public.id_list(), public.id_counts(), public.id_decide(uuid, boolean, text), public.open_groups() to authenticated;

-- The team that runs the app: one owner, and people with powers. Every decision is written down.
-- Powers: posts (held posts, photos, offers, reports), people (confirm teachers and staff), news (notices, surveys), ids_m (student ID cards of men).
-- Cards of women are opened by nobody on the team, the owner included: only by the woman who looks after that hostel's group.
create table public.team (person uuid primary key references public.profiles(id) on delete cascade, title text not null default '' check (char_length(title) <= 60), owner boolean not null default false,
  powers text[] not null default '{}' check (powers <@ array['posts', 'people', 'news', 'ids_m']), told boolean not null default false, created_at timestamptz not null default now());
create unique index team_one_owner on public.team (owner) where owner;
create table public.team_invites (email text primary key check (email = lower(btrim(email)) and email ~ '^[^@ ]+@[^@ ]+\.[^@ ]+$'), title text not null default '' check (char_length(title) <= 60), powers text[] not null check (powers <@ array['posts', 'people', 'news', 'ids_m']), created_at timestamptz not null default now());
create table public.team_log (id bigint generated always as identity primary key, actor uuid references public.profiles(id) on delete set null, what text not null, about text not null default '', created_at timestamptz not null default now());
create index team_log_actor on public.team_log (actor);
alter table public.team enable row level security; alter table public.team_invites enable row level security; alter table public.team_log enable row level security;   -- no policies: only the functions below
revoke all on public.team, public.team_invites, public.team_log from anon, authenticated;
insert into public.team (person, owner, told) select id, true, true from public.profiles where admin order by created_at limit 1;
insert into public.team (person, powers, told) select id, array['posts', 'people', 'news', 'ids_m'], true from public.profiles where admin on conflict (person) do nothing;

-- One or more people who look after a group: they let people in, take out messages and people, and in a hostel they check the ID cards.
create table public.space_admins (space uuid not null references public.spaces(id) on delete cascade, person uuid not null references public.profiles(id) on delete cascade, by uuid references public.profiles(id) on delete set null, created_at timestamptz not null default now(), primary key (space, person));
create index space_admins_person on public.space_admins (person); create index space_admins_by on public.space_admins (by);
alter table public.space_admins enable row level security; revoke all on public.space_admins from anon, authenticated;
create function private.keeps(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.space_admins a join public.space_members m on m.space = a.space and m.person = a.person join public.profiles x on x.id = a.person where a.space = s and a.person = (select auth.uid()) and not x.blocked)
$$;

create function private.can(p text) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team t join public.profiles x on x.id = t.person where t.person = (select auth.uid()) and x.admin and not x.blocked and (t.owner and p <> 'ids_f' or p = any (t.powers)))
$$;
-- Whose card may I check: a man's with the power for it, anybody's in the hostel that I look after.
create function private.may_check(h uuid, s text) returns boolean language sql stable security definer set search_path = '' as $$ select private.can('ids_' || s) or (private.keeps(h) and exists (select 1 from public.spaces x where x.id = h and x.kind = 'hostel')) $$;
create function private.is_owner() returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.team t join public.profiles x on x.id = t.person where t.person = (select auth.uid()) and t.owner and x.admin and not x.blocked) $$;
create function private.note(what text, about text) returns void language sql security definer set search_path = '' as $$ insert into public.team_log (actor, what, about) select (select auth.uid()), what, left(about, 160) $$;

-- What was open to every admin now asks for the power it needs.
do $$ declare r record; d text; begin
  for r in select * from (values ('talk_ok', 'posts'), ('close_group', 'posts'), ('held_list', 'posts'), ('held_decide', 'posts'), ('held_words', 'posts'), ('held_word', 'posts'), ('talk_list', 'posts'), ('talk_drop', 'posts'), ('sees', 'posts'), ('may_confirm', 'people'), ('audience_size', 'news'), ('survey_results', 'news')) v(f, p) loop
    for d in select pg_get_functiondef(p.oid) from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname in ('public', 'private') and p.proname = r.f loop
      if position('private.is_admin()' in d) = 0 then raise exception '% is not as expected', r.f; end if;
      execute replace(d, 'private.is_admin()', format('private.can(%L)', r.p));
    end loop;
  end loop;
  for r in select schemaname, tablename, policyname, qual, with_check, case when tablename in ('notices', 'surveys') then 'news' else 'posts' end p from pg_policies where coalesce(qual, '') || coalesce(with_check, '') like '%private.is_admin()%' and policyname not like '%card%' loop
    execute format('alter policy %I on %I.%I', r.policyname, r.schemaname, r.tablename) || coalesce(' using (' || replace(r.qual, 'private.is_admin()', format('private.can(%L)', r.p)) || ')', '') || coalesce(' with check (' || replace(r.with_check, 'private.is_admin()', format('private.can(%L)', r.p)) || ')', '');
  end loop;
end $$;

-- Cards of women and cards of men are two different powers.
create function private.may_see_card(path text) returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.student_ids i where i.card = path and i.card <> '' and private.may_check(i.space, i.sex)) $$;
drop policy "open own card or as admin" on storage.objects; drop policy "delete own card or as admin" on storage.objects;
create policy "open own card or with the power" on storage.objects for select to authenticated using (bucket_id = 'cards' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.may_see_card(name)));
create function private.checks() returns boolean language sql stable security definer set search_path = '' as $$ select private.can('ids_m') or exists (select 1 from public.space_admins a join public.spaces x on x.id = a.space where a.person = (select auth.uid()) and x.kind = 'hostel') $$;
create policy "delete own card or with the power" on storage.objects for delete to authenticated using (bucket_id = 'cards' and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.checks())));
create or replace function public.id_list() returns table (person uuid, name text, line text, num text, joined integer, sex text, lateral_entry boolean, hostel_name text, card text, twin boolean, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), i.num, i.joined, i.sex, i.lateral_entry, coalesce(s.name, ''), i.card, exists (select 1 from public.student_ids o where o.num = i.num and o.person <> i.person), i.created_at
  from public.student_ids i join public.profiles p on p.id = i.person left join public.spaces s on s.id = i.space where i.state = 'waiting' and private.may_check(i.space, i.sex) order by i.sex, i.created_at limit 100
$$;
do $$ declare d text; begin
  select pg_get_functiondef('public.id_decide(uuid, boolean, text)'::regprocedure) into d;
  if position('if not private.is_admin() then' in d) = 0 then raise exception 'id_decide is not as expected'; end if;
  execute replace(d, 'if not private.is_admin() then', 'if not exists (select 1 from public.student_ids c where c.person = who and private.may_check(c.space, c.sex)) or who = (select auth.uid()) and not private.is_owner() then');
end $$;
-- A hostel has one door: the ID card. Other closed groups: the starter or the admin of the group lets people in.
create or replace function private.may_let(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.spaces x where x.id = s and x.gate and x.kind <> 'hostel' and (x.owner = (select auth.uid()) or private.keeps(s) or (x.owner is null and private.can('posts'))))
$$;
-- The admin of a group may take out its messages.
alter policy "delete posts" on public.posts using (author = (select auth.uid()) or private.can('posts') or private.keeps(space));
do $$ declare d text; begin
  select pg_get_functiondef('public.id_save(text, integer, text, boolean, uuid, text)'::regprocedure) into d;
  if position('i.state = ''waiting'' and i.person <> me) and exists (select 1 from public.push_subs s join public.profiles p on p.id = s.person where p.admin) then perform private.push_out(''card'', ''x'', 0)' in d) = 0 then raise exception 'id_save is not as expected'; end if;
  execute replace(d, 'i.state = ''waiting'' and i.person <> me) and exists (select 1 from public.push_subs s join public.profiles p on p.id = s.person where p.admin) then perform private.push_out(''card'', ''x'', 0)', 'i.state = ''waiting'' and i.person <> me and i.space = hostel) then perform private.push_out(''card'', me::text, 0)');
end $$;

-- The log. Only what the team does to others is written down.
create function private.log_change() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin() and not exists (select 1 from public.space_admins where person = (select auth.uid())) then return null; end if;
  if tg_table_name = 'profiles' then perform private.note('confirmed', new.name);
  elsif tg_table_name = 'notices' then perform private.note(case when tg_op = 'INSERT' then 'sent the notice' else 'took back the notice' end, case when tg_op = 'INSERT' then new.title else old.title end);
  elsif tg_table_name = 'student_ids' then if current_setting('pantnagar.quiet', true) = '1' then return null; end if; perform private.note(case new.state when 'ok' then 'checked the ID of' else 'sent back the ID of' end, case when new.sex = 'm' then (select name from public.profiles where id = new.person) else 'a student in ' || coalesce((select name from public.spaces where id = new.space), 'a hostel') end);
  elsif tg_table_name = 'talk' then
    if tg_op = 'DELETE' then if old.person <> (select auth.uid()) then perform private.note('removed a post', left(old.body, 60)); end if; elsif new.ok and not old.ok or old.hidden and not new.hidden then perform private.note('let a post through', left(new.body, 60)); end if;
  elsif tg_table_name = 'posts' then
    if tg_op = 'DELETE' then if old.author <> (select auth.uid()) then perform private.note('removed a group message of', old.by_name); end if; elsif old.hidden and not new.hidden then perform private.note('let a group message through of', new.by_name); end if;
  elsif tg_table_name = 'offers' then
    if tg_op = 'DELETE' then if old.owner <> (select auth.uid()) then perform private.note('removed the offer', old.title); end if; elsif old.hidden and not new.hidden and new.owner <> (select auth.uid()) then perform private.note('let the offer through', new.title); end if;
  end if;
  return null;
end $$;
create trigger team_log_people after update of confirmed on public.profiles for each row when (new.confirmed and not old.confirmed) execute function private.log_change();
create trigger team_log_notices after insert or delete on public.notices for each row execute function private.log_change();
create trigger team_log_ids after update of state on public.student_ids for each row when (new.state is distinct from old.state and new.state <> 'waiting') execute function private.log_change();
create trigger team_log_talk after update of ok, hidden or delete on public.talk for each row execute function private.log_change();
create trigger team_log_posts after update of hidden or delete on public.posts for each row execute function private.log_change();
create trigger team_log_offers after update of hidden or delete on public.offers for each row execute function private.log_change();

create function public.team_me() returns jsonb language sql stable security definer set search_path = '' as $$
  select case when private.is_admin() or g.n > 0 then jsonb_build_object('team', private.is_admin(), 'owner', coalesce(t.owner, false), 'title', coalesce(t.title, ''), 'powers', case when t.owner then array['posts', 'people', 'news', 'ids_m'] else coalesce(t.powers, '{}') end, 'told', coalesce(t.told, true), 'groups', g.l,
    'ids', (select count(*) from public.student_ids i where i.state = 'waiting' and private.may_check(i.space, i.sex)),
    'people', case when private.can('people') then (select count(*) from public.profiles where role in ('teacher', 'retired', 'staff') and listed and not confirmed and not blocked) else 0 end,
    'posts', case when private.can('posts') then (select count(*) from public.held_list()) + (select count(*) from public.talk where not ok or hidden) else 0 end) end
  from (select count(*) n, coalesce(jsonb_agg(a.space), '[]') l from public.space_admins a where a.person = (select auth.uid())) g left join public.team t on t.person = (select auth.uid())
$$;

-- Who may choose the admin of a group: the one who started it; for groups without a starter, the team; for a women's hostel, only the owner, who has met her.
create function private.may_choose(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.spaces x where x.id = s and (x.owner = (select auth.uid()) or (x.owner is null and case when x.kind = 'hostel' and x.sex <> 'm' then private.is_owner() else private.can('people') end)))
$$;
create function public.keepers() returns table (id uuid, kind text, name text, sex text, people bigint, admins text, waiting bigint) language sql stable security definer set search_path = '' as $$
  select x.id, x.kind, x.name, x.sex, (select count(*) from public.space_members m where m.space = x.id), coalesce((select string_agg(p.name, ', ' order by a.created_at) from public.space_admins a join public.profiles p on p.id = a.person where a.space = x.id), ''), (select count(*) from public.student_ids i where i.space = x.id and i.state = 'waiting')
  from public.spaces x where private.is_admin() and x.kind <> 'campus' and private.may_choose(x.id) order by x.kind = 'hostel' desc, 5 desc, x.name limit 300
$$;
-- People of the group, and in a hostel those who wait for it. For a women's hostel: women only.
create function public.keeper_people(s uuid) returns table (person uuid, name text, line text, icon text, admin boolean, inside boolean) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.icon, exists (select 1 from public.space_admins a where a.space = s and a.person = p.id), exists (select 1 from public.space_members m where m.space = s and m.person = p.id)
  from public.profiles p where private.may_choose(s) and p.ready and not p.blocked and (exists (select 1 from public.space_members m where m.space = s and m.person = p.id) or exists (select 1 from public.student_ids i where i.space = s and i.person = p.id and i.state = 'waiting')) order by 5 desc, p.name limit 500
$$;
-- Making a waiting student the admin of a hostel is the owner's word for that student: the card is not opened, and is deleted (its address comes back).
create function public.keeper_set(s uuid, who uuid, yes boolean) returns text language plpgsql security definer set search_path = '' as $$
declare x public.spaces; i public.student_ids; c text := '';
begin
  select * into x from public.spaces where id = s; if x.id is null or not private.may_choose(s) then raise exception 'not allowed' using errcode = '42501'; end if;
  if not yes then delete from public.space_admins where space = s and person = who; if private.is_admin() then perform private.note('took back an admin of ' || x.name || ':', (select name from public.profiles where id = who)); end if; return ''; end if;
  if x.kind = 'hostel' then
    select * into i from public.student_ids where person = who;
    if i.person is null or i.space is distinct from s or (x.sex <> '' and i.sex <> x.sex) then raise exception 'id first' using errcode = 'P0001'; end if;
    c := i.card; perform set_config('pantnagar.quiet', '1', true); if i.state <> 'ok' then update public.student_ids set state = 'ok', why = '', card = '', decided_at = now() where person = who; end if;
    perform private.into_hostel(who, s);
  elsif not exists (select 1 from public.space_members where space = s and person = who) then raise exception 'not valid' using errcode = '22023'; end if;
  insert into public.space_admins (space, person, by) values (s, who, (select auth.uid())) on conflict do nothing;
  if private.is_admin() then perform private.note('chose an admin for ' || x.name || ':', (select name from public.profiles where id = who)); end if;
  if exists (select 1 from public.push_subs where person = who) then perform private.push_out('keeper', s || '|' || who, 0); end if;
  return case when i.state <> 'ok' then c else '' end;
end $$;
create function public.group_remove(s uuid, who uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if who = (select auth.uid()) or not exists (select 1 from public.spaces x where x.id = s and private.stays(x.kind) and (x.owner = (select auth.uid()) or private.keeps(s)) and x.owner is distinct from who) then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.space_admins where space = s and person = who; delete from public.space_members where space = s and person = who;
end $$;
create function public.group_admins(s uuid) returns table (person uuid, name text) language sql stable security definer set search_path = '' as $$ select p.id, p.name from public.space_admins a join public.profiles p on p.id = a.person where a.space = s and private.in_space(s) order by a.created_at $$;
create function public.team_told() returns void language sql security definer set search_path = '' as $$ update public.team set told = true where person = (select auth.uid()) $$;
create function public.team_list() returns table (person uuid, name text, line text, icon text, title text, owner boolean, powers text[], last_seen timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.icon, t.title, t.owner, t.powers, p.last_seen from public.team t join public.profiles p on p.id = t.person where private.is_admin() order by t.owner desc, t.created_at
$$;
create function public.team_history() returns table (who text, what text, about text, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select coalesce(p.name, 'Somebody who left'), l.what, l.about, l.created_at from public.team_log l left join public.profiles p on p.id = l.actor where private.is_admin() order by l.id desc limit 60
$$;
-- For the owner only: who has an account by that name. The address is shortened; it helps to tell two people with one name apart.
create function public.team_find(q text) returns table (person uuid, name text, line text, icon text, hint text, joined timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, coalesce(nullif(private.line(p), ''), p.year), p.icon, regexp_replace(p.email, '^(.{4}).*(.{3})@(.*)$', '\1…\2@\3'), p.created_at from public.profiles p
  where private.is_owner() and p.ready and not p.blocked and char_length(btrim(q)) >= 3 and not exists (select 1 from public.team t where t.person = p.id) and position(lower(btrim(q)) in lower(p.name || ' ' || p.email)) > 0 order by p.name limit 12
$$;
create function public.team_set(who uuid, new_title text, new_powers text[]) returns void language plpgsql security definer set search_path = '' as $$
declare fresh boolean;
begin
  if not private.is_owner() or who = (select auth.uid()) then raise exception 'not allowed' using errcode = '42501'; end if;
  if not exists (select 1 from public.profiles where id = who and ready and not blocked) then raise exception 'not valid' using errcode = '22023'; end if;
  fresh := not exists (select 1 from public.team where person = who);
  insert into public.team (person, title, powers) values (who, left(btrim(coalesce(new_title, '')), 60), coalesce(new_powers, '{}')) on conflict (person) do update set title = excluded.title, powers = excluded.powers;
  update public.profiles set admin = true where id = who and not admin;
  perform private.note(case when fresh then 'added to the team' else 'changed the powers of' end, (select name from public.profiles where id = who));
  if fresh and exists (select 1 from public.push_subs where person = who) then perform private.push_out('team', who::text, 0); end if;
end $$;
create function public.team_drop(who uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_owner() or who = (select auth.uid()) then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.team where person = who; if not found then return; end if;
  update public.profiles set admin = false where id = who; perform private.note('took out of the team', (select name from public.profiles where id = who));
end $$;
create function public.team_waiting() returns table (email text, title text, powers text[]) language sql stable security definer set search_path = '' as $$ select i.email, i.title, i.powers from public.team_invites i where private.is_owner() order by i.created_at $$;
create function public.team_invite(mail text, new_title text, new_powers text[]) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_owner() then raise exception 'not allowed' using errcode = '42501'; end if;
  if (select count(*) from public.team_invites) >= 30 then raise exception 'not valid' using errcode = '22023'; end if;
  insert into public.team_invites as t (email, title, powers) values (lower(btrim(mail)), left(btrim(coalesce(new_title, '')), 60), coalesce(new_powers, '{}')) on conflict (email) do update set title = excluded.title, powers = excluded.powers;
end $$;
create function public.team_uninvite(mail text) returns void language plpgsql security definer set search_path = '' as $$ begin if not private.is_owner() then raise exception 'not allowed' using errcode = '42501'; end if; delete from public.team_invites where email = lower(btrim(mail)); end $$;

create function private.no_admin_outside() returns trigger language plpgsql security definer set search_path = '' as $$ begin delete from public.space_admins where space = old.space and person = old.person; return null; end $$;
create trigger no_admin_outside after delete on public.space_members for each row execute function private.no_admin_outside();
revoke all on function private.no_admin_outside() from public, anon, authenticated;

-- An invited address becomes a teammate by itself only when Google says that the address is theirs. A typed address proves nothing.
create function private.invited() returns trigger language plpgsql security definer set search_path = '' as $$
declare i public.team_invites;
begin
  select * into i from public.team_invites where email = lower(new.email); if i.email is null or not new.ready or new.blocked then return null; end if;
  if not exists (select 1 from auth.users u where u.id = new.id and lower(u.email) = i.email and u.email_confirmed_at is not null and u.raw_app_meta_data ->> 'provider' = 'google') then return null; end if;
  insert into public.team (person, title, powers) values (new.id, i.title, i.powers) on conflict (person) do nothing;
  update public.profiles set admin = true where id = new.id; delete from public.team_invites where email = i.email; return null;
end $$;
create trigger invited after insert or update of ready, email on public.profiles for each row execute function private.invited();

alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_team;
create function public.push_job(what text, row_id text, page integer) returns jsonb language sql stable security definer set search_path = '' as $$
  select case what
    when 'team' then (select jsonb_build_object('title', 'You are on the team', 'body', 'You can now help run the Pantnagar Campus app.', 'url', '#dashboard', 'tag', 'team', 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = t.person)) from public.team t where t.person::text = row_id)
    when 'card' then (select jsonb_build_object('title', 'Student IDs are waiting', 'body', coalesce(h.name, 'Look at them') || ': check them, so that the hostel group opens.', 'url', '#ids', 'tag', 'ids', 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s
      where (i.sex = 'm' and exists (select 1 from public.team t where t.person = s.person and (t.owner or 'ids_m' = any (t.powers)))) or exists (select 1 from public.space_admins a where a.space = i.space and a.person = s.person))) from public.student_ids i left join public.spaces h on h.id = i.space where i.person::text = row_id)
    when 'keeper' then (select jsonb_build_object('title', 'You look after ' || x.name, 'body', 'You can let people in and keep the group in order.', 'url', '#groups/' || x.id, 'tag', 'keeper', 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person::text = split_part(row_id, '|', 2))) from public.spaces x where x.id::text = split_part(row_id, '|', 1))
    else private.push_job_before_team(what, row_id, page) end
$$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_team(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

revoke all on function private.keeps(uuid), private.may_check(uuid, text), private.checks(), private.may_choose(uuid), private.can(text), private.is_owner(), private.note(text, text), private.may_see_card(text), private.log_change(), private.invited() from public, anon, authenticated;
grant execute on function private.can(text), private.may_see_card(text), private.keeps(uuid), private.checks() to authenticated;   -- used in row rules
revoke all on function public.keepers(), public.keeper_people(uuid), public.keeper_set(uuid, uuid, boolean), public.group_remove(uuid, uuid), public.group_admins(uuid), public.team_me(), public.team_told(), public.team_list(), public.team_history(), public.team_find(text), public.team_set(uuid, text, text[]), public.team_drop(uuid), public.team_waiting(), public.team_invite(text, text, text[]), public.team_uninvite(text) from public, anon;
grant execute on function public.keepers(), public.keeper_people(uuid), public.keeper_set(uuid, uuid, boolean), public.group_remove(uuid, uuid), public.group_admins(uuid), public.team_me(), public.team_told(), public.team_list(), public.team_history(), public.team_find(text), public.team_set(uuid, text, text[]), public.team_drop(uuid), public.team_waiting(), public.team_invite(text, text, text[]), public.team_uninvite(text) to authenticated;

-- Messages the way people know them: sent, delivered, seen, with times; replies, reactions, photos, editing, taking back, and groups that show who has seen what.
-- A conversation has one name (key): 'p.<person>' two people, '<offer>.<buyer>' about an offer, 'g.<group>' a group.
do $$ declare t text; begin
  foreach t in array array['direct', 'messages', 'posts'] loop
    execute format('alter table public.%I add column reply bigint, add column photo text not null default '''' check (photo = '''' or photo ~ ''^[0-9a-f-]{36}/[0-9a-z]{1,40}\.jpg$''), add column edited_at timestamptz, add column gone_at timestamptz, add column nonce uuid', t);
    execute format('create unique index %I on public.%I (nonce) where nonce is not null', t || '_nonce', t);
    execute format('create index %I on public.%I (photo) where photo <> ''''', t || '_photo', t);
  end loop;
  foreach t in array array['direct', 'messages'] loop execute format('alter table public.%I add column got_at timestamptz, add column seen_at timestamptz, add column tick text not null default substr(replace(gen_random_uuid()::text, ''-'', ''''), 1, 9)', t); execute format('create index %I on public.%I (tick) where got_at is null', t || '_tick', t); end loop;
end $$;
create index if not exists direct_pair_id on public.direct (a, b, id desc); create index if not exists direct_b_id on public.direct (b, id desc); create index if not exists messages_talk_id on public.messages (offer, buyer, id desc); create index if not exists posts_space_id on public.posts (space, id desc);
alter table public.messages drop constraint messages_body_check; alter table public.messages add constraint messages_body_check check (char_length(btrim(body)) between 1 and 1000);
alter table public.space_members add column got bigint not null default 0, add column seen bigint not null default 0, add column pushed bigint not null default 0, add column muted boolean;
-- What everybody had before today counts as seen, so that nobody opens the app to a wall of old numbers.
update public.space_members m set got = x.n, seen = x.n, pushed = x.n from (select space, max(id) n from public.posts group by space) x where x.space = m.space;
create table public.room_marks (space uuid not null references public.spaces(id) on delete cascade, person uuid not null references public.profiles(id) on delete cascade, upto bigint not null, seen boolean not null, at timestamptz not null default now(), primary key (space, person, seen, upto));
create index room_marks_person on public.room_marks (person);
create table public.reacts (kind text not null check (kind in ('p', 'o', 'g')), msg bigint not null, person uuid not null references public.profiles(id) on delete cascade, emoji text not null check (emoji in ('👍', '❤️', '😂', '😮', '😢', '🙏')), primary key (kind, msg, person));
create index reacts_person on public.reacts (person);
alter table public.room_marks enable row level security; alter table public.reacts enable row level security; revoke all on public.room_marks, public.reacts from anon, authenticated;   -- functions only
alter table public.profiles add column ticks boolean not null default true, add column lastseen boolean not null default true, add column here_at timestamptz;
-- One secret name for each conversation and person: the live line only says "something changed" or "is typing", never what was written.
create table private.lines (key text primary key, secret text not null default replace(gen_random_uuid()::text, '-', ''));
alter table private.lines enable row level security; revoke all on private.lines from public, anon, authenticated;
create function private.line(k text) returns text language plpgsql security definer set search_path = '' as $$ declare s text; begin select secret into s from private.lines where key = k; if s is null then insert into private.lines (key) values (k) on conflict (key) do update set key = excluded.key returning secret into s; end if; return s; end $$;
create function private.poke(k text) returns void language plpgsql security definer set search_path = '' as $$ begin perform realtime.send('{}'::jsonb, 'new', 'c-' || private.line(k), false); exception when others then raise warning 'poke: %', sqlerrm; end $$;

-- What a key means for me. ok = I am one of the people in it.
create function private.talk_of(k text) returns table (kind text, x uuid, y uuid, other uuid, room text) language plpgsql stable security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); u constant text := '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'; o uuid; b uuid; s uuid;
begin
  if me is null then return; end if;
  if k ~ ('^p\.' || u || '$') then o := substr(k, 3)::uuid; if o = me then return; end if; return query select 'p', least(me, o), greatest(me, o), o, 'p.' || least(me, o) || '.' || greatest(me, o);
  elsif k ~ ('^g\.' || u || '$') then s := substr(k, 3)::uuid; if private.in_space(s) then return query select 'g', s, null::uuid, null::uuid, k; end if;
  elsif k ~ ('^' || u || '\.' || u || '$') then o := split_part(k, '.', 1)::uuid; b := split_part(k, '.', 2)::uuid; select owner into s from public.offers where id = o;
    if s is null or me not in (s, b) then return; end if; return query select 'o', o, b, case when me = b then s else b end, k;
  end if;
end $$;
create function private.room_lines(kd text, p uuid, q uuid, before bigint, n integer) returns table (id bigint, who uuid, body text, about text, photo text, reply bigint, edited_at timestamptz, gone_at timestamptz, hidden boolean, held boolean, at timestamptz, got_at timestamptz, seen_at timestamptz, read boolean) language plpgsql stable security definer set search_path = '' as $$
begin
  if kd = 'p' then return query select d.id, d.sender, d.body, d.about, d.photo, d.reply, d.edited_at, d.gone_at, false, false, d.created_at, d.got_at, d.seen_at, d.read from public.direct d where d.a = p and d.b = q and (before is null or d.id < before) order by d.id desc limit n;
  elsif kd = 'o' then return query select d.id, d.sender, d.body, '', d.photo, d.reply, d.edited_at, d.gone_at, false, false, d.created_at, d.got_at, d.seen_at, d.read from public.messages d where d.offer = p and d.buyer = q and (before is null or d.id < before) order by d.id desc limit n;
  else return query select d.id, d.author, d.body, '', d.photo, d.reply, d.edited_at, d.gone_at, d.hidden, d.held, d.created_at, null::timestamptz, null::timestamptz, false from public.posts d where d.space = p and (not d.hidden or d.author = (select auth.uid())) and (before is null or d.id < before) order by d.id desc limit n; end if;
end $$;

-- Delivered: my app has fetched it. Seen: I had the conversation open.
create function private.got_all(me uuid) returns void language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  for r in update public.direct d set got_at = now() where me in (d.a, d.b) and d.sender <> me and d.got_at is null returning d.a, d.b loop perform private.poke('p.' || r.a || '.' || r.b); end loop;
  for r in update public.messages m set got_at = now() where me in (m.buyer, m.seller) and m.sender <> me and m.got_at is null returning m.offer, m.buyer loop perform private.poke(r.offer || '.' || r.buyer); end loop;
  with n as (select m.space, max(q.id) id from public.space_members m join public.posts q on q.space = m.space and q.id > m.got and not q.hidden where m.person = me group by m.space),
    u as (update public.space_members m set got = n.id from n where m.space = n.space and m.person = me returning m.space, m.got)
  insert into public.room_marks (space, person, upto, seen) select space, me, got, false from u on conflict do nothing;
  update public.profiles set here_at = now() where id = me and (here_at is null or here_at < now() - interval '20 seconds');
end $$;
create function private.see(kd text, p uuid, q uuid, me uuid, rm text) returns void language plpgsql security definer set search_path = '' as $$
declare n bigint; hit integer := 0;
begin
  if kd = 'p' then update public.direct set read = true, seen_at = now(), got_at = coalesce(got_at, now()) where a = p and b = q and sender <> me and not read; get diagnostics hit = row_count;
  elsif kd = 'o' then update public.messages set read = true, seen_at = now(), got_at = coalesce(got_at, now()) where offer = p and buyer = q and sender <> me and not read; get diagnostics hit = row_count;
  else select max(id) into n from public.posts where space = p and not hidden; update public.space_members set seen = n, got = greatest(got, n) where space = p and person = me and seen < n; get diagnostics hit = row_count; if hit > 0 then insert into public.room_marks (space, person, upto, seen) values (p, me, n, true) on conflict do nothing; end if; end if;
  if hit > 0 then perform private.poke(rm); end if;
end $$;
-- Phones with an older copy of the app only set `read`.
create function private.read_time() returns trigger language plpgsql security definer set search_path = '' as $$ begin if new.read and not old.read then new.seen_at := coalesce(new.seen_at, now()); new.got_at := coalesce(new.got_at, new.seen_at); end if; return new; end $$;
create trigger read_time before update of read on public.direct for each row execute function private.read_time(); create trigger read_time before update of read on public.messages for each row execute function private.read_time();

-- A conversation. `old` is the mark of what the phone already has: when nothing changed, only the mark comes back.
create function public.chat_open(k text, looking boolean default true, before bigint default null, old text default '') returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; mine public.profiles; p public.profiles; l jsonb; h jsonb; show boolean := true; rev text; members bigint := 0; new_from bigint; talked boolean := false; can boolean := true;
begin
  select * into c from private.talk_of(k); if c.kind is null then return null; end if;
  select * into mine from public.profiles where id = me; if c.other is not null then select * into p from public.profiles where id = c.other; show := mine.ticks and coalesce(p.ticks, false); end if;
  if c.kind = 'p' then can := private.may_write_to(c.other); if not can and not exists (select 1 from public.direct where a = c.x and b = c.y) then return null; end if; end if;
  if c.kind = 'g' then select seen into new_from from public.space_members where space = c.x and person = me; select count(*) - 1 into members from public.space_members where space = c.x;
  else select min(r.id) - 1 into new_from from private.room_lines(c.kind, c.x, c.y, null, 200) r where r.who <> me and not r.read; end if;
  if before is null then perform private.got_all(me); if looking then perform private.see(c.kind, c.x, c.y, me, c.room); end if; end if;
  select coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id', r.id, 'who', r.who, 'mine', r.who = me, 'name', case when c.kind = 'g' and r.who <> me then w.name end, 'ok', case when c.kind = 'g' and w.confirmed then true end, 'body', case when r.gone_at is null then r.body else '' end, 'about', nullif(r.about, ''), 'photo', case when r.gone_at is null then nullif(r.photo, '') end,
      'gone', case when r.gone_at is not null then true end, 'edited', case when r.edited_at is not null and r.gone_at is null then true end, 'hidden', case when r.hidden then true end, 'at', r.at,
      'got', case when r.who = me and c.kind <> 'g' then r.got_at is not null or r.read when r.who = me then members > 0 and (select count(*) from public.space_members m where m.space = c.x and m.person <> me and m.got >= r.id) >= members end,
      'seen', case when r.who = me and c.kind <> 'g' then show and r.read when r.who = me then members > 0 and (select count(*) from public.space_members m where m.space = c.x and m.person <> me and m.seen >= r.id) >= members end,
      'reply', case when r.reply is not null and r.gone_at is null then (select jsonb_build_object('id', t.id, 'name', case when t.who = me then 'You' else coalesce(tp.name, '') end, 'body', case when t.gone_at is not null then 'Message taken back' else left(t.body, 120) end) from (select d.id, d.sender who, d.body, d.gone_at from public.direct d where c.kind = 'p' and d.id = r.reply and d.a = c.x and d.b = c.y union all select d.id, d.sender, d.body, d.gone_at from public.messages d where c.kind = 'o' and d.id = r.reply and d.offer = c.x and d.buyer = c.y union all select d.id, d.author, d.body, d.gone_at from public.posts d where c.kind = 'g' and d.id = r.reply and d.space = c.x and not d.hidden) t left join public.profiles tp on tp.id = t.who) end,
      'reacts', (select jsonb_agg(jsonb_build_object('e', z.emoji, 'n', z.n, 'me', z.me) order by z.n desc, z.emoji) from (select emoji, count(*) n, bool_or(person = me) me from public.reacts where kind = c.kind and msg = r.id group by emoji) z))) order by r.id), '[]') into l
    from private.room_lines(c.kind, c.x, c.y, before, 60) r left join public.profiles w on w.id = r.who;
  if before is not null then return jsonb_build_object('list', l); end if;
  if c.other is not null then talked := exists (select 1 from private.room_lines(c.kind, c.x, c.y, null, 200) r where r.who = me) and exists (select 1 from private.room_lines(c.kind, c.x, c.y, null, 200) r where r.who <> me); end if;
  h := jsonb_strip_nulls(jsonb_build_object('kind', c.kind, 'other', c.other, 'name', p.name, 'line', case when p.id is not null then private.line(p) end, 'icon', nullif(p.icon, ''), 'can', can, 'blocked', exists (select 1 from private.direct_blocks where by = me and who = c.other), 'members', case when c.kind = 'g' then members + 1 end, 'live', private.line(c.room), 'from', new_from,
    'here', case when talked and mine.lastseen and p.lastseen and p.here_at is not null then case when p.here_at > now() - interval '45 seconds' then 'now' else to_char(date_trunc('minute', p.here_at) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') end end));
  rev := md5(l::text || (h - 'from')::text); if rev = old then return jsonb_build_object('rev', rev); end if;
  return h || jsonb_build_object('list', l, 'rev', rev);
end $$;

create function public.chat_send(k text, words text, reply_to bigint default null, pic text default '', once uuid default null) returns bigint language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; w text := left(btrim(coalesce(words, '')), 1000); f text := coalesce(pic, ''); n bigint;
begin
  select * into c from private.talk_of(k); if c.kind is null or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if f <> '' and split_part(f, '/', 1) <> me::text then raise exception 'not allowed' using errcode = '42501'; end if;
  if w = '' then if f = '' then raise exception 'empty' using errcode = '22023'; end if; w := 'Photo'; end if;
  if once is not null then
    select id into n from (select id from public.direct where nonce = once and sender = me union all select id from public.messages where nonce = once and sender = me union all select id from public.posts where nonce = once and author = me) z limit 1; if n is not null then return n; end if;
  end if;
  if c.kind = 'p' then n := public.dm_send(c.other, w, ''); update public.direct set reply = reply_to, photo = f, nonce = once where id = n;
  elsif c.kind = 'o' then insert into public.messages (offer, buyer, sender, body, reply, photo, nonce) values (c.x, c.y, me, w, reply_to, f, once) returning id into n;
  else insert into public.posts (space, author, body, reply, photo, nonce) values (c.x, me, w, reply_to, f, once) returning id into n; update public.space_members set seen = greatest(seen, n), got = greatest(got, n) where space = c.x and person = me; end if;
  perform private.poke(c.room); return n;
end $$;
-- Mine, and not too old: 15 minutes to change, 2 days to take back.
create function public.chat_edit(k text, msg bigint, words text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; w text := left(btrim(coalesce(words, '')), 1000); hit integer := 0;
begin
  select * into c from private.talk_of(k); if c.kind is null or not private.may_post() or w = '' then raise exception 'not allowed' using errcode = '42501'; end if;
  if c.kind = 'p' then update public.direct set body = w, edited_at = now() where id = msg and a = c.x and b = c.y and sender = me and gone_at is null and created_at > now() - interval '15 minutes';
  elsif c.kind = 'o' then update public.messages set body = w, edited_at = now() where id = msg and offer = c.x and buyer = c.y and sender = me and gone_at is null and created_at > now() - interval '15 minutes';
  else update public.posts set body = w, edited_at = now(), hidden = hidden or private.unfit(w), held = held or private.unfit(w) where id = msg and space = c.x and author = me and gone_at is null and created_at > now() - interval '15 minutes'; end if;
  get diagnostics hit = row_count; if hit = 0 then raise exception 'too late' using errcode = 'P0001'; end if; perform private.poke(c.room);
end $$;
create function public.chat_undo(k text, msg bigint) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; f text;
begin
  select * into c from private.talk_of(k); if c.kind is null then raise exception 'not allowed' using errcode = '42501'; end if;
  if c.kind = 'p' then select photo into f from public.direct where id = msg and a = c.x and b = c.y and sender = me and gone_at is null and created_at > now() - interval '2 days'; if found then update public.direct set body = '-', photo = '', gone_at = now() where id = msg; end if;
  elsif c.kind = 'o' then select photo into f from public.messages where id = msg and offer = c.x and buyer = c.y and sender = me and gone_at is null and created_at > now() - interval '2 days'; if found then update public.messages set body = '-', photo = '', gone_at = now() where id = msg; end if;
  else select photo into f from public.posts where id = msg and space = c.x and author = me and gone_at is null and created_at > now() - interval '2 days'; if found then update public.posts set body = '-', photo = '', gone_at = now() where id = msg; end if; end if;
  if f is null then raise exception 'too late' using errcode = 'P0001'; end if; delete from public.reacts where kind = c.kind and reacts.msg = chat_undo.msg; perform private.poke(c.room); return f;
end $$;
create function public.chat_react(k text, msg bigint, face text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; gone boolean;
begin
  select * into c from private.talk_of(k); if c.kind is null or not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if not exists (select 1 from public.direct d where c.kind = 'p' and d.id = msg and d.a = c.x and d.b = c.y and d.gone_at is null union all select 1 from public.messages d where c.kind = 'o' and d.id = msg and d.offer = c.x and d.buyer = c.y and d.gone_at is null union all select 1 from public.posts d where c.kind = 'g' and d.id = msg and d.space = c.x and not d.hidden and d.gone_at is null) then raise exception 'not found' using errcode = 'P0002'; end if;
  if c.kind = 'p' and not private.may_write_to(c.other) then raise exception 'cannot write to this person' using errcode = 'P0001'; end if;
  delete from public.reacts r where r.kind = c.kind and r.msg = chat_react.msg and r.person = me and r.emoji = face; gone := found;
  if not gone then insert into public.reacts (kind, msg, person, emoji) values (c.kind, chat_react.msg, me, face) on conflict on constraint reacts_pkey do update set emoji = excluded.emoji; end if; perform private.poke(c.room);
end $$;
-- Times of one message of mine; in a group, who has it and who has seen it.
create function public.chat_info(k text, msg bigint) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); c record; r record; mine boolean; t boolean;
begin
  select * into c from private.talk_of(k); if c.kind is null then return null; end if; select ticks into t from public.profiles where id = me;
  if c.kind = 'g' then
    select id, author, created_at, edited_at into r from public.posts where id = msg and space = c.x and author = me; if r.id is null then return null; end if;
    return jsonb_build_object('sent', r.created_at, 'edited', r.edited_at, 'people', (select coalesce(jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'icon', p.icon, 'got', case when m.got >= msg then coalesce((select min(z.at) from public.room_marks z where z.space = c.x and z.person = p.id and z.upto >= msg)::text, '-') end, 'seen', case when t and p.ticks and m.seen >= msg then coalesce((select min(z.at) from public.room_marks z where z.space = c.x and z.person = p.id and z.seen and z.upto >= msg)::text, '-') end) order by m.seen desc, m.got desc, p.name), '[]')
      from public.space_members m join public.profiles p on p.id = m.person where m.space = c.x and m.person <> me));
  end if;
  select d.id, d.created_at, d.edited_at, d.got_at, d.seen_at, d.read into r from (select * from (select id, sender, created_at, edited_at, got_at, seen_at, read from public.direct where c.kind = 'p' and a = c.x and b = c.y and id = msg) q1 union all select id, sender, created_at, edited_at, got_at, seen_at, read from public.messages where c.kind = 'o' and offer = c.x and buyer = c.y and id = msg) d where d.sender = me; if r.id is null then return null; end if;
  t := t and (select ticks from public.profiles where id = c.other);
  return jsonb_build_object('sent', r.created_at, 'edited', r.edited_at, 'got', coalesce(r.got_at::text, case when r.read then '-' end), 'seen', case when t and r.read then coalesce(r.seen_at::text, '-') end, 'hidden', not t);
end $$;

-- Everything in one list, the newest first.
create function public.chat_list() returns table (key text, kind text, name text, title text, other uuid, icon text, last_id bigint, body text, photo boolean, gone boolean, mine boolean, by_name text, got boolean, seen boolean, at timestamptz, unread integer, muted boolean, space_kind text, purpose text) language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); t boolean;
begin
  if me is null then return; end if; perform private.got_all(me); select p.ticks into t from public.profiles p where p.id = me;
  return query
  with d as (select distinct on (q.o) q.* from (select x.*, case when x.a = me then x.b else x.a end o from public.direct x where me in (x.a, x.b)) q order by q.o, q.id desc),
    m as (select distinct on (x.offer, x.buyer) x.* from public.messages x where me in (x.buyer, x.seller) order by x.offer, x.buyer, x.id desc)
  select 'p.' || d.o, 'p', p.name, private.line(p), d.o, p.icon, d.id, left(d.body, 140), d.photo <> '', d.gone_at is not null, d.sender = me, '', d.got_at is not null or d.read, t and p.ticks and d.read, d.created_at, (select count(*)::int from public.direct u where u.a = d.a and u.b = d.b and u.sender = d.o and not u.read), false, '', '' from d join public.profiles p on p.id = d.o
  union all select m.offer || '.' || m.buyer, 'o', p.name, o.title, p.id, p.icon, m.id, left(m.body, 140), m.photo <> '', m.gone_at is not null, m.sender = me, '', m.got_at is not null or m.read, t and p.ticks and m.read, m.created_at, (select count(*)::int from public.messages u where u.offer = m.offer and u.buyer = m.buyer and u.sender <> me and not u.read), false, '', '' from m join public.offers o on o.id = m.offer join public.profiles p on p.id = case when m.buyer = me then m.seller else m.buyer end
  union all select 'g.' || s.id, 'g', s.name, '', null::uuid, '', q.id, left(q.body, 140), q.photo <> '', q.gone_at is not null, q.author = me, q.by_name, false, false, q.created_at, (select count(*)::int from public.posts u where u.space = s.id and u.id > g.seen and u.author <> me and not u.hidden), coalesce(g.muted, s.kind in ('campus', 'college', 'department', 'alumni')), s.kind, s.purpose
    from public.space_members g join public.spaces s on s.id = g.space join lateral (select * from public.posts u where u.space = s.id and not u.hidden order by u.id desc limit 1) q on true where g.person = me
  order by 15 desc limit 300;
end $$;
-- The number on the tab; also says that my phone has everything now.
create function public.chat_unread() returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid());
begin
  if me is null then return null; end if; perform private.got_all(me);
  return jsonb_build_object('n', (select count(*) from public.direct where me in (a, b) and sender <> me and not read) + (select count(*) from public.messages where me in (buyer, seller) and sender <> me and not read)
    + (select count(*) from public.space_members g join public.spaces s on s.id = g.space where g.person = me and not coalesce(g.muted, s.kind in ('campus', 'college', 'department', 'alumni')) and exists (select 1 from public.posts q where q.space = g.space and q.id > g.seen and q.author <> me and not q.hidden)), 'live', private.line('u.' || me));
end $$;
create function public.chat_mute(k text, yes boolean) returns void language plpgsql security definer set search_path = '' as $$ declare c record; begin select * into c from private.talk_of(k); if c.kind = 'g' then update public.space_members set muted = yes where space = c.x and person = (select auth.uid()); end if; end $$;
create function public.chat_muted(k text) returns boolean language sql stable security definer set search_path = '' as $$ select coalesce(m.muted, s.kind in ('campus', 'college', 'department', 'alumni')) from private.talk_of(k) c join public.space_members m on m.space = c.x and m.person = (select auth.uid()) join public.spaces s on s.id = m.space where c.kind = 'g' $$;
create function public.chat_prefs(show_ticks boolean default null, show_here boolean default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare p public.profiles; begin update public.profiles set ticks = coalesce(show_ticks, ticks), lastseen = coalesce(show_here, lastseen) where id = (select auth.uid()) returning * into p; return jsonb_build_object('ticks', p.ticks, 'here', p.lastseen); end $$;
-- A notification that reached a closed phone calls this. The nine letters are known only to that phone, and nothing comes back.
create function public.chat_tick(t text) returns void language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  if t !~ '^[0-9a-f]{9}$' then return; end if;
  for r in update public.direct set got_at = now() where tick = t and got_at is null returning a, b loop perform private.poke('p.' || r.a || '.' || r.b); end loop;
  for r in update public.messages set got_at = now() where tick = t and got_at is null returning offer, buyer loop perform private.poke(r.offer || '.' || r.buyer); end loop;
end $$;

-- 200 messages an hour instead of 60: this is where people talk now.
do $$ declare f text; d text; begin
  foreach f in array array['private.check_message()', 'private.check_post()', 'public.dm_send(uuid, text, text)'] loop
    select pg_get_functiondef(f::regprocedure) into d; if position('>= 60 then' in d) = 0 then raise exception '% is not as expected', f; end if; execute replace(d, '>= 60 then', '>= 200 then');
  end loop;
end $$;

-- A held or reported group message shows its photo to the team too.
do $$ declare d text := pg_get_functiondef('public.held_list()'::regprocedure); begin if position('m.body, '''',' in d) = 0 then raise exception 'held_list is not as expected'; end if; execute replace(d, 'm.body, '''',', 'm.body, m.photo,'); end $$;

-- After a message: tell the other phones. Two people get their own line too, so that the number on the tab moves at once.
create function private.after_line() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_table_name = 'direct' then perform private.poke('p.' || new.a || '.' || new.b); perform private.poke('u.' || case when new.sender = new.a then new.b else new.a end);
  elsif tg_table_name = 'messages' then perform private.poke(new.offer || '.' || new.buyer); perform private.poke('u.' || case when new.sender = new.buyer then new.seller else new.buyer end);
  elsif not new.hidden then
    perform private.poke('g.' || new.space);
    -- One notification until the person opens the group again, not one for every message.
    update public.space_members m set pushed = new.id from public.spaces s where s.id = m.space and m.space = new.space and m.person <> new.author and not coalesce(m.muted, s.kind in ('campus', 'college', 'department', 'alumni')) and m.pushed <= m.seen;
    if found then perform private.push_out('post', new.id::text, 0); end if;
  end if; return null;
end $$;
create trigger after_line after insert on public.direct for each row execute function private.after_line(); create trigger after_line after insert on public.messages for each row execute function private.after_line(); create trigger after_line after insert on public.posts for each row execute function private.after_line();
create function private.gone_reacts() returns trigger language plpgsql security definer set search_path = '' as $$ begin delete from public.reacts where kind = tg_argv[0] and msg = old.id; return null; end $$;
create trigger gone_reacts after delete on public.direct for each row execute function private.gone_reacts('p'); create trigger gone_reacts after delete on public.messages for each row execute function private.gone_reacts('o'); create trigger gone_reacts after delete on public.posts for each row execute function private.gone_reacts('g');

alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_chat;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare j jsonb; t text;
begin
  if what = 'post' then return (select jsonb_build_object('title', s.name, 'body', split_part(q.by_name, ' ', 1) || ': ' || case when q.photo <> '' and q.body = 'Photo' then 'sent a photo' else left(q.body, 120) end, 'url', '#groups/' || s.id, 'tag', 'g.' || s.id, 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', b.endpoint, 'k', b.p256dh, 'a', b.auth)), '[]') from public.push_subs b join public.space_members m on m.person = b.person where m.space = s.id and m.pushed = q.id)) from public.posts q join public.spaces s on s.id = q.space where q.id::text = row_id and not q.hidden); end if;
  j := private.push_job_before_chat(what, row_id, page); if j is null then return null; end if;
  if what = 'direct' then select tick into t from public.direct where id::text = row_id; elsif what = 'message' then select tick into t from public.messages where id::text = row_id; end if;
  return case when t is null then j else jsonb_set(j, '{url}', to_jsonb((j ->> 'url') || '/' || t)) end;
end $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_chat(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

-- Photos in messages are private: only the people of that conversation open them.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('chat', 'chat', false, 3000000, array['image/jpeg']);
create function private.may_open_photo(f text) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.direct d where d.photo = f and f <> '' and (select auth.uid()) in (d.a, d.b)) or exists (select 1 from public.messages d where d.photo = f and f <> '' and (select auth.uid()) in (d.buyer, d.seller)) or exists (select 1 from public.posts d where d.photo = f and f <> '' and ((not d.hidden and private.in_space(d.space)) or private.can('posts')))
$$;
create policy "send own chat photos" on storage.objects for insert to authenticated with check (bucket_id = 'chat' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_post());
create policy "open chat photos" on storage.objects for select to authenticated using (bucket_id = 'chat' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.may_open_photo(name)));
create policy "delete own chat photos" on storage.objects for delete to authenticated using (bucket_id = 'chat' and (storage.foldername(name))[1] = (select auth.uid())::text);

revoke all on function private.line(text), private.poke(text), private.talk_of(text), private.room_lines(text, uuid, uuid, bigint, integer), private.got_all(uuid), private.see(text, uuid, uuid, uuid, text), private.read_time(), private.after_line(), private.gone_reacts(), private.may_open_photo(text) from public, anon, authenticated;
grant execute on function private.may_open_photo(text) to authenticated;
revoke all on function public.chat_open(text, boolean, bigint, text), public.chat_send(text, text, bigint, text, uuid), public.chat_edit(text, bigint, text), public.chat_undo(text, bigint), public.chat_react(text, bigint, text), public.chat_info(text, bigint), public.chat_list(), public.chat_unread(), public.chat_mute(text, boolean), public.chat_muted(text), public.chat_prefs(boolean, boolean), public.chat_tick(text) from public, anon;
grant execute on function public.chat_open(text, boolean, bigint, text), public.chat_send(text, text, bigint, text, uuid), public.chat_edit(text, bigint, text), public.chat_undo(text, bigint), public.chat_react(text, bigint, text), public.chat_info(text, bigint), public.chat_list(), public.chat_unread(), public.chat_mute(text, boolean), public.chat_muted(text), public.chat_prefs(boolean, boolean), public.chat_tick(text) to authenticated;
grant execute on function public.chat_tick(text) to anon;

-- The rest of campus life: every society and club we found on the university's own pages (student_life.html, Dean Student Welfare, the societies' sites)
-- or that students told us about, the sixteen games clubs, university teams, and hobbies. Opened by the app; nobody owns them until an admin is chosen.
alter table public.spaces drop constraint if exists spaces_purpose_check;
alter table public.spaces add constraint spaces_purpose_check check (purpose in ('', 'study', 'project', 'research', 'help', 'society', 'friends', 'sport', 'team', 'hobby'));
insert into public.spaces (key, kind, name, purpose, about)
select w || ':' || k, 'made', n, w, a from (values
  ('society','ucs','University Cultural Society (UCS)','Dance, music and the big events: Pant Jayanti, Band Show, Kisan Mela.'),
  ('society','udt','University Dramatics (UDT)','Plays, street theatre and acting.'),
  ('society','uls','University Literary Society','Debate, poetry, writing and speaking.'),
  ('society','chetna','Sanskritik Chetna Parishad (Chetna)','Culture, values and youth events.'),
  ('society','vsm','Vivekanand Swadhyay Mandal (VSM)','Study circles, public speaking, youth conferences.'),
  ('society','spicmacay','SPIC MACAY Pantnagar','Classical and folk music and dance.'),
  ('society','home-science','Home Science Society','College of Community Science.'),
  ('society','fisheries','Fisheries Society','College of Fisheries.'),
  ('society','post-graduate','Post Graduate Society','Master''s and PhD students.'),
  ('society','management','Management Society','College of Agribusiness Management.'),
  ('society','sae','SAE Collegiate Club','Vehicles, design and building. College of Technology.'),
  ('society','iste','ISTE Pantnagar Chapter','Technical talks and events. College of Technology.'),
  ('society','ecell','E-Cell','Startups, ideas and hackathons.'),
  ('society','capture-crew','The Capture Crew','Photography club of the Engineering and Technology Society.'),
  ('society','music-club','Music Club, College of Technology','Singers, players and bands.'),
  ('society','ncc-army','NCC Army Wing','Cadets of the campus company.'),
  ('society','ncc-remount','NCC Remount and Veterinary','Cadets, College of Veterinary and Animal Sciences.'),
  ('sport','volleyball','Volleyball','Who plays today, and when. Men and women.'),
  ('sport','cricket','Cricket','Matches, nets and players. Men and women.'),
  ('sport','football','Football','Evening games and matches.'),
  ('sport','badminton','Badminton','Courts, partners and timings. Men and women.'),
  ('sport','basketball','Basketball','Evening games at the courts. Men and women.'),
  ('sport','table-tennis','Table tennis','Partners and timings. Men and women.'),
  ('sport','athletics','Athletics and running','Track, morning runs, the annual meet. Men and women.'),
  ('sport','kabaddi','Kabaddi','Practice and matches. Men and women.'),
  ('sport','kho-kho','Kho-kho','Practice and matches. Men and women.'),
  ('sport','hockey','Hockey','Practice and matches.'),
  ('sport','tennis','Tennis','Courts and partners.'),
  ('sport','squash','Squash','Courts and partners.'),
  ('sport','wrestling','Wrestling','Practice and bouts.'),
  ('sport','lifting','Weightlifting and physique','Lifting, powerlifting and best physique.'),
  ('sport','yoga','Yoga','Morning practice. Men and women.'),
  ('sport','indoor','Chess, carrom and indoor games','Find somebody to play with. Men and women.'),
  ('team','volleyball','University Volleyball Team','Trials, practice and inter-university matches.'),
  ('team','cricket','University Cricket Team','Trials, practice and inter-university matches.'),
  ('team','football','University Football Team','Trials, practice and inter-university matches.'),
  ('team','badminton','University Badminton Team','Trials, practice and inter-university matches.'),
  ('team','basketball','University Basketball Team','Trials, practice and inter-university matches.'),
  ('team','table-tennis','University Table Tennis Team','Trials, practice and inter-university matches.'),
  ('team','athletics','University Athletics Team','Trials, practice and inter-university meets.'),
  ('team','kabaddi','University Kabaddi Team','Trials, practice and inter-university matches.'),
  ('team','kho-kho','University Kho-kho Team','Trials, practice and inter-university matches.'),
  ('team','hockey','University Hockey Team','Trials, practice and inter-university matches.'),
  ('hobby','guitar','Guitar','Play together, learn, borrow strings.'),
  ('hobby','singing','Singing and music','Jam sessions, all instruments.'),
  ('hobby','dance','Dance','All styles, practice and shows.'),
  ('hobby','art','Drawing and painting','Sketches, walls, mehndi.'),
  ('hobby','photography','Photography and video','Walks, edits and reels.'),
  ('hobby','cycling','Cycling and trekking','Rides, treks and trips to the hills.'),
  ('hobby','gaming','Gaming','Teams, matches and tournaments.'),
  ('hobby','books','Books and writing','What you read, what you write.')) v(w, k, n, a) on conflict (key) do nothing;

-- Safety: no photos or videos in messages, groups and discussions; reports about a person; the team answers them.
drop policy "send own chat photos" on storage.objects;
drop policy "add own talk files" on storage.objects;
do $$ declare d text; begin
  d := pg_get_functiondef('public.chat_send(text, text, bigint, text, uuid)'::regprocedure); if position('if w = '''' then if f = ''''' in d) = 0 then raise exception 'chat_send is not as expected'; end if;
  execute replace(d, 'if w = '''' then if f = ''''', 'if f <> '''' then raise exception ''photos are off'' using errcode = ''22023''; end if; if w = '''' then if f = ''''');
  d := pg_get_functiondef('public.talk_say(text, text[], text, text, integer, uuid)'::regprocedure); if position('if w = '''' and n = 0 and u = ''''' in d) = 0 then raise exception 'talk_say is not as expected'; end if;
  execute replace(d, 'if w = '''' and n = 0 and u = ''''', 'if n > 0 then raise exception ''photos are off'' using errcode = ''22023''; end if; if w = '''' and n = 0 and u = ''''');
end $$;

create table public.person_reports (id bigint generated always as identity primary key, by uuid not null references public.profiles(id) on delete cascade, who uuid not null references public.profiles(id) on delete cascade, why text not null check (why in ('ragging', 'harassment', 'photos', 'money', 'fake', 'other')), body text not null default '' check (char_length(body) <= 500), state text not null default 'open' check (state in ('open', 'done', 'blocked')), created_at timestamptz not null default now(), closed_at timestamptz, closed_by uuid references public.profiles(id) on delete set null);
create unique index person_reports_open on public.person_reports (by, who) where state = 'open'; create index person_reports_who on public.person_reports (who); create index person_reports_closed_by on public.person_reports (closed_by);
alter table public.person_reports enable row level security; revoke all on public.person_reports from anon, authenticated;   -- functions only

-- A report also blocks, so that the person can stop writing at once.
create function public.person_report(other uuid, reason text, words text, block boolean) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid());
begin
  if me is null or other is null or other = me or not exists (select 1 from public.profiles where id = other) then raise exception 'not allowed' using errcode = '42501'; end if;
  if (select count(*) from public.person_reports r where r.by = me and r.created_at > now() - interval '1 day') >= 10 then raise exception 'too many messages' using errcode = 'P0001'; end if;
  insert into public.person_reports (by, who, why, body) values (me, other, reason, left(btrim(coalesce(words, '')), 500)) on conflict (by, who) where state = 'open' do update set why = excluded.why, body = excluded.body, created_at = now();
  if block then insert into private.direct_blocks (by, who) values (me, other) on conflict do nothing; end if;
  perform private.tell_admins();
end $$;
-- A report about somebody on the team is seen by the owner only, and nobody sees a report about themselves (the owner included).
create function private.sees_report(r public.person_reports) returns boolean language sql stable security definer set search_path = '' as $$ select private.can('posts') and r.who <> (select auth.uid()) and (private.is_owner() or not exists (select 1 from public.team t where t.person = r.who)) $$;
create function public.reports_list() returns table (id bigint, who uuid, name text, line text, by_name text, why text, body text, created_at timestamptz, times integer) language sql stable security definer set search_path = '' as $$
  select r.id, r.who, p.name, private.line(p), b.name, r.why, r.body, r.created_at, (select count(distinct x.by)::int from public.person_reports x where x.who = r.who) from public.person_reports r join public.profiles p on p.id = r.who join public.profiles b on b.id = r.by where r.state = 'open' and private.sees_report(r) order by r.created_at limit 100 $$;
create function public.report_close(report bigint, block boolean) returns void language plpgsql security definer set search_path = '' as $$
declare r public.person_reports;
begin
  select * into r from public.person_reports x where x.id = report and x.state = 'open' for update; if r.id is null or not private.sees_report(r) then raise exception 'not allowed' using errcode = '42501'; end if;
  if block then if exists (select 1 from public.profiles where id = r.who and admin) then raise exception 'not allowed' using errcode = '42501'; end if; update public.profiles set blocked = true where id = r.who; end if;
  update public.person_reports set state = case when block then 'blocked' else 'done' end, closed_at = now(), closed_by = (select auth.uid()) where id = report;
  perform private.note(case when block then 'blocked after a report' else 'answered a report about' end, (select name from public.profiles where id = r.who));
end $$;
revoke all on function private.sees_report(public.person_reports) from public, anon, authenticated;
revoke all on function public.person_report(uuid, text, text, boolean), public.reports_list(), public.report_close(bigint, boolean) from public, anon;
grant execute on function public.person_report(uuid, text, text, boolean), public.reports_list(), public.report_close(bigint, boolean) to authenticated;

-- Shops on campus: what each one sells, its number, and how many students reach it through the app. The team writes them down after
-- the owner has said yes. Students' names never leave these tables: a shop is only shown counts.
create function private.clean_menu(m jsonb) returns jsonb language sql immutable set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('g', left(btrim(coalesce(x.v ->> 'g', '')), 30), 'n', left(btrim(x.v ->> 'n'), 60), 'p', case when jsonb_typeof(x.v -> 'p') = 'number' and (x.v ->> 'p')::numeric between 0 and 100000 then x.v -> 'p' end) order by x.i), '[]'::jsonb)
  from (select v, i from jsonb_array_elements(case when jsonb_typeof(m) = 'array' then m else '[]'::jsonb end) with ordinality t(v, i) limit 400) x where btrim(coalesce(x.v ->> 'n', '')) <> '' $$;
create table public.shops (
  id bigint generated always as identity primary key, name text not null check (char_length(btrim(name)) between 2 and 60),
  kind text not null check (kind in ('food', 'stationery', 'grocery', 'print', 'repair', 'medical', 'clothes', 'other')), place text not null default '' check (char_length(place) <= 60),
  lat double precision check (lat between 28.9 and 29.2), lng double precision check (lng between 79.3 and 79.7), phone text not null default '' check (phone = '' or phone ~ '^(0[0-9]{10}|[6-9][0-9]{9})$'), whatsapp boolean not null default false,
  hours text not null default '' check (char_length(hours) <= 60), note text not null default '' check (char_length(note) <= 160), photo text not null default '' check (photo ~ '^([0-9a-f-]{36}/[0-9a-z-]{1,60}\.jpg)?$'),
  menu jsonb not null default '[]', agreed boolean not null default false, live boolean not null default false check (not live or agreed),
  added_by uuid references public.profiles(id) on delete set null, created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create index shops_added_by on public.shops (added_by);
create table public.shop_taps (
  id uuid primary key, shop bigint not null references public.shops(id) on delete cascade, person uuid references public.profiles(id) on delete set null, how text not null check (how in ('open', 'order', 'call')),
  items jsonb not null default '[]', total numeric not null default 0, spent numeric check (spent between 0 and 50000), answered boolean not null default false, team boolean not null default false, created_at timestamptz not null default now());
create unique index shop_taps_open_once on public.shop_taps (shop, person, ((created_at at time zone 'Asia/Kolkata')::date)) where how = 'open';
create index shop_taps_shop on public.shop_taps (shop, created_at); create index shop_taps_person on public.shop_taps (person, created_at);
alter table public.shops enable row level security; alter table public.shop_taps enable row level security;
revoke all on public.shops, public.shop_taps from anon, authenticated;   -- functions only

-- The 3D map is open to everybody, so it gets everything but the phone number. The team also sees shops that are not shown yet.
create function public.shops_list() returns table (id bigint, name text, kind text, place text, lat double precision, lng double precision, phone text, whatsapp boolean, hours text, note text, photo text, menu jsonb, agreed boolean, live boolean, updated_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select s.id, s.name, s.kind, s.place, s.lat, s.lng, case when private.may_post() then s.phone else '' end, s.whatsapp and s.phone <> '', s.hours, s.note, s.photo, s.menu, s.agreed, s.live, s.updated_at from public.shops s where s.live or private.can('posts') order by s.place, s.name limit 500 $$;
create function public.shop_save(shop bigint, v jsonb) returns bigint language plpgsql security definer set search_path = '' as $$
declare r bigint; pic text := coalesce(v ->> 'photo', '');
begin
  if not private.can('posts') then raise exception 'not allowed' using errcode = '42501'; end if;
  if pic <> '' and pic not like (select auth.uid())::text || '/%' and not exists (select 1 from public.shops s where s.id = shop and s.photo = pic) then raise exception 'not valid' using errcode = '22023'; end if;
  if shop is null then
    insert into public.shops (name, kind, added_by) values (btrim(v ->> 'name'), v ->> 'kind', (select auth.uid())) returning id into r;
  else select s.id into r from public.shops s where s.id = shop for update; if r is null then raise exception 'not found' using errcode = 'P0002'; end if; end if;
  update public.shops s set name = btrim(v ->> 'name'), kind = v ->> 'kind', place = btrim(coalesce(v ->> 'place', '')), lat = (v ->> 'lat')::float8, lng = (v ->> 'lng')::float8, phone = coalesce(v ->> 'phone', ''), whatsapp = coalesce((v ->> 'whatsapp')::boolean, false),
    hours = btrim(coalesce(v ->> 'hours', '')), note = btrim(coalesce(v ->> 'note', '')), photo = pic, menu = private.clean_menu(v -> 'menu'), agreed = coalesce((v ->> 'agreed')::boolean, false), live = coalesce((v ->> 'live')::boolean, false), updated_at = now() where s.id = r;
  perform private.note(case when shop is null then 'added the shop' else 'changed the shop' end, v ->> 'name');
  return r;
end $$;
create function public.shop_drop(shop bigint) returns text language plpgsql security definer set search_path = '' as $$
declare n text; f text;
begin
  if not private.can('posts') then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from public.shops s where s.id = shop returning s.name, s.photo into n, f; if n is not null then perform private.note('removed the shop', n); end if; return coalesce(f, '');
end $$;

-- A page opened (once a day for each person), an order made in the app, or a tap on Call. The app does not send the order: the student calls and passes it on. What the list is worth comes from the shop's own prices.
create function public.shop_tap(n uuid, shop bigint, how text, items jsonb) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); l jsonb; t numeric;
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if not exists (select 1 from public.shops s where s.id = shop and s.live) or how not in ('open', 'order', 'call') then return; end if;
  if (select count(*) from public.shop_taps x where x.person = me and x.created_at > now() - interval '1 day') >= 300 then return; end if;
  if how = 'open' then insert into public.shop_taps (id, shop, person, how, team) values (n, shop, me, 'open', private.is_admin()) on conflict do nothing; return; end if;
  select coalesce(jsonb_agg(jsonb_build_object('n', x.n, 'q', x.q)), '[]'::jsonb), coalesce(sum(x.q * m.p), 0) into l, t
    from (select left(v ->> 'n', 60) as n, max(least(greatest(case when jsonb_typeof(v -> 'q') = 'number' then (v ->> 'q')::numeric else 1 end, 1), 99)) as q from jsonb_array_elements(case when jsonb_typeof(items) = 'array' then items else '[]'::jsonb end) e(v) group by 1 limit 60) x
    join lateral (select (y ->> 'p')::numeric as p from public.shops s, jsonb_array_elements(s.menu) y where s.id = shop and y ->> 'n' = x.n limit 1) m on true;
  if how = 'order' then
    if l = '[]'::jsonb then return; end if;
    -- The same order, changed before it was passed on, keeps its number.
    update public.shop_taps x set items = l, total = t where x.id = n and x.person = me and x.how = 'order' and not x.answered; if found then return; end if;
  else
    -- Calling again within a quarter of an hour (the line was busy) is the same call. What a call is worth is counted with its order.
    if exists (select 1 from public.shop_taps x where x.shop = shop_tap.shop and x.person = me and x.how = 'call' and x.created_at > now() - interval '15 minutes') then return; end if; l := '[]'; t := 0;
  end if;
  insert into public.shop_taps (id, shop, person, how, items, total, team) values (n, shop, me, how, l, t, private.is_admin()) on conflict do nothing;
end $$;
-- "Did you buy?" is asked once, later. Nothing is guessed: money is counted only when the student says so.
create function public.shop_bought(shop bigint, amount numeric) returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.shop_taps x set answered = true, spent = case when amount > 0 then least(amount, 50000) else 0 end
  where x.id = (select y.id from public.shop_taps y where y.shop = shop_bought.shop and y.person = (select auth.uid()) and y.how <> 'open' and not y.answered and y.created_at > now() - interval '7 days' order by y.how = 'order' desc, y.created_at desc limit 1);
end $$;

-- The numbers, for the team. Taps by the team itself are left out.
create function public.shop_numbers(days integer) returns table (id bigint, name text, kind text, place text, live boolean, seen bigint, orders bigint, calls bigint, callers bigint, listed numeric, buys bigint, spent numeric) language sql stable security definer set search_path = '' as $$
  select s.id, s.name, s.kind, s.place, s.live, count(distinct t.person) filter (where t.how = 'open'), count(*) filter (where t.how = 'order'), count(*) filter (where t.how = 'call'), count(distinct t.person) filter (where t.how <> 'open'),
    coalesce(sum(t.total), 0), count(*) filter (where t.spent > 0), coalesce(sum(t.spent), 0)
  from public.shops s left join public.shop_taps t on t.shop = s.id and not t.team and (t.created_at at time zone 'Asia/Kolkata')::date > (now() at time zone 'Asia/Kolkata')::date - least(greatest(days, 1), 366)
  where private.is_admin() group by s.id order by count(*) filter (where t.how = 'order') desc, count(*) filter (where t.how = 'call') desc, s.name $$;
create function public.shop_days(shop bigint, days integer) returns table (d date, orders bigint, calls bigint) language sql stable security definer set search_path = '' as $$
  select g.d::date, count(t.id) filter (where t.how = 'order'), count(t.id) filter (where t.how = 'call')
  from generate_series((now() at time zone 'Asia/Kolkata')::date - (least(greatest(days, 1), 90) - 1), (now() at time zone 'Asia/Kolkata')::date, interval '1 day') g(d)
  left join public.shop_taps t on (t.created_at at time zone 'Asia/Kolkata')::date = g.d::date and not t.team and (shop_days.shop is null or t.shop = shop_days.shop) where private.is_admin() group by 1 order by 1 $$;
create function public.shop_wanted(shop bigint, days integer) returns table (name text, times numeric) language sql stable security definer set search_path = '' as $$
  select y ->> 'n', sum((y ->> 'q')::numeric) from public.shop_taps t, jsonb_array_elements(t.items) y
  where private.is_admin() and not t.team and (shop_wanted.shop is null or t.shop = shop_wanted.shop) and (t.created_at at time zone 'Asia/Kolkata')::date > (now() at time zone 'Asia/Kolkata')::date - least(greatest(days, 1), 366) group by 1 order by 2 desc, 1 limit 8 $$;

-- A student may delete the photo of the ID card at any time. If it was not checked yet, there is nothing left to check: the request is taken back.
create function public.id_uncard() returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); i public.student_ids;
begin
  select * into i from public.student_ids x where x.person = me for update; if i.person is null then return ''; end if;
  if i.state = 'waiting' then
    update public.student_ids x set state = 'no', card = '', why = 'You deleted the photo before it was checked.' where x.person = me;
    delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = me;
    delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = me;
    return 'no';
  end if;
  update public.student_ids x set card = '' where x.person = me; return i.state;
end $$;

revoke all on function private.clean_menu(jsonb) from public, anon, authenticated;
revoke all on function public.shops_list(), public.shop_save(bigint, jsonb), public.shop_drop(bigint), public.shop_tap(uuid, bigint, text, jsonb), public.shop_bought(bigint, numeric), public.shop_numbers(integer), public.shop_days(bigint, integer), public.shop_wanted(bigint, integer), public.id_uncard() from public, anon;
grant execute on function public.shops_list() to anon, authenticated;
grant execute on function public.shop_save(bigint, jsonb), public.shop_drop(bigint), public.shop_tap(uuid, bigint, text, jsonb), public.shop_bought(bigint, numeric), public.shop_numbers(integer), public.shop_days(bigint, integer), public.shop_wanted(bigint, integer), public.id_uncard() to authenticated;

-- The student ID card is read on the student's own phone. No photo is sent, so nobody looks at one. Every hostel group opens only through here.
alter table public.student_ids add column card_read boolean not null default false, drop constraint student_ids_num_check, add constraint student_ids_num_check check (num ~ '^([0-9]{4,7})?$');
update public.spaces set gate = true where kind = 'hostel';
-- Says to the app that this way is open.
create function public.id_by_phone() returns boolean language sql immutable set search_path = '' as $$ select true $$;
-- `seen`: the phone found the number, the name and the university on the card. That is the phone's word, so it opens men's hostels only when nobody
-- else gave the same number, and never a women's hostel: there the woman who looks after it says yes, by name and number. A confirmed university address counts more than the phone.
create function public.id_claim(num text, joined integer, sex text, lateral_entry boolean, hostel uuid, seen boolean) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); was public.student_ids; same boolean; mail boolean; twin boolean; st text;
begin
  if not private.may_post() or not exists (select 1 from public.profiles where id = me and role = 'student') then raise exception 'students only' using errcode = 'P0001'; end if;
  if coalesce(id_claim.num, '') = '' or not private.fits_hostel(hostel, id_claim.sex) then raise exception 'not valid' using errcode = '22023'; end if;
  select * into was from public.student_ids i where i.person = me;
  same := was.person is not null and was.num = id_claim.num and was.joined = id_claim.joined and was.sex = id_claim.sex;
  mail := exists (select 1 from auth.users u where u.id = me and u.email_confirmed_at is not null and lower(u.email) = id_claim.num || '@gbpuat.ac.in');
  twin := exists (select 1 from public.student_ids i where i.num = id_claim.num and i.person <> me);
  st := case when same and was.state = 'ok' and (id_claim.sex = 'm' or was.space = hostel) then 'ok' when id_claim.sex = 'm' and (mail or (coalesce(seen, false) and not twin)) then 'ok' else 'waiting' end;
  insert into public.student_ids as i (person, num, joined, sex, lateral_entry, space, card, state, card_read) values (me, id_claim.num, id_claim.joined, id_claim.sex, coalesce(id_claim.lateral_entry, false), hostel, '', st, coalesce(seen, false))
    on conflict (person) do update set num = excluded.num, joined = excluded.joined, sex = excluded.sex, lateral_entry = excluded.lateral_entry, space = excluded.space, card = '', state = excluded.state, why = '', card_read = excluded.card_read or (same and i.card_read), created_at = now();
  if st = 'ok' then perform private.into_hostel(me, hostel); return st; end if;
  if not (private.in_space(hostel) and same) then
    delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = me;
    delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = me;
    insert into public.space_asks (space, person) values (hostel, me) on conflict do nothing;
  end if;
  if not exists (select 1 from public.student_ids i where i.state = 'waiting' and i.person <> me) then perform private.tell_admins(); end if;
  return st;
end $$;
drop function public.id_list();
create function public.id_list() returns table (person uuid, name text, line text, num text, joined integer, sex text, lateral_entry boolean, hostel_name text, card text, twin boolean, card_read boolean, created_at timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), i.num, i.joined, i.sex, i.lateral_entry, coalesce(s.name, ''), i.card, exists (select 1 from public.student_ids o where o.num = i.num and o.person <> i.person), i.card_read, i.created_at
  from public.student_ids i join public.profiles p on p.id = i.person left join public.spaces s on s.id = i.space where i.state = 'waiting' and private.may_check(i.space, i.sex) order by i.sex, i.created_at limit 100 $$;
-- A student may delete the ID details at any time. Once checked, the hostel group stays open without them; before that the request is taken back.
create function public.id_forget() returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); st text;
begin
  select i.state into st from public.student_ids i where i.person = me for update; if st is null then return ''; end if;
  if st = 'ok' then update public.student_ids i set num = '', card = '' where i.person = me; return 'ok'; end if;
  delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = me;
  delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = me;
  delete from public.student_ids i where i.person = me; return '';
end $$;
-- No new photos of cards from now on.
drop policy "give own card" on storage.objects;
revoke all on function public.id_by_phone(), public.id_claim(text, integer, text, boolean, uuid, boolean), public.id_forget(), public.id_list() from public, anon;
grant execute on function public.id_by_phone(), public.id_claim(text, integer, text, boolean, uuid, boolean), public.id_forget(), public.id_list() to authenticated;

-- The name in somebody's email, in small letters under the name they chose. Only for people who logged in with Google: an address typed by hand may be anybody's.
-- Never the address: the part after @ is left out, and so are all digits (birth years, phone and student numbers). Phone accounts and number-only addresses give nothing.
create function private.mail_name(a text) returns text language sql immutable set search_path = '' as $$
  select case when length(regexp_replace(t, '[^a-z]', '', 'g')) >= 3 then left(t, 40) else '' end from (select btrim(regexp_replace(regexp_replace(lower(split_part(split_part(coalesce(a, ''), '@', 1), '+', 1)), '[^a-z]+', ' ', 'g'), '\s+', ' ', 'g')) t) x $$;
create function public.mail_names(who uuid[]) returns table (id uuid, mail text) language sql stable security definer set search_path = '' as $$
  select p.id, private.mail_name(u.email) from public.profiles p join auth.users u on u.id = p.id
  where private.may_post() and p.id = any (who[1:200]) and p.ready and not p.blocked and (u.raw_app_meta_data ->> 'provider' = 'google' or coalesce(u.raw_app_meta_data -> 'providers', '[]'::jsonb) ? 'google') and private.mail_name(u.email) <> '' $$;
revoke all on function private.mail_name(text), public.mail_names(uuid[]) from public, anon, authenticated; grant execute on function public.mail_names(uuid[]) to authenticated;

-- How many people use the app: one row for a person and a day (India time), nothing about what they opened.
-- Written when the app reports that it was opened. Read only as totals, by admins, through usage_numbers().
create table private.active_days (
  person uuid not null references public.profiles (id) on delete cascade,
  day date not null,
  primary key (person, day)
);
create index active_days_day on private.active_days (day);
alter table private.active_days enable row level security;
revoke all on private.active_days from public, anon, authenticated;

create function private.mark_day() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into private.active_days (person, day) values (new.id, (now() at time zone 'Asia/Kolkata')::date) on conflict do nothing;
  return null;
end $$;
revoke all on function private.mark_day() from public, anon, authenticated;
create trigger mark_day after insert or update of last_seen, here_at on public.profiles for each row execute function private.mark_day();

-- The days before counting began: what other records prove. These days are a least number, not a full one.
insert into private.active_days (person, day)
  select distinct p, (t at time zone 'Asia/Kolkata')::date from (
    select id p, created_at t from public.profiles union all select id, last_seen from public.profiles union all select id, here_at from public.profiles
    union all select sender, created_at from public.direct union all select sender, created_at from public.messages union all select author, created_at from public.posts
    union all select person, created_at from public.talk union all select owner, created_at from public.offers union all select person, created_at from public.study_papers
    union all select person, created_at from public.feedback union all select person, created_at from public.survey_answers union all select person, created_at from public.student_ids
  ) x where t is not null and exists (select 1 from public.profiles q where q.id = p) on conflict do nothing;

create function public.usage_numbers() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare t date := (now() at time zone 'Asia/Kolkata')::date; full_from constant date := '2026-12-26'; first date;
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  select min(day) into first from private.active_days;
  return (
    with who as (select id, (created_at at time zone 'Asia/Kolkata')::date j, installed, role, year, last_seen from public.profiles where ready and not blocked),
    act as (select a.person, a.day from private.active_days a join who on who.id = a.person),
    d as (select g::date d from generate_series(greatest(first, t - 29), t, interval '1 day') g),
    ret as (select n, t0.done, count(*) filter (where ok) base, count(*) filter (where ok and exists (select 1 from act where act.person = who.id and act.day = who.j + n)) back
      from unnest(array[1, 3, 7, 14, 30]) n
      cross join lateral (select exists (select 1 from who where who.j + n between full_from and t - 1) done) t0
      cross join lateral (select who.*, who.j + n between full_from and case when t0.done then t - 1 else t end ok from who) who group by n, t0.done),
    wk as (select id, date_trunc('week', j)::date w from who),
    coh as (select wk.w, k, count(*) size, count(*) filter (where exists (select 1 from act where act.person = wk.id and act.day between wk.w + 7 * k and wk.w + 7 * k + 6)) here
      from wk cross join generate_series(0, 7) k where wk.w >= date_trunc('week', t)::date - 49 and wk.w + 7 * k <= t group by 1, 2),
    churn as (select n, first <= t - (2 * n - 1) ready, t + (first - (t - (2 * n - 1))) from_day,
      (select count(distinct person) from act where day between t - (2 * n - 1) and t - n) base,
      (select count(distinct a.person) from act a where a.day between t - (2 * n - 1) and t - n and not exists (select 1 from act b where b.person = a.person and b.day > t - n)) gone
      from unnest(array[7, 30]) n),
    did as (select 'Wrote to a person' what, 1 o, sender p from public.direct where created_at > now() - interval '7 days' union all select 'Wrote in a group', 2, author from public.posts where created_at > now() - interval '7 days'
      union all select 'Put up an offer or a wish', 3, owner from public.offers where created_at > now() - interval '7 days' union all select 'Wrote in Discussions', 4, person from public.talk where created_at > now() - interval '7 days'
      union all select 'Gave a paper or outline', 5, person from public.study_papers where created_at > now() - interval '7 days')
    select jsonb_build_object(
      'at', now(), 'first', first, 'full_from', full_from, 'people', (select count(*) from who), 'installed', (select count(*) from who where installed),
      'dau', (select count(*) from act where day = t), 'yesterday', (select count(*) from act where day = t - 1),
      'wau', (select count(distinct person) from act where day > t - 7), 'mau', (select count(distinct person) from act where day > t - 30),
      'before', (select count(*) from who where j < t), 'again', (select count(*) from who where j < t and exists (select 1 from act where act.person = who.id and act.day > who.j)),
      'per', (select round(count(*)::numeric / nullif(count(distinct person), 0), 1) from act where day > t - 7),
      'quiet', (select count(*) from who where last_seen < now() - interval '7 days'),
      'days', (select jsonb_agg(jsonb_build_object('d', d.d, 'n', (select count(*) from act where day = d.d), 'new', (select count(*) from who where j = d.d)) order by d.d) from d),
      'keep', (select jsonb_agg(jsonb_build_object('n', n, 'base', base, 'back', back, 'done', done) order by n) from ret),
      'weeks', (select coalesce(jsonb_agg(jsonb_build_object('w', w, 'size', size, 'here', l) order by w desc), '[]') from (select w, max(size) size, jsonb_agg(here order by k) l from coh group by w) x),
      'churn', (select jsonb_agg(jsonb_build_object('n', n, 'ready', ready, 'from', from_day, 'base', base, 'gone', gone) order by n) from churn),
      'did', (select coalesce(jsonb_agg(jsonb_build_object('what', what, 'n', n) order by o), '[]') from (select what, o, count(distinct p) n from did group by 1, 2) x),
      'who', (select coalesce(jsonb_agg(jsonb_build_object('k', k, 'all', a, 'here', h) order by a desc), '[]') from (select case when year = 'Driver' then 'driver' when role = 'student' then coalesce(nullif(year, ''), 'student') when role = '' then 'not said' else role end k, count(*) a, count(*) filter (where exists (select 1 from act where act.person = who.id and act.day > t - 7)) h from who group by 1) x)
    ));
end $$;
revoke all on function public.usage_numbers() from public, anon;
grant execute on function public.usage_numbers() to authenticated;

-- Every hostel group opens only after a person has checked the ID. Until now men's groups opened as soon as any photo was sent.
update public.spaces set gate = true where kind = 'hostel' and not gate;
-- Whoever is inside with an ID that nobody has checked goes back to waiting.
with o as (delete from public.space_members m using public.spaces s, public.student_ids i where s.id = m.space and s.kind = 'hostel' and i.person = m.person and i.space = m.space and i.state = 'waiting' returning m.space, m.person)
insert into public.space_asks (space, person) select space, person from o on conflict do nothing;

-- A survey can go only to the people who use Campus Market: who put something up, or wrote about an offer. {"market": true}
create or replace function private.fits(p public.profiles, a jsonb) returns boolean language sql stable set search_path = '' as $$
  select p.ready and not p.blocked and (coalesce(a -> 'roles', '[]') = '[]' or a -> 'roles' ? p.role) and (coalesce(a ->> 'college', '') = '' or a ->> 'college' = p.college)
    and (coalesce(a ->> 'market', '') <> 'true' or exists (select 1 from public.offers o where o.owner = p.id) or exists (select 1 from public.messages m where p.id in (m.buyer, m.seller)))
$$;

-- One conversation between each person and the whole team that runs the app. Any admin reads and answers it; the person sees "the team".
create table public.team_mail (id bigint generated always as identity primary key, person uuid not null references public.profiles(id) on delete cascade, sender uuid references public.profiles(id) on delete set null, from_team boolean not null, body text not null check (char_length(btrim(body)) between 1 and 1000), nonce uuid unique, read_at timestamptz, created_at timestamptz not null default now());
create index team_mail_person on public.team_mail (person, id desc); create index team_mail_sender on public.team_mail (sender); create index team_mail_new on public.team_mail (from_team, person) where read_at is null;
alter table public.team_mail enable row level security; revoke all on public.team_mail from public, anon, authenticated;   -- functions only
-- Mine from the team, and for an admin also the people who wait for an answer.
create function private.team_unread(me uuid) returns bigint language sql stable security definer set search_path = '' as $$
  select (select count(*) from public.team_mail where person = me and from_team and read_at is null) + case when private.is_admin() then (select count(distinct person) from public.team_mail where not from_team and read_at is null) else 0 end $$;
-- `who` empty: I write to the team. Otherwise an admin writes to that person as the team.
create function public.team_say(who uuid, words text, once uuid) returns bigint language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); team boolean := who is not null; p uuid := coalesce(who, me); w text := left(btrim(coalesce(words, '')), 1000); n bigint;
begin
  if me is null or w = '' then raise exception 'not allowed' using errcode = '42501'; end if;
  if team and not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  if not exists (select 1 from public.profiles where id = p and ready and not blocked) then raise exception 'cannot write to this person' using errcode = 'P0001'; end if;
  if once is not null then select id into n from public.team_mail where nonce = once and sender = me; if n is not null then return n; end if; end if;
  if (select count(*) from public.team_mail where sender = me and created_at > now() - interval '1 hour') >= (case when team then 100 else 30 end) then raise exception 'too many messages' using errcode = 'P0001'; end if;
  insert into public.team_mail (person, sender, from_team, body, nonce) values (p, me, team, w, once) returning id into n;
  if team then
    update public.team_mail set read_at = now() where person = p and not from_team and read_at is null; perform private.note('wrote as the team to', (select name from public.profiles where id = p));
    if exists (select 1 from public.push_subs where person = p) then perform private.push_out('teammail', n::text, 0); end if; perform private.poke('u.' || p);
  -- One notification for the team until somebody reads, not one for each line.
  elsif not exists (select 1 from public.team_mail where person = p and not from_team and read_at is null and id <> n) and exists (select 1 from public.push_subs s join public.profiles a on a.id = s.person where a.admin) then perform private.push_out('teamask', n::text, 0); end if;
  return n;
end $$;
create function public.team_thread(who uuid default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); team boolean := who is not null; p uuid := coalesce(who, me); r jsonb;
begin
  if me is null or (team and not private.is_admin()) then raise exception 'not allowed' using errcode = '42501'; end if;
  update public.team_mail set read_at = now() where person = p and from_team = (not team) and read_at is null;
  select jsonb_build_object('name', x.name, 'line', private.line(x), 'icon', x.icon, 'list', (select coalesce(jsonb_agg(jsonb_build_object('id', m.id, 'mine', m.from_team = team, 'by', case when team and m.from_team then (select split_part(s.name, ' ', 1) from public.profiles s where s.id = m.sender) end, 'body', m.body, 'at', m.created_at, 'seen', m.read_at is not null) order by m.id), '[]') from (select * from public.team_mail where person = p order by id desc limit 200) m)) into r from public.profiles x where x.id = p;
  return r;
end $$;
create function public.team_inbox() returns table (person uuid, name text, line text, icon text, body text, from_team boolean, by_name text, at timestamptz, unread bigint) language sql stable security definer set search_path = '' as $$
  with last as (select distinct on (t.person) t.* from public.team_mail t order by t.person, t.id desc), new as (select u.person, count(*) n from public.team_mail u where not u.from_team and u.read_at is null group by u.person)
  select p.id, p.name, private.line(p), p.icon, left(m.body, 140), m.from_team, coalesce(split_part(s.name, ' ', 1), ''), m.created_at, coalesce(w.n, 0)
  from last m join public.profiles p on p.id = m.person left join new w on w.person = m.person left join public.profiles s on m.from_team and s.id = m.sender where private.is_admin() order by (w.n is not null) desc, m.created_at desc limit 300 $$;
-- For the row on top of Messages.
create function public.team_row() returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('n', (select count(*) from public.team_mail where person = (select auth.uid()) and from_team and read_at is null), 'last', (select left(body, 140) from public.team_mail where person = (select auth.uid()) order by id desc limit 1), 'waiting', case when private.is_admin() then (select count(distinct person) from public.team_mail where not from_team and read_at is null) end) where (select auth.uid()) is not null $$;
do $$ declare d text := pg_get_functiondef('public.chat_unread()'::regprocedure); begin if position('jsonb_build_object(''n'', (select' in d) = 0 then raise exception 'chat_unread is not as expected'; end if; execute replace(d, 'jsonb_build_object(''n'', (select', 'jsonb_build_object(''n'', private.team_unread(me) + (select'); end $$;
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_mail;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if what = 'teammail' then return (select jsonb_build_object('title', 'The Pantnagar Campus team', 'body', left(m.body, 120), 'url', '#teamchat', 'tag', 'teammail', 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = m.person)) from public.team_mail m where m.id::text = row_id);
  elsif what = 'teamask' then return (select jsonb_build_object('title', p.name || ' wrote to the team', 'body', left(m.body, 120), 'url', '#teamchat/' || p.id, 'tag', 'teamask.' || p.id, 'to', (select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s join public.profiles a on a.id = s.person where a.admin and a.id <> m.sender)) from public.team_mail m join public.profiles p on p.id = m.person where m.id::text = row_id); end if;
  return private.push_job_before_mail(what, row_id, page);
end $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_mail(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;
revoke all on function private.team_unread(uuid), public.team_say(uuid, text, uuid), public.team_thread(uuid), public.team_inbox(), public.team_row() from public, anon, authenticated;
grant execute on function public.team_say(uuid, text, uuid), public.team_thread(uuid), public.team_inbox(), public.team_row() to authenticated;

-- Who said yes to which version of the terms and the privacy policy, and who said that they are 18 or older. Each with the server's time.
-- Accounts are only from 18 (rule of 28 December 2026). The app asks for the month and year of birth, works it out on the phone and
-- never sends them, so they cannot be kept here. It is the person's word, not proof.
-- One row for a person and a version. Nobody reads the table through the app; it goes when the account goes.
create table private.agreements (
  person uuid not null references public.profiles (id) on delete cascade,
  version text not null check (version ~ '^20\d\d-\d\d-\d\d$'),
  at timestamptz not null default now(),
  adult_at timestamptz,   -- when they said "18 or older"; empty: not asked yet
  primary key (person, version)
);
alter table private.agreements enable row level security;
revoke all on private.agreements from public, anon, authenticated;

-- The first yes to a version stays as it was given. "18 or older" can be added to it later, and is never taken back here.
create function public.agree(version text, adult boolean) returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not allowed' using errcode = '42501'; end if;
  insert into private.agreements as a (person, version, adult_at) values (auth.uid(), agree.version, case when agree.adult then now() end)
  on conflict on constraint agreements_pkey do update set adult_at = coalesce(a.adult_at, excluded.adult_at);
end $$;
revoke all on function public.agree(text, boolean) from public, anon;
grant execute on function public.agree(text, boolean) to authenticated;

-- The newest version this person said yes to, or null.
create function public.my_agreement() returns text language sql stable security definer set search_path = '' as $$
  select max(a.version) from private.agreements a where a.person = (select auth.uid());
$$;
revoke all on function public.my_agreement() from public, anon;
grant execute on function public.my_agreement() to authenticated;

-- Whether this person ever said that they are 18 or older. For the screen that asks everybody once (A.AGE_ONCE in entry.js, switched off).
create function public.said_adult() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from private.agreements a where a.person = (select auth.uid()) and a.adult_at is not null);
$$;
revoke all on function public.said_adult() from public, anon;
grant execute on function public.said_adult() to authenticated;

-- The crash alarm: which errors broke a screen on somebody's phone, how often and since when. One row for each different error, never one for a person.
-- Written by the app without a login (campus/app/crash.js), so nobody can be recognised. Read only as a list, by the team, through crash_list().
create table private.crashes (
  id bigint generated always as identity primary key,
  what text not null, file text not null, line integer not null,
  screens text[] not null, browsers text[] not null, version text not null,
  times integer not null default 1,
  day date not null, today integer not null default 1,   -- how often on that day, for the limit
  first_at timestamptz not null default now(), last_at timestamptz not null default now(),
  unique (what, file, line)
);
create index crashes_last on private.crashes (last_at);
alter table private.crashes enable row level security;   -- no policies: only the functions below
revoke all on private.crashes from public, anon, authenticated;

-- One error. The phone has cleaned the text already; what still looks like an address, a number or a login is not kept, and neither is anything in another form.
-- Limits for all phones together: 50 new errors in 24 hours, 3000 reports a day. What is over them is left out without a word. 30 days after it last happened, an error is deleted.
create function public.crash_note(words text, file_name text, line_no integer, screen text, app_version text, browser text) returns void language plpgsql security definer set search_path = '' as $$
declare t date := (now() at time zone 'Asia/Kolkata')::date;
begin
  if words is null or file_name is null or line_no is null or screen is null or app_version is null or browser is null
    or char_length(words) not between 1 and 200 or words ~ '[^ -~]' or words ~* '@|://|[0-9]{4}|[0-9a-f]{8}-[0-9a-f]{4}|[a-z0-9_-]{41}'
    or file_name !~ '^[A-Za-z0-9_.-]{1,60}$' or file_name ~ '[0-9]{4}' or line_no not between 0 and 999999 or screen !~ '^[a-z]{1,20}(/[a-z]{1,20})?$'
    or app_version !~ '^([0-9a-f]{12}|dev)$' or browser !~ '^[A-Za-z ]{1,20}( [0-9]{1,3})?, [A-Za-z]{1,10}$' then return; end if;
  delete from private.crashes where last_at < now() - interval '30 days';
  if (select coalesce(sum(c.today), 0) from private.crashes c where c.day = t) >= 3000 then return; end if;
  if not exists (select 1 from private.crashes c where c.what = words and c.file = file_name and c.line = line_no)
    and (select count(*) from private.crashes c where c.first_at > now() - interval '1 day') >= 50 then return; end if;
  insert into private.crashes as c (what, file, line, screens, browsers, version, day) values (words, file_name, line_no, array[screen], array[browser], app_version, t)
  on conflict (what, file, line) do update set times = c.times + 1, today = case when c.day = t then c.today + 1 else 1 end, day = t, last_at = now(), version = excluded.version,
    screens = case when screen = any (c.screens) or cardinality(c.screens) >= 6 then c.screens else c.screens || excluded.screens end,
    browsers = case when browser = any (c.browsers) or cardinality(c.browsers) >= 6 then c.browsers else c.browsers || excluded.browsers end;
end $$;
revoke all on function public.crash_note(text, text, integer, text, text, text) from public, anon, authenticated;
grant execute on function public.crash_note(text, text, integer, text, text, text) to anon;   -- the app never sends it with a login

-- For everybody on the team, like the rest of the dashboard: the 50 newest and the 50 most frequent.
create function public.crash_list() returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin() then raise exception 'not allowed' using errcode = '42501'; end if;
  delete from private.crashes where last_at < now() - interval '30 days';
  return (select coalesce(jsonb_agg(jsonb_build_object('what', x.what, 'file', x.file, 'line', x.line, 'screens', x.screens, 'browsers', x.browsers, 'version', x.version, 'times', x.times, 'first_at', x.first_at, 'last_at', x.last_at) order by x.last_at desc), '[]')
    from (select c.*, row_number() over (order by c.last_at desc) newest, row_number() over (order by c.times desc, c.last_at desc) often from private.crashes c) x where x.newest <= 50 or x.often <= 50);
end $$;
revoke all on function public.crash_list() from public, anon, authenticated;
grant execute on function public.crash_list() to authenticated;

-- A university address opens a men's hostel group only when Google has shown that it is the person's own. People who register with a
-- password get no confirmation email, so Supabase marks any address they type as confirmed. Everything else here is as in 20261226_id_by_phone.sql.
create or replace function public.id_claim(num text, joined integer, sex text, lateral_entry boolean, hostel uuid, seen boolean) returns text language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); was public.student_ids; same boolean; mail boolean; twin boolean; st text;
begin
  if not private.may_post() or not exists (select 1 from public.profiles where id = me and role = 'student') then raise exception 'students only' using errcode = 'P0001'; end if;
  if coalesce(id_claim.num, '') = '' or not private.fits_hostel(hostel, id_claim.sex) then raise exception 'not valid' using errcode = '22023'; end if;
  select * into was from public.student_ids i where i.person = me;
  same := was.person is not null and was.num = id_claim.num and was.joined = id_claim.joined and was.sex = id_claim.sex;
  mail := exists (select 1 from auth.users u where u.id = me and u.email_confirmed_at is not null and (u.raw_app_meta_data ->> 'provider' = 'google' or coalesce(u.raw_app_meta_data -> 'providers', '[]'::jsonb) ? 'google') and lower(u.email) = id_claim.num || '@gbpuat.ac.in');
  twin := exists (select 1 from public.student_ids i where i.num = id_claim.num and i.person <> me);
  st := case when same and was.state = 'ok' and (id_claim.sex = 'm' or was.space = hostel) then 'ok' when id_claim.sex = 'm' and (mail or (coalesce(seen, false) and not twin)) then 'ok' else 'waiting' end;
  insert into public.student_ids as i (person, num, joined, sex, lateral_entry, space, card, state, card_read) values (me, id_claim.num, id_claim.joined, id_claim.sex, coalesce(id_claim.lateral_entry, false), hostel, '', st, coalesce(seen, false))
    on conflict (person) do update set num = excluded.num, joined = excluded.joined, sex = excluded.sex, lateral_entry = excluded.lateral_entry, space = excluded.space, card = '', state = excluded.state, why = '', card_read = excluded.card_read or (same and i.card_read), created_at = now();
  if st = 'ok' then perform private.into_hostel(me, hostel); return st; end if;
  if not (private.in_space(hostel) and same) then
    delete from public.space_asks a using public.spaces x where x.id = a.space and x.kind = 'hostel' and a.person = me;
    delete from public.space_members m using public.spaces x where x.id = m.space and x.kind = 'hostel' and m.person = me;
    insert into public.space_asks (space, person) values (hostel, me) on conflict do nothing;
  end if;
  if not exists (select 1 from public.student_ids i where i.state = 'waiting' and i.person <> me) then perform private.tell_admins(); end if;
  return st;
end $$;

-- "Private" holds everywhere: name, studies and email name show only to those a person writes with, sells to or wrote in front of.
-- Every hostel group opens only after a person has checked the student ID: not by what the phone read, and not by an email address.
-- A checked ID counts for one women's hostel or for any men's hostel. A block also stops messages about an offer.
create function private.knows(p public.profiles) returns boolean language sql stable security definer set search_path = '' as $$
  select p.id = me.id or p.seen_as = 'public'
    or exists (select 1 from public.posts q join public.space_members m on m.space = q.space and m.person = me.id where q.author = p.id and not q.hidden)
    or exists (select 1 from public.direct d where d.a = least(p.id, me.id) and d.b = greatest(p.id, me.id))
    or exists (select 1 from public.messages g where (g.buyer = p.id and g.seller = me.id) or (g.seller = p.id and g.buyer = me.id))
    or exists (select 1 from public.offers o where o.owner = p.id and o.open and not o.hidden)
    or exists (select 1 from public.talk t where t.person = p.id and t.ok and not t.hidden)
  from (select (select auth.uid()) id) me
$$;
revoke all on function private.knows(public.profiles) from public, anon, authenticated;

do $$ declare r record; d text; begin
  for r in select * from (values
    -- Who has a message: a private person who never wrote in this group is left out.
    ('public.chat_info(text, bigint)', 'where m.space = c.x and m.person <> me)', 'where m.space = c.x and m.person <> me and (p.seen_as <> ''private'' or exists (select 1 from public.posts w where w.space = c.x and w.author = p.id and not w.hidden)))'),
    -- About an offer: the seller only once somebody wrote, the other only while the offer can be seen or once they wrote.
    ('private.talk_of(text)', 'if s is null or me not in (s, b) then return; end if;', 'if s is null or me not in (s, b) or s = b then return; end if;
    if not exists (select 1 from public.messages m where m.offer = o and m.buyer = b) and (me = s or exists (select 1 from public.offers f where f.id = o and f.hidden)) then return; end if;'),
    ('public.mail_names(uuid[])', 'and p.ready and not p.blocked', 'and p.ready and not p.blocked and private.knows(p)'),
    ('public.id_save(text, integer, text, boolean, uuid, text)', 'when same and coalesce(card, '''') = '''' then was.state', 'when same and coalesce(card, '''') = '''' and (was.state <> ''ok'' or was.space = hostel or was.decided_at is not null and exists (select 1 from public.spaces h where h.id = hostel and h.sex = ''m'')) then was.state'),
    ('public.id_save(text, integer, text, boolean, uuid, text)', 'created_at = now();', 'created_at = now(), decided_at = case when same then i.decided_at end;'),
    -- decided_at says that a person looked. Without it, "ok" was the phone's word: it stays for the hostel it opened, and opens no other.
    ('public.id_claim(text, integer, text, boolean, uuid, boolean)', '(id_claim.sex = ''m'' or was.space = hostel) then ''ok'' when id_claim.sex = ''m'' and (mail or (coalesce(seen, false) and not twin)) then ''ok'' else', '(was.space = hostel or was.decided_at is not null and exists (select 1 from public.spaces h where h.id = hostel and h.sex = ''m'')) then ''ok'' else'),
    ('public.id_claim(text, integer, text, boolean, uuid, boolean)', 'created_at = now();', 'created_at = now(), decided_at = case when same then i.decided_at end;'),
    ('private.check_message()', 'select name into new.buyer_name', 'if exists (select 1 from private.direct_blocks k where (k.by = new.buyer and k.who = new.seller) or (k.by = new.seller and k.who = new.buyer)) then raise exception ''cannot write to this person'' using errcode = ''P0001''; end if;
  select name into new.buyer_name')
  ) v(f, a, b) loop
    d := pg_get_functiondef(r.f::regprocedure); if position(r.a in d) = 0 then raise exception '% is not as expected', r.f; end if; execute replace(d, r.a, r.b);
  end loop;
end $$;

-- When a message arrived and was seen comes only through chat_open and chat_info, which ask whether the person shows it.
revoke select on public.messages from authenticated;
grant select (id, offer, buyer, seller, sender, buyer_name, body, read, created_at, reply, photo, edited_at, gone_at) on public.messages to authenticated;

-- Tuk-tuk rides: a student asks, the nearest free driver is asked, both see each other until the ride ends. Cash; the app knows no fare.
-- Everything is decided here. The app calls the functions at the end (campus/tuktuk/rides.js); no table can be read directly.
-- Everything that changes a ride first takes one lock for all rides (private.ride_lock), so two drivers can never get one ride. The unique
-- indexes say the same a second time. Nothing waits for a scheduler: whoever asks for the state moves what is late (private.ride_move).

-- People who drive. Nobody drives before the owner has said yes. Only the newest position is here, only on duty.
create table private.ride_drivers (
  person uuid primary key references public.profiles (id) on delete cascade,
  name text not null check (char_length(name) between 2 and 40),
  tag text not null check (tag ~ '^[A-Za-z0-9 -]{2,14}$'),       -- the number on the tuk-tuk
  state text not null default 'waiting' check (state in ('waiting', 'ok', 'stopped', 'no')),
  note text not null default '' check (char_length(note) <= 300),  -- from the owner, shown to the driver
  asked_at timestamptz not null default now(),
  duty boolean not null default false,
  phone text not null default '' check (char_length(phone) <= 40), -- a random word: which phone is on duty
  lat double precision, lng double precision, heading real, speed real,
  at timestamptz not null default now(),                           -- when the phone last sent a position
  check (duty or lat is null)
);

create table private.rides (
  id uuid primary key default gen_random_uuid(),
  student uuid not null references public.profiles (id) on delete cascade,
  driver uuid references private.ride_drivers (person) on delete set null,
  state text not null default 'searching' check (state in ('searching', 'accepted', 'arrived', 'riding', 'done', 'cancelled', 'nobody')),
  from_name text not null, from_lat double precision, from_lng double precision,   -- the points are deleted 24 hours after the end
  to_name text not null, to_lat double precision, to_lng double precision,
  people smallint not null check (people between 1 and 4),
  km numeric(5, 1) not null,
  code text not null default '', tries smallint not null default 0, locked_until timestamptz,
  asked_at timestamptz not null, accepted_at timestamptz, arrived_at timestamptz, started_at timestamptz, ended_at timestamptz,
  cancelled_by text not null default '' check (cancelled_by in ('', 'student', 'driver', 'team', 'time')),
  why text not null default '' check (char_length(why) <= 60),
  driver_stars smallint check (driver_stars between 1 and 5), driver_words text not null default '',   -- about the driver, from the student
  rider_stars smallint check (rider_stars between 1 and 5), rider_words text not null default '',      -- about the student, from the driver
  check (state not in ('accepted', 'arrived', 'riding') or driver is not null),
  check ((state in ('done', 'cancelled', 'nobody')) = (ended_at is not null))
);
create unique index rides_one_student on private.rides (student) where ended_at is null;
create unique index rides_one_driver on private.rides (driver) where ended_at is null;
create index rides_student on private.rides (student, asked_at desc);
create index rides_driver on private.rides (driver, ended_at desc);
create index rides_points on private.rides (ended_at) where from_lat is not null;
create index rides_ended on private.rides (ended_at);

create table private.ride_offers (
  id uuid primary key default gen_random_uuid(),
  ride uuid not null references private.rides (id) on delete cascade,
  driver uuid not null references private.ride_drivers (person) on delete cascade,
  state text not null default 'open' check (state in ('open', 'yes', 'no', 'late', 'gone')),
  until timestamptz not null
);
create unique index ride_offers_one_ride on private.ride_offers (ride) where state = 'open';
create unique index ride_offers_one_driver on private.ride_offers (driver) where state = 'open';
create index ride_offers_ride on private.ride_offers (ride, driver);
create index ride_offers_driver on private.ride_offers (driver);

create table private.ride_reports (
  id bigint generated always as identity primary key,
  ride uuid not null references private.rides (id) on delete cascade,
  by uuid not null references public.profiles (id) on delete cascade,
  why text not null check (char_length(why) between 1 and 60),
  note text not null default '' check (char_length(note) <= 300),
  at timestamptz not null default now(),
  closed_at timestamptz, answer text not null default '' check (char_length(answer) <= 300),
  unique (ride, by)
);
create index ride_reports_by on private.ride_reports (by);

-- The switch for the whole booking. Off until the owner turns it on; while it is off, only the owner and the testers can use it.
create table private.ride_switch (one boolean primary key default true check (one), on_ boolean not null default false);
insert into private.ride_switch default values;
create table private.ride_testers (person uuid primary key references public.profiles (id) on delete cascade, at timestamptz not null default now());
alter table private.ride_switch enable row level security;
alter table private.ride_testers enable row level security;
revoke all on private.ride_switch, private.ride_testers from public, anon, authenticated;

alter table private.ride_drivers enable row level security;   -- no policies: only the functions below
alter table private.rides enable row level security;
alter table private.ride_offers enable row level security;
alter table private.ride_reports enable row level security;
revoke all on private.ride_drivers, private.rides, private.ride_offers, private.ride_reports from public, anon, authenticated;

-- Small helpers ------------------------------------------------------------------------------------------------
create function private.ride_lock() returns void language sql volatile set search_path = '' as $$ select pg_catalog.pg_advisory_xact_lock(20261230) $$;
create function private.ride_no(code text) returns void language plpgsql set search_path = '' as $$
begin raise exception 'ride:%', code using errcode = case when code in ('login', 'not_allowed') then '42501' else 'P0001' end; end $$;
create function private.ride_first(name text) returns text language sql immutable set search_path = '' as $$ select split_part(btrim(coalesce(name, '')), ' ', 1) $$;
-- Text that the other person will read: no control characters, no brackets, no phone number, no email address.
create function private.ride_text(t text, most integer) returns text language sql immutable set search_path = '' as $$
  select left(btrim(regexp_replace(regexp_replace(regexp_replace(coalesce(t, ''), '[[:cntrl:]<>]', ' ', 'g'), '[^ ]+@[^ ]+', '', 'g'), '[0-9]([ .-]?[0-9]){8,}', '', 'g')), most) $$;
-- Metres in a straight line. The same numbers as campus/tuktuk/radarGeo.js. Roads here are about 1.3 times as long.
create function private.ride_metres(lat1 double precision, lng1 double precision, lat2 double precision, lng2 double precision) returns double precision language sql immutable set search_path = '' as $$
  select sqrt(power((lat1 - lat2) * 110540, 2) + power((lng1 - lng2) * 97343, 2)) $$;
create function private.ride_minutes(metres double precision) returns integer language sql immutable set search_path = '' as $$ select greatest(1, round(metres * 1.3 / 4.2 / 60))::integer $$;
create function private.ride_inside(lat double precision, lng double precision) returns boolean language sql immutable set search_path = '' as $$
  select coalesce(lat between 28.98 and 29.055 and lng between 79.42 and 79.525, false) $$;
-- { lat, lng, name } from the phone, or an error.
create function private.ride_place(p jsonb) returns jsonb language plpgsql immutable set search_path = '' as $$
begin
  if jsonb_typeof(p) is distinct from 'object' or jsonb_typeof(p -> 'lat') is distinct from 'number' or jsonb_typeof(p -> 'lng') is distinct from 'number' then perform private.ride_no('place'); end if;
  if abs((p ->> 'lat')::numeric) > 90 or abs((p ->> 'lng')::numeric) > 180 or not private.ride_inside((p ->> 'lat')::double precision, (p ->> 'lng')::double precision) then perform private.ride_no('place'); end if;
  return jsonb_build_object('lat', p -> 'lat', 'lng', p -> 'lng', 'name', coalesce(nullif(private.ride_text(p ->> 'name', 60), ''), 'Campus road'));
end $$;
-- The average of the stars, but only from three on: before that a person could tell who gave which.
create function private.ride_stars(who uuid, drives boolean) returns numeric language sql stable security definer set search_path = '' as $$
  select case when count(*) >= 3 then round(avg(s), 1) end from (select driver_stars s from private.rides where drives and driver = who union all select rider_stars from private.rides where not drives and student = who) x where s is not null $$;

-- May this person book or drive now: the switch is on, or they are the owner or a tester.
create function private.ride_admits(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from private.ride_switch s where s.on_) or exists (select 1 from private.ride_testers x where x.person = who)
    or exists (select 1 from public.team t join public.profiles p on p.id = t.person where t.person = who and t.owner and p.admin and not p.blocked) $$;

-- What one of the two people may see of a ride. The code only for the student, the position only while the ride is open and fresh.
create function private.ride_json(r private.rides, me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$
  select jsonb_build_object('id', r.id, 'state', r.state, 'from', jsonb_build_object('name', r.from_name, 'lat', r.from_lat, 'lng', r.from_lng), 'to', jsonb_build_object('name', r.to_name, 'lat', r.to_lat, 'lng', r.to_lng),
    'people', r.people, 'km', r.km, 'code', case when r.student = me and r.state in ('accepted', 'arrived') then r.code end,
    'driver', (select jsonb_build_object('name', private.ride_first(d.name), 'tag', d.tag, 'rating', private.ride_stars(d.person, true),
        'lat', case when f.ok then d.lat end, 'lng', case when f.ok then d.lng end, 'heading', case when f.ok then d.heading end, 'at', case when f.ok then d.at end)
      from private.ride_drivers d, lateral (select r.ended_at is null and d.lat is not null and d.at > clock_timestamp() - interval '2 minutes' ok) f where d.person = r.driver),
    'rider', case when r.driver = me then (select jsonb_build_object('name', private.ride_first(p.name), 'rating', private.ride_stars(p.id, false)) from public.profiles p where p.id = r.student) end,
    'my_stars', case when r.student = me then r.driver_stars else r.rider_stars end,
    'asked_at', r.asked_at, 'accepted_at', r.accepted_at, 'arrived_at', r.arrived_at, 'started_at', r.started_at, 'ended_at', r.ended_at, 'cancelled_by', nullif(r.cancelled_by, ''), 'why', r.why)
  where me in (r.student, r.driver) $$;
-- The open ride, otherwise the one that ended in the last ten minutes, so that a page opened again still shows the stars or the reason.
create function private.ride_student_state(me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$
  select jsonb_build_object('now', clock_timestamp(), 'ride', (select private.ride_json(r, me) from private.rides r where r.student = me and (r.ended_at is null or r.ended_at > clock_timestamp() - interval '10 minutes') order by r.ended_at desc nulls first limit 1)) $$;
create function private.ride_driver_state(me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$
  select jsonb_build_object('now', clock_timestamp(), 'duty', coalesce((select d.duty from private.ride_drivers d where d.person = me), false), 'phone', (select nullif(d.phone, '') from private.ride_drivers d where d.person = me and d.duty),
    'offer', (select jsonb_build_object('id', o.id, 'left', greatest(0, ceil(extract(epoch from o.until - clock_timestamp())))::integer, 'from', jsonb_build_object('name', r.from_name, 'lat', r.from_lat, 'lng', r.from_lng), 'to', jsonb_build_object('name', r.to_name, 'lat', r.to_lat, 'lng', r.to_lng),
        'people', r.people, 'km', r.km, 'rider', (select jsonb_build_object('name', private.ride_first(p.name), 'rating', private.ride_stars(p.id, false)) from public.profiles p where p.id = r.student))
      from private.ride_offers o join private.rides r on r.id = o.ride where o.driver = me and o.state = 'open' and o.until > clock_timestamp()),
    'ride', (select private.ride_json(r, me) from private.rides r where r.driver = me and (r.ended_at is null or r.ended_at > clock_timestamp() - interval '10 minutes') order by r.ended_at desc nulls first limit 1)) $$;

-- A phone alert, only if the person has a phone that wants them. `what` is read by push_job below.
create function private.ride_tell(who uuid, what text, about text) returns void language plpgsql security definer set search_path = '' as $$
begin if exists (select 1 from public.push_subs s where s.person = who) then perform private.push_out(what, about, 0); end if; end $$;

-- Moving on ----------------------------------------------------------------------------------------------------
-- Who may not drive now goes off duty, after the ride that is running. Old things go: a position after 2 minutes of silence, duty after 15, points 24 hours after the end, a ride after 90 days (not while a report is open).
create function private.ride_old() returns boolean language sql volatile security definer set search_path = '' as $$
  select exists (select 1 from private.ride_drivers d where d.lat is not null and d.at <= clock_timestamp() - interval '2 minutes')
    or exists (select 1 from private.ride_drivers d where d.duty and (d.at <= clock_timestamp() - interval '15 minutes' or not private.ride_admits(d.person)) and not exists (select 1 from private.rides r where r.driver = d.person and r.ended_at is null))
    or exists (select 1 from private.rides r where r.from_lat is not null and r.ended_at <= clock_timestamp() - interval '24 hours')
    or exists (select 1 from private.rides r where r.ended_at <= clock_timestamp() - interval '90 days' and not exists (select 1 from private.ride_reports x where x.ride = r.id and x.closed_at is null)) $$;
create function private.ride_clean() returns void language plpgsql security definer set search_path = '' as $$
declare t timestamptz := clock_timestamp();
begin
  update private.ride_drivers set lat = null, lng = null, heading = null, speed = null where lat is not null and at <= t - interval '2 minutes';
  update private.ride_drivers d set duty = false, phone = '', lat = null, lng = null, heading = null, speed = null where d.duty and (d.at <= t - interval '15 minutes' or not private.ride_admits(d.person)) and not exists (select 1 from private.rides r where r.driver = d.person and r.ended_at is null);
  update private.rides set from_lat = null, from_lng = null, to_lat = null, to_lng = null where from_lat is not null and ended_at <= t - interval '24 hours';
  delete from private.rides r where r.ended_at <= t - interval '90 days' and not exists (select 1 from private.ride_reports x where x.ride = r.id and x.closed_at is null);
end $$;

-- Ends what is late and asks the next driver. Called by everything below; does nothing, and takes no lock, when nothing is due.
create function private.ride_move() returns void language plpgsql security definer set search_path = '' as $$
declare t timestamptz := clock_timestamp(); r private.rides; d uuid; o uuid; ends timestamptz;
begin
  if not (exists (select 1 from private.rides x where x.ended_at is null and (x.state = 'searching' or coalesce(x.started_at, x.accepted_at) <= t - interval '1 hour')) or private.ride_old()) then return; end if;
  perform private.ride_lock(); t := clock_timestamp();
  perform private.ride_clean();
  -- Two seconds more than the driver sees, for a slow connection.
  update private.ride_offers set state = 'late' where state = 'open' and until + interval '2 seconds' <= t;
  update private.rides set state = 'nobody', ended_at = t where state = 'searching' and asked_at + interval '3 minutes' <= t;
  update private.rides set state = 'cancelled', cancelled_by = 'team', ended_at = t where state = 'searching' and (not private.ride_admits(student) or exists (select 1 from public.profiles p where p.id = student and p.blocked));   -- booking was switched off, or the student was blocked
  update private.rides set state = 'cancelled', cancelled_by = 'time', ended_at = t where state in ('accepted', 'arrived') and coalesce(arrived_at, accepted_at) <= t - interval '1 hour';
  update private.rides set state = 'done', ended_at = t where state = 'riding' and started_at <= t - interval '3 hours';
  update private.ride_offers f set state = 'gone' where f.state = 'open' and (not private.ride_admits(f.driver) or not exists (select 1 from private.rides x where x.id = f.ride and x.state = 'searching'));
  for r in select x.* from private.rides x where x.state = 'searching' and x.asked_at + interval '175 seconds' > t and not exists (select 1 from private.ride_offers f where f.ride = x.id and f.state = 'open') order by x.asked_at loop
    -- Free, approved, heard of in the last 2 minutes, and did not say no. Who let it pass comes last; a phone that is awake comes before one that is quiet; then the nearest.
    select v.person into d from private.ride_drivers v join public.profiles p on p.id = v.person
      cross join lateral (select count(*) filter (where f.state = 'no') no, count(*) filter (where f.state = 'late') late from private.ride_offers f where f.ride = r.id and f.driver = v.person) was
      where v.state = 'ok' and v.duty and v.lat is not null and v.at > t - interval '2 minutes' and p.ready and not p.blocked and private.ride_admits(v.person) and v.person <> r.student and was.no = 0 and was.late < 3
        and not exists (select 1 from private.rides x where x.driver = v.person and x.ended_at is null) and not exists (select 1 from private.ride_offers f where f.driver = v.person and f.state = 'open')
        and not exists (select 1 from private.direct_blocks b where (b.by = v.person and b.who = r.student) or (b.by = r.student and b.who = v.person))
      order by was.late, v.at <= t - interval '45 seconds', private.ride_metres(v.lat, v.lng, r.from_lat, r.from_lng), v.person limit 1;
    if d is null then continue; end if;
    ends := least(t + interval '20 seconds', r.asked_at + interval '3 minutes');
    insert into private.ride_offers (ride, driver, until) values (r.id, d, ends) returning id into o;
    perform private.ride_tell(d, 'rideoffer', o::text);
  end loop;
end $$;

-- A driver is out: stopped by the owner, blocked by the team, or their account goes. A ride that has begun is not cut off, unless the account goes.
create function private.ride_drop(who uuid, by_whom text, gone boolean) returns void language plpgsql security definer set search_path = '' as $$
declare r record;
begin
  update private.ride_offers set state = 'gone' where driver = who and state = 'open';
  for r in update private.rides set state = 'cancelled', cancelled_by = by_whom, ended_at = clock_timestamp() where driver = who and state in ('accepted', 'arrived') returning id, student loop perform private.ride_tell(r.student, 'ride', r.id || '.off-student'); end loop;
  if gone then update private.rides set state = 'done', ended_at = clock_timestamp() where driver = who and state = 'riding'; end if;
end $$;
create function private.ride_stop(who uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_drop(who, 'team', false);
  update private.ride_drivers set duty = false, phone = '', lat = null, lng = null, heading = null, speed = null
    where person = who and not exists (select 1 from private.rides r where r.driver = who and r.ended_at is null);
end $$;
create function private.ride_driver_gone() returns trigger language plpgsql security definer set search_path = '' as $$ begin perform private.ride_drop(old.person, 'driver', true); return old; end $$;
create trigger ride_driver_gone before delete on private.ride_drivers for each row execute function private.ride_driver_gone();
create function private.ride_blocked() returns trigger language plpgsql security definer set search_path = '' as $$ begin perform private.ride_lock(); perform private.ride_stop(new.id); return null; end $$;
create trigger ride_blocked after update of blocked on public.profiles for each row when (new.blocked and not old.blocked) execute function private.ride_blocked();

-- Deleting an account takes the lock first, in the same order as everything else, so that the two never wait for each other.
create or replace function public.delete_me() returns void language sql security definer set search_path = '' as $$
  select private.ride_lock();
  delete from auth.users where id = (select auth.uid());
$$;

-- Clearing must also happen when nobody opens the tuk-tuk page: every opening of the app does it (last_seen), and the database's own clock
-- every minute where there is one (pg_cron, if this project has it). A failure here must never stop the app from opening.
create function private.ride_tidy() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if private.ride_old() and pg_catalog.pg_try_advisory_xact_lock(20261230) then perform private.ride_clean(); end if;
  return null;
exception when others then raise warning 'ride_tidy: %', sqlerrm; return null;
end $$;
create trigger ride_tidy after update of last_seen on public.profiles for each statement execute function private.ride_tidy();
do $$ begin
  if exists (select 1 from pg_catalog.pg_available_extensions where name = 'pg_cron') then
    execute 'create extension if not exists pg_cron with schema pg_catalog';   -- as in Supabase's guide
    begin execute 'grant usage on schema cron to postgres'; execute 'grant all privileges on all tables in schema cron to postgres'; exception when others then null; end;   -- there already
    execute $c$ select cron.schedule('tuktuk-rides', '* * * * *', 'select private.ride_move()') $c$;
    execute $c$ select cron.schedule('tuktuk-rides-log', '17 3 * * *', $x$delete from cron.job_run_details where end_time < now() - interval '1 day' and jobid in (select jobid from cron.job where jobname like 'tuktuk-rides%')$x$) $c$;
  end if;
exception when others then raise warning 'No minute clock (%). Rides work without it; old positions then go when somebody opens the app.', sqlerrm;
end $$;

-- What the app calls -------------------------------------------------------------------------------------------
-- Who is asking, and may they: logged in; account filled in and not blocked; said that they are 18 or older.
create function private.ride_me(full_check boolean) returns uuid language plpgsql stable security definer set search_path = '' as $$
declare me uuid := (select auth.uid()); p public.profiles;
begin
  select * into p from public.profiles x where x.id = me;
  if p.id is null then perform private.ride_no('login'); end if;
  if full_check then
    if p.blocked then perform private.ride_no('blocked'); end if;
    if not p.ready or btrim(p.name) = '' then perform private.ride_no('profile'); end if;
    if not exists (select 1 from private.agreements a where a.person = me and a.adult_at is not null) then perform private.ride_no('adult'); end if;
  end if;
  return me;
end $$;
-- "I am 18 or older", from somebody whose account is older than that question. It is added to the newest yes to the terms.
create function public.ride_adult() returns boolean language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin
  update private.agreements a set adult_at = coalesce(a.adult_at, now()) where a.person = me and a.version = (select max(b.version) from private.agreements b where b.person = me);
  if not found then perform private.ride_no('terms'); end if;
  return true;
end $$;

create function private.ride_free(me uuid) returns setof private.ride_drivers language sql stable security definer set search_path = '' as $$
  select d.* from private.ride_drivers d join public.profiles p on p.id = d.person where d.state = 'ok' and d.duty and d.lat is not null and d.at > now() - interval '2 minutes' and p.ready and not p.blocked and d.person <> me and private.ride_admits(me) and private.ride_admits(d.person)
    and not exists (select 1 from private.rides r where r.driver = d.person and r.ended_at is null) $$;
create function public.ride_quote(a jsonb, b jsonb) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); f jsonb := private.ride_place(a); t jsonb := private.ride_place(b); m double precision;
begin
  m := private.ride_metres((f ->> 'lat')::double precision, (f ->> 'lng')::double precision, (t ->> 'lat')::double precision, (t ->> 'lng')::double precision);
  if m < 50 then perform private.ride_no('place'); end if;
  return (select jsonb_build_object('km', round((m * 1.3 / 1000)::numeric, 1), 'minutes', private.ride_minutes(m), 'drivers', count(*), 'wait', private.ride_minutes(min(private.ride_metres(d.lat, d.lng, (f ->> 'lat')::double precision, (f ->> 'lng')::double precision)))) from private.ride_free(me) d);
end $$;
-- For the map before asking. The exact position is only for the two people of a ride: here it is rounded to about 100 metres, without a name or a number.
create function public.ride_nearby() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin return (select coalesce(jsonb_agg(jsonb_build_object('lat', x.a, 'lng', x.b, 'heading', null)), '[]') from (select round(d.lat::numeric, 3) a, round(d.lng::numeric, 3) b from private.ride_free(me) d order by 1, 2 limit 10) x); end $$;

create function public.ride_ask(a jsonb, b jsonb, heads integer) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); f jsonb; t jsonb; m double precision; now_ timestamptz;
begin
  if not private.ride_admits(me) and not exists (select 1 from private.rides r where r.student = me and r.ended_at is null) then perform private.ride_no('closed'); end if;
  perform private.ride_me(true); f := private.ride_place(a); t := private.ride_place(b);
  m := private.ride_metres((f ->> 'lat')::double precision, (f ->> 'lng')::double precision, (t ->> 'lat')::double precision, (t ->> 'lng')::double precision);
  if m < 50 or heads is null or heads not between 1 and 4 then perform private.ride_no('place'); end if;
  perform private.ride_lock(); perform private.ride_move(); now_ := clock_timestamp();
  -- A double tap or a second phone gets the ride that is already open.
  if exists (select 1 from private.rides r where r.student = me and r.ended_at is null) then return private.ride_student_state(me); end if;
  if exists (select 1 from private.ride_drivers d where d.person = me and d.duty) or exists (select 1 from private.rides r where r.driver = me and r.ended_at is null) then perform private.ride_no('on_duty'); end if;
  if (select count(*) >= 12 or count(*) filter (where r.cancelled_by = 'student' and r.accepted_at is not null) >= 4 from private.rides r where r.student = me and r.asked_at > now_ - interval '1 hour') then perform private.ride_no('slow'); end if;
  insert into private.rides (student, from_name, from_lat, from_lng, to_name, to_lat, to_lng, people, km, code, asked_at)
    values (me, f ->> 'name', (f ->> 'lat')::double precision, (f ->> 'lng')::double precision, t ->> 'name', (t ->> 'lat')::double precision, (t ->> 'lng')::double precision, heads, round((m * 1.3 / 1000)::numeric, 1),
      lpad((('x' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 7))::bit(28)::integer % 10000)::text, 4, '0'), now_);
  perform private.ride_move();
  return private.ride_student_state(me);
end $$;
create function public.ride_mine() returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin perform private.ride_move(); return private.ride_student_state(me); end $$;
create function public.ride_history() returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin return jsonb_build_object('now', clock_timestamp(), 'list', (select coalesce(jsonb_agg(private.ride_json(r, me) order by r.asked_at desc), '[]') from (select * from private.rides x where x.student = me and x.ended_at is not null order by x.asked_at desc limit 50) r)); end $$;

-- One of the two people, with the ride locked. The answer is the state for the side that this person is on.
create function private.ride_side(n uuid, me uuid) returns private.rides language plpgsql security definer set search_path = '' as $$
declare r private.rides;
begin
  perform private.ride_lock(); perform private.ride_move();
  select * into r from private.rides x where x.id = n and me in (x.student, x.driver) for update;
  if r.id is null then perform private.ride_no('gone'); end if;
  return r;
end $$;
create function private.ride_answer_for(r private.rides, me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$ select case when r.student = me then private.ride_student_state(me) else private.ride_driver_state(me) end $$;
create function public.ride_cancel(ride uuid, reason text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_cancel.ride, me); side text := case when r.student = me then 'student' else 'driver' end;
begin
  if r.state = 'riding' then perform private.ride_no('riding'); end if;
  if r.ended_at is not null then if r.state = 'cancelled' then return private.ride_answer_for(r, me); end if; perform private.ride_no('gone'); end if;
  update private.rides x set state = 'cancelled', cancelled_by = side, why = private.ride_text(reason, 60), ended_at = clock_timestamp() where x.id = r.id;
  update private.ride_offers o set state = 'gone' where o.ride = r.id and o.state = 'open';
  if side = 'driver' then perform private.ride_tell(r.student, 'ride', r.id || '.off-student'); elsif r.driver is not null then perform private.ride_tell(r.driver, 'ride', r.id || '.off-driver'); end if;
  perform private.ride_move();
  return private.ride_answer_for(r, me);
end $$;
create function public.ride_rate(ride uuid, stars integer, words text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_rate.ride, me);
begin
  if r.state <> 'done' or r.ended_at < clock_timestamp() - interval '7 days' then perform private.ride_no('gone'); end if;
  if stars is null or stars not between 1 and 5 then perform private.ride_no('failed'); end if;
  if r.student = me then update private.rides x set driver_stars = stars, driver_words = private.ride_text(words, 300) where x.id = r.id; else update private.rides x set rider_stars = stars, rider_words = private.ride_text(words, 300) where x.id = r.id; end if;
end $$;
create function public.ride_report(ride uuid, reason text, words text) returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_report.ride, me); fresh boolean;
begin
  if r.driver is null then perform private.ride_no('gone'); end if;
  fresh := not exists (select 1 from private.ride_reports x where x.ride = r.id and x.by = me and x.closed_at is null);
  insert into private.ride_reports as x (ride, by, why, note) values (r.id, me, coalesce(nullif(left(btrim(reason), 60), ''), 'other'), left(btrim(coalesce(words, '')), 300))
    on conflict on constraint ride_reports_ride_by_key do update set why = excluded.why, note = excluded.note, at = now(), closed_at = null;
  if fresh then perform private.tell_admins(); end if;
end $$;

-- For drivers.
create function public.ride_driver_me() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin
  return coalesce((select jsonb_build_object('state', case when p.blocked then 'stopped' when d.state = 'no' then 'none' else d.state end, 'name', d.name, 'tag', d.tag, 'note', d.note, 'rating', private.ride_stars(me, true)) from private.ride_drivers d join public.profiles p on p.id = d.person where d.person = me),
    jsonb_build_object('state', 'none', 'name', '', 'tag', '', 'note', '', 'rating', null));
end $$;
create function public.ride_apply(called text, number text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(true); d private.ride_drivers; n text := private.ride_text(called, 40); g text := upper(btrim(coalesce(number, '')));
begin
  if not exists (select 1 from public.profiles p where p.id = me and p.year = 'Driver') then perform private.ride_no('not_driver'); end if;
  if char_length(n) < 2 or g !~ '^[A-Z0-9 -]{2,14}$' then perform private.ride_no('profile'); end if;
  perform private.ride_lock(); select * into d from private.ride_drivers x where x.person = me;
  if d.state = 'stopped' then perform private.ride_no('blocked'); end if;
  if d.person is not null and d.name = n and d.tag = g and d.state <> 'no' then return public.ride_driver_me(); end if;
  if d.duty or exists (select 1 from private.rides r where r.driver = me and r.ended_at is null) then perform private.ride_no('on_duty'); end if;
  -- Another name or number needs another yes.
  insert into private.ride_drivers as x (person, name, tag) values (me, n, g) on conflict (person) do update set name = excluded.name, tag = excluded.tag, state = 'waiting', note = '', asked_at = now();
  if d.person is null or d.asked_at < now() - interval '1 hour' then perform private.tell_admins(); end if;
  return public.ride_driver_me();
end $$;
create function private.ride_may_drive(me uuid) returns void language plpgsql stable security definer set search_path = '' as $$
begin
  if exists (select 1 from public.profiles p where p.id = me and p.blocked) or exists (select 1 from private.ride_drivers d where d.person = me and d.state = 'stopped') then perform private.ride_no('blocked'); end if;
  if not exists (select 1 from private.ride_drivers d where d.person = me and d.state = 'ok') then perform private.ride_no('not_driver'); end if;
  if not private.ride_admits(me) then perform private.ride_no('closed'); end if;
end $$;
create function public.ride_duty(yes boolean, device text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(yes);
begin
  perform private.ride_lock();
  if yes then
    perform private.ride_may_drive(me);
    if exists (select 1 from private.rides r where r.student = me and r.ended_at is null) then perform private.ride_no('busy'); end if;
    update private.ride_drivers set at = case when duty then at else clock_timestamp() end, duty = true, phone = left(coalesce(device, ''), 40) where person = me;
  else
    if exists (select 1 from private.rides r where r.driver = me and r.ended_at is null) then perform private.ride_no('on_duty'); end if;
    update private.ride_offers set state = 'no' where driver = me and state = 'open';
    update private.ride_drivers set duty = false, phone = '', lat = null, lng = null, heading = null, speed = null where person = me;
  end if;
  perform private.ride_move();
  return private.ride_driver_state(me);
end $$;
-- Takes the position and gives back the state: one call does both. Without a position it only gives the state. Outside the campus no position is kept.
create function public.ride_here(lat double precision default null, lng double precision default null, heading double precision default null, speed double precision default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); ok boolean := private.ride_inside(ride_here.lat, ride_here.lng);
begin
  if ride_here.lat is not null and ride_here.lng is not null then
    update private.ride_drivers d set lat = case when ok then ride_here.lat end, lng = case when ok then ride_here.lng end, at = clock_timestamp(),
      heading = case when ok and ride_here.heading between -360 and 720 then (ride_here.heading::numeric % 360 + 360) % 360 end, speed = case when ok and ride_here.speed between 0 and 60 then ride_here.speed end where d.person = me and d.duty;
  end if;
  perform private.ride_move();
  return private.ride_driver_state(me);
end $$;
create function public.ride_answer(offer uuid, yes boolean) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); o private.ride_offers; t timestamptz;
begin
  perform private.ride_lock(); t := clock_timestamp();
  select * into o from private.ride_offers x where x.id = offer and x.driver = me for update;
  if o.id is null then perform private.ride_no('gone'); end if;
  if yes and o.state = 'yes' and exists (select 1 from private.rides r where r.id = o.ride and r.driver = me and r.ended_at is null) then return private.ride_driver_state(me); end if;   -- a double tap
  if o.state <> 'open' or o.until + interval '2 seconds' <= t then
    perform private.ride_move(); if yes then perform private.ride_no('gone'); end if; return private.ride_driver_state(me);
  end if;
  if yes then
    perform private.ride_may_drive(me);
    if exists (select 1 from private.rides r where r.driver = me and r.ended_at is null) then perform private.ride_no('busy'); end if;
    update private.rides r set state = 'accepted', driver = me, accepted_at = t where r.id = o.ride and r.state = 'searching';
    if not found then perform private.ride_no('gone'); end if;
    update private.ride_offers x set state = 'yes' where x.id = o.id;
    perform private.ride_tell((select r.student from private.rides r where r.id = o.ride), 'ride', o.ride || '.accepted');
  else update private.ride_offers x set state = 'no' where x.id = o.id; end if;
  perform private.ride_move();
  return private.ride_driver_state(me);
end $$;
create function private.ride_as_driver(n uuid, me uuid) returns private.rides language plpgsql security definer set search_path = '' as $$
declare r private.rides := private.ride_side(n, me);
begin if r.driver is distinct from me then perform private.ride_no('not_allowed'); end if; return r; end $$;
create function public.ride_arrived(ride uuid) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_as_driver(ride_arrived.ride, me);
begin
  if r.state = 'accepted' then update private.rides x set state = 'arrived', arrived_at = clock_timestamp() where x.id = r.id; perform private.ride_tell(r.student, 'ride', r.id || '.arrived');
  elsif r.state not in ('arrived', 'riding') then perform private.ride_no('gone'); end if;
  return private.ride_driver_state(me);
end $$;
-- A wrong code is an answer, not an error: an error would undo the counting.
create function public.ride_start(ride uuid, code text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_as_driver(ride_start.ride, me); t timestamptz := clock_timestamp();
begin
  if r.state = 'riding' then return private.ride_driver_state(me); end if;
  if r.state <> 'arrived' then perform private.ride_no('gone'); end if;
  if r.locked_until > t then return jsonb_build_object('error', 'locked', 'wait', ceil(extract(epoch from r.locked_until - t))::integer); end if;
  if ride_start.code is distinct from r.code then
    if r.tries >= 4 then update private.rides x set tries = 0, locked_until = t + interval '1 minute' where x.id = r.id; return jsonb_build_object('error', 'locked', 'wait', 60); end if;
    update private.rides x set tries = r.tries + 1 where x.id = r.id; return jsonb_build_object('error', 'wrong_code', 'left', 4 - r.tries);
  end if;
  update private.rides x set state = 'riding', started_at = t, code = '', tries = 0, locked_until = null where x.id = r.id;
  return private.ride_driver_state(me);
end $$;
-- The driver ends the ride. The student may too, from five minutes after the start: a forgotten tap must not keep them from the next ride.
create function public.ride_end(ride uuid) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_end.ride, me);
begin
  if r.state = 'done' then return private.ride_answer_for(r, me); end if;
  if r.state <> 'riding' then perform private.ride_no('gone'); end if;
  if r.student = me and r.started_at > clock_timestamp() - interval '5 minutes' then perform private.ride_no('riding'); end if;
  update private.rides x set state = 'done', ended_at = clock_timestamp() where x.id = r.id;
  -- Somebody who was stopped during the ride is off duty from now on.
  if exists (select 1 from private.ride_drivers d join public.profiles p on p.id = d.person where d.person = r.driver and (d.state <> 'ok' or p.blocked)) then perform private.ride_stop(r.driver); end if;
  perform private.ride_move();
  return private.ride_answer_for(r, me);
end $$;
-- The driver's rides that ended today (India time), newest first, also the cancelled ones.
create function public.ride_today() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin return jsonb_build_object('now', clock_timestamp(), 'rides', (select coalesce(jsonb_agg(private.ride_json(r, me) order by r.ended_at desc), '[]') from private.rides r where r.driver = me and (r.ended_at at time zone 'Asia/Kolkata')::date = (now() at time zone 'Asia/Kolkata')::date)); end $$;

-- For the owner.
create function private.ride_owner() returns void language plpgsql stable security definer set search_path = '' as $$ begin if not private.is_owner() then perform private.ride_no('not_allowed'); end if; end $$;
-- The switch as it stands, and whether the person who asks may book or drive now.
create function public.ride_open() returns boolean language plpgsql stable security definer set search_path = '' as $$
begin perform private.ride_me(false); return (select s.on_ from private.ride_switch s); end $$;
create function public.ride_allowed() returns boolean language plpgsql stable security definer set search_path = '' as $$
begin return private.ride_admits(private.ride_me(false)); end $$;
-- Off: rides that a driver has accepted go on to their end; who still searches is told at once, and who drives goes off duty.
create function public.ride_set_open(yes boolean) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner(); perform private.ride_lock();
  if yes is null then perform private.ride_no('failed'); end if;
  update private.ride_switch set on_ = yes where on_ <> yes;
  if found then perform private.note(case when yes then 'opened the tuk-tuk booking' else 'closed the tuk-tuk booking' end, ''); end if;
  perform private.ride_move();
  return yes;
end $$;
create function public.ride_testers() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin perform private.ride_owner(); return (select coalesce(jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'at', x.at) order by x.at), '[]') from private.ride_testers x join public.profiles p on p.id = x.person); end $$;
create function public.ride_set_tester(who uuid, yes boolean) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner(); perform private.ride_lock();
  if yes is null then perform private.ride_no('failed'); end if;
  if not exists (select 1 from public.profiles p where p.id = who) then perform private.ride_no('gone'); end if;
  if yes then insert into private.ride_testers (person) values (who) on conflict do nothing; else delete from private.ride_testers where person = who; end if;
  if found then perform private.note(case when yes then 'made a tester of the tuk-tuk booking' else 'took back as a tester of the tuk-tuk booking' end, (select p.name from public.profiles p where p.id = who)); end if;
  perform private.ride_move();
end $$;
create function public.ride_drivers() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.ride_owner();
  return (select coalesce(jsonb_agg(jsonb_build_object('id', d.person, 'name', d.name, 'tag', d.tag, 'state', case when p.blocked then 'stopped' else d.state end, 'on', d.duty, 'note', d.note, 'asked_at', d.asked_at,
    'rides', (select count(*) from private.rides r where r.driver = d.person and r.state = 'done'), 'rating', private.ride_stars(d.person, true)) order by d.state = 'waiting' desc, d.asked_at desc), '[]') from private.ride_drivers d join public.profiles p on p.id = d.person);
end $$;
create function public.ride_decide(who uuid, what text, words text) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner(); perform private.ride_lock();
  if what is null or what not in ('ok', 'stopped', 'no') then perform private.ride_no('failed'); end if;
  update private.ride_drivers d set state = what, note = left(btrim(coalesce(words, '')), 300) where d.person = who;
  if not found then perform private.ride_no('gone'); end if;
  if what <> 'ok' then perform private.ride_stop(who); end if;
  perform private.ride_move();
  perform private.note(case what when 'ok' then 'let the tuk-tuk driver drive' when 'no' then 'said no to the tuk-tuk driver' else 'stopped the tuk-tuk driver' end, (select d.name || ', ' || d.tag from private.ride_drivers d where d.person = who));
end $$;
create function public.ride_reports() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.ride_owner();
  return (select coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'by', case when x.by = r.student then 'student' else 'driver' end, 'why', x.why, 'note', x.note, 'at', x.at, 'from', r.from_name, 'to', r.to_name,
    'driver', (select jsonb_build_object('id', d.person, 'name', d.name, 'tag', d.tag) from private.ride_drivers d where d.person = r.driver), 'rider', (select jsonb_build_object('id', p.id, 'name', p.name) from public.profiles p where p.id = r.student)) order by x.at), '[]')
    from private.ride_reports x join private.rides r on r.id = x.ride where x.closed_at is null);
end $$;
create function public.ride_report_close(report bigint, words text) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner();
  update private.ride_reports x set closed_at = now(), answer = left(btrim(coalesce(words, '')), 300) where x.id = report and x.closed_at is null;
  if found then perform private.note('answered a report about a tuk-tuk ride', ''); end if;
end $$;

-- Phone alerts -------------------------------------------------------------------------------------------------
-- An alert that is no longer true when the push function asks is not sent. `ttl`: seconds after which the phone maker throws it away.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_rides;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare n text := split_part(row_id, '.', 1); e text := split_part(row_id, '.', 2);
begin
  if what = 'rideoffer' then return (select jsonb_build_object('title', 'New ride: ' || r.from_name, 'body', 'To ' || r.to_name || ', ' || r.people || case when r.people = 1 then ' person' else ' people' end || '. Open the app now to answer. नई सवारी, अभी खोलें।', 'url', '#drive', 'tag', 'ride',
      'ttl', greatest(1, ceil(extract(epoch from o.until - clock_timestamp())))::integer, 'urgent', true, 'to', private.ride_phones(o.driver)) from private.ride_offers o join private.rides r on r.id = o.ride where o.id::text = n and o.state = 'open' and o.until > clock_timestamp());
  elsif what = 'ride' then return (select case
      when e = 'accepted' and r.state = 'accepted' then jsonb_build_object('title', 'Your tuk-tuk is coming', 'body', private.ride_first(d.name) || ', ' || d.tag || '. Pickup: ' || r.from_name, 'url', '#ride', 'to', private.ride_phones(r.student))
      when e = 'arrived' and r.state = 'arrived' then jsonb_build_object('title', 'Your tuk-tuk is here', 'body', private.ride_first(d.name) || ', ' || d.tag || '. Tell the driver your start code.', 'url', '#ride', 'to', private.ride_phones(r.student))
      when e = 'off-student' and r.state = 'cancelled' then jsonb_build_object('title', 'Your ride was cancelled', 'body', 'The driver cannot come. You can ask again.', 'url', '#ride', 'to', private.ride_phones(r.student))
      when e = 'off-driver' and r.state = 'cancelled' then jsonb_build_object('title', 'The ride was cancelled', 'body', 'The student cancelled. सवारी रद्द हो गई।', 'url', '#drive', 'to', private.ride_phones(r.driver))
      end || jsonb_build_object('tag', 'ride', 'ttl', 600, 'urgent', true) from private.rides r left join private.ride_drivers d on d.person = r.driver where r.id::text = n); end if;
  return private.push_job_before_rides(what, row_id, page);
end $$;
create function private.ride_phones(who uuid) returns jsonb language sql stable security definer set search_path = '' as $$ select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s where s.person = who $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_rides(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

-- Every function of this file: closed for logged-out people, the helpers for everybody.
do $$ declare f record; begin
  for f in select p.oid::regprocedure::text sig, n.nspname s from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where n.nspname in ('public', 'private') and p.proname like 'ride\_%' loop
    execute 'revoke all on function ' || f.sig || ' from public, anon, authenticated'; if f.s = 'public' then execute 'grant execute on function ' || f.sig || ' to authenticated'; end if;
  end loop;
end $$;

-- Whoever accepts or rejects a student ID sees what the student's phone read on the card: whether the name was there, the course and the year.
-- It is the phone's word, a help for the person who decides and never a reason to open a group by itself. It is deleted with the decision.
alter table public.student_ids add column card_says jsonb not null default '{}' check (jsonb_typeof(card_says) = 'object' and octet_length(card_says::text) < 400);
create function private.clean_card(j jsonb) returns jsonb language sql immutable set search_path = '' as $$
  select case when jsonb_typeof(j) = 'object' and j <> '{}' then jsonb_strip_nulls(jsonb_build_object('name', coalesce(j -> 'name' = 'true', false), 'course', nullif(left(btrim(coalesce(j ->> 'course', '')), 80), ''),
    'year', case when jsonb_typeof(j -> 'year') = 'number' then case when (j ->> 'year')::numeric between 2015 and 2035 then ((j ->> 'year')::numeric)::int end end)) else '{}'::jsonb end $$;
create function private.card_done() returns trigger language plpgsql security definer set search_path = '' as $$ begin if new.state <> 'waiting' or new.num = '' then new.card_says := '{}'; end if; return new; end $$;
create trigger card_done before insert or update on public.student_ids for each row execute function private.card_done();
revoke all on function private.clean_card(jsonb), private.card_done() from public, anon, authenticated;
-- id_claim takes one more answer, and id_list gives it to the person who decides. Everything else in the two stays as it is.
do $$ declare r record; c text; l text; begin
  c := pg_get_functiondef('public.id_claim(text, integer, text, boolean, uuid, boolean)'::regprocedure); l := pg_get_functiondef('public.id_list()'::regprocedure);
  for r in select * from (values
    ('c', 'seen boolean)', 'seen boolean, card_says jsonb default ''{}'')'),
    ('c', 'card, state, card_read) values', 'card, state, card_read, card_says) values'),
    ('c', 'st, coalesce(seen, false))', 'st, coalesce(seen, false), private.clean_card(id_claim.card_says))'),
    ('c', 'or (same and i.card_read)', 'or (same and i.card_read), card_says = case when excluded.card_says = ''{}'' and same then i.card_says else excluded.card_says end'),
    ('l', 'card_read boolean,', 'card_read boolean, card_says jsonb,'),
    ('l', 'i.card_read,', 'i.card_read, i.card_says,')
  ) v(f, a, b) loop
    if position(r.a in case r.f when 'c' then c else l end) = 0 then raise exception '% is not as expected', case r.f when 'c' then 'id_claim' else 'id_list' end; end if;
    if r.f = 'c' then c := replace(c, r.a, r.b); else l := replace(l, r.a, r.b); end if;
  end loop;
  drop function public.id_claim(text, integer, text, boolean, uuid, boolean); drop function public.id_list(); execute c; execute l;
end $$;
revoke all on function public.id_claim(text, integer, text, boolean, uuid, boolean, jsonb), public.id_list() from public, anon;
grant execute on function public.id_claim(text, integer, text, boolean, uuid, boolean, jsonb), public.id_list() to authenticated;

-- Nobody drives without three papers: the driving licence, the registration of the tuk-tuk and its insurance, as photos. New drivers send them when
-- they ask to drive. Who was let in before has to send them too, and gets another yes from the owner; until then they cannot go on duty.
-- The photos are private: only the driver and the owner can open them. They stay while the person drives, so that a later question can be answered.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('driver_papers', 'driver_papers', false, 3000000, array['image/jpeg']);

alter table private.ride_drivers add column licence text not null default '', add column registration text not null default '', add column insurance text not null default '',
  add column papers_at timestamptz;

-- All three are named and really lie there: a paper that was deleted counts as not given.
create function private.ride_has_papers(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from private.ride_drivers d where d.person = who and 3 = (select count(distinct o.name) from storage.objects o where o.bucket_id = 'driver_papers' and o.name in (d.licence, d.registration, d.insurance))) $$;
-- Who may send photos: a driver's account that is not blocked, and not more than a few tries.
create function private.ride_may_send() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.year = 'Driver' and p.ready and not p.blocked)
    and not exists (select 1 from private.ride_drivers d where d.person = (select auth.uid()) and d.state = 'stopped')
    and (select count(*) from storage.objects o where o.bucket_id = 'driver_papers' and (storage.foldername(o.name))[1] = (select auth.uid())::text) < 12 $$;
create policy "send own driver papers" on storage.objects for insert to authenticated with check (bucket_id = 'driver_papers' and (storage.foldername(name))[1] = (select auth.uid())::text and private.ride_may_send());
create policy "open driver papers" on storage.objects for select to authenticated using (bucket_id = 'driver_papers' and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.is_owner())));
create policy "delete driver papers" on storage.objects for delete to authenticated using (bucket_id = 'driver_papers' and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.is_owner())));

-- Who was let in without papers goes off duty now. A ride that is running goes on to its end.
update private.ride_offers o set state = 'no' where o.state = 'open' and not private.ride_has_papers(o.driver);
update private.ride_drivers d set duty = false, phone = '', lat = null, lng = null, heading = null, speed = null where d.duty and not exists (select 1 from private.rides r where r.driver = d.person and r.ended_at is null);

-- What a driver is told: 'papers' when only they are missing.
create or replace function public.ride_driver_me() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare me uuid := private.ride_me(false);
begin
  return coalesce((select jsonb_build_object('state', case when p.blocked then 'stopped' when d.state = 'no' then 'none' when d.state in ('ok', 'waiting') and not private.ride_has_papers(me) then 'papers' else d.state end,
      'name', d.name, 'tag', d.tag, 'note', d.note, 'rating', private.ride_stars(me, true)) from private.ride_drivers d join public.profiles p on p.id = d.person where d.person = me),
    jsonb_build_object('state', 'none', 'name', '', 'tag', '', 'note', '', 'rating', null));
end $$;

drop function public.ride_apply(text, text);
create function public.ride_apply(called text, number text, licence text, registration text, insurance text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(true); d private.ride_drivers; n text := private.ride_text(called, 40); g text := upper(btrim(coalesce(number, ''))); l text[] := array[ride_apply.licence, ride_apply.registration, ride_apply.insurance];
begin
  if not exists (select 1 from public.profiles p where p.id = me and p.year = 'Driver') then perform private.ride_no('not_driver'); end if;
  if char_length(n) < 2 or g !~ '^[A-Z0-9 -]{2,14}$' then perform private.ride_no('profile'); end if;
  -- Three different photos of this person, and all of them have arrived.
  if 3 <> (select count(distinct o.name) from storage.objects o where o.bucket_id = 'driver_papers' and o.name = any (l) and o.name ~ ('^' || me || '/[0-9a-z]+\.jpg$')) then perform private.ride_no('papers'); end if;
  perform private.ride_lock(); select * into d from private.ride_drivers x where x.person = me;
  if d.state = 'stopped' then perform private.ride_no('blocked'); end if;
  if d.person is not null and d.name = n and d.tag = g and d.state <> 'no' and l = array[d.licence, d.registration, d.insurance] then return public.ride_driver_me(); end if;
  if d.duty or exists (select 1 from private.rides r where r.driver = me and r.ended_at is null) then perform private.ride_no('on_duty'); end if;
  -- Another name, number or paper needs another yes.
  insert into private.ride_drivers as x (person, name, tag, licence, registration, insurance, papers_at) values (me, n, g, l[1], l[2], l[3], now())
    on conflict (person) do update set name = excluded.name, tag = excluded.tag, licence = excluded.licence, registration = excluded.registration, insurance = excluded.insurance, papers_at = excluded.papers_at, state = 'waiting', note = '', asked_at = now();
  if d.person is null or d.licence = '' or d.asked_at < now() - interval '1 hour' then perform private.tell_admins(); end if;
  return public.ride_driver_me();
end $$;

create or replace function private.ride_may_drive(me uuid) returns void language plpgsql stable security definer set search_path = '' as $$
begin
  if exists (select 1 from public.profiles p where p.id = me and p.blocked) or exists (select 1 from private.ride_drivers d where d.person = me and d.state = 'stopped') then perform private.ride_no('blocked'); end if;
  if exists (select 1 from private.ride_drivers d where d.person = me and d.state in ('ok', 'waiting')) and not private.ride_has_papers(me) then perform private.ride_no('papers'); end if;
  if not exists (select 1 from private.ride_drivers d where d.person = me and d.state = 'ok') then perform private.ride_no('not_driver'); end if;
  if not private.ride_admits(me) then perform private.ride_no('closed'); end if;
end $$;

-- For the owner: the papers of each driver, or none. No yes without them.
create or replace function public.ride_drivers() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.ride_owner();
  return (select coalesce(jsonb_agg(jsonb_build_object('id', d.person, 'name', d.name, 'tag', d.tag, 'state', case when p.blocked then 'stopped' when d.state in ('ok', 'waiting') and not h.yes then 'papers' else d.state end, 'on', d.duty, 'note', d.note, 'asked_at', d.asked_at,
    'papers', case when h.yes then jsonb_build_object('licence', d.licence, 'registration', d.registration, 'insurance', d.insurance, 'at', d.papers_at) end,
    'rides', (select count(*) from private.rides r where r.driver = d.person and r.state = 'done'), 'rating', private.ride_stars(d.person, true)) order by d.state = 'waiting' desc, d.asked_at desc), '[]')
    from private.ride_drivers d join public.profiles p on p.id = d.person, lateral (select private.ride_has_papers(d.person) yes) h);
end $$;
create or replace function public.ride_decide(who uuid, what text, words text) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner(); perform private.ride_lock();
  if what is null or what not in ('ok', 'stopped', 'no') then perform private.ride_no('failed'); end if;
  if not exists (select 1 from private.ride_drivers d where d.person = who) then perform private.ride_no('gone'); end if;
  if what = 'ok' and not private.ride_has_papers(who) then
    -- Somebody who was stopped before papers were asked for: they may send them now, and that is all.
    if exists (select 1 from private.ride_drivers d where d.person = who and d.state = 'stopped') then update private.ride_drivers d set state = 'waiting', note = left(btrim(coalesce(words, '')), 300) where d.person = who; perform private.ride_tell(who, 'ridepapers', who::text); return; end if;
    perform private.ride_no('papers');
  end if;
  update private.ride_drivers d set state = what, note = left(btrim(coalesce(words, '')), 300),
    licence = case when what = 'no' then '' else d.licence end, registration = case when what = 'no' then '' else d.registration end, insurance = case when what = 'no' then '' else d.insurance end where d.person = who;
  if what <> 'ok' then perform private.ride_stop(who); end if;
  perform private.ride_move();
  perform private.note(case what when 'ok' then 'let the tuk-tuk driver drive' when 'no' then 'said no to the tuk-tuk driver' else 'stopped the tuk-tuk driver' end, (select d.name || ', ' || d.tag from private.ride_drivers d where d.person = who));
end $$;
-- Tells every driver whose papers are missing. Gives how many there are, and how many of them have a phone that takes alerts.
create function public.ride_remind() returns jsonb language plpgsql security definer set search_path = '' as $$
declare r record; n integer := 0; told integer := 0;
begin
  perform private.ride_owner();
  for r in select d.person from private.ride_drivers d join public.profiles p on p.id = d.person where d.state in ('ok', 'waiting') and not p.blocked and not private.ride_has_papers(d.person) loop
    n := n + 1; if exists (select 1 from public.push_subs s where s.person = r.person) then told := told + 1; perform private.ride_tell(r.person, 'ridepapers', r.person::text); end if;
  end loop;
  if n > 0 then perform private.note('asked tuk-tuk drivers for their papers', ''); end if;
  return jsonb_build_object('missing', n, 'told', told);
end $$;

-- The alert. Not sent any more once the papers are there.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_papers;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if what = 'ridepapers' then return (select jsonb_build_object('title', 'कागज़ भेजें / Send your papers', 'body', 'लाइसेंस, गाड़ी के कागज़ और बीमा की फ़ोटो डालें। इनके बिना ड्यूटी चालू नहीं होगी। Without them you cannot go on duty.', 'url', '#drive', 'tag', 'papers', 'to', private.ride_phones(d.person))
    from private.ride_drivers d where d.person::text = row_id and d.state in ('ok', 'waiting') and not private.ride_has_papers(d.person)); end if;
  return private.push_job_before_papers(what, row_id, page);
end $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_papers(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

revoke all on function public.ride_apply(text, text, text, text, text), public.ride_remind(), private.ride_has_papers(uuid), private.ride_may_send() from public, anon, authenticated;
grant execute on function public.ride_apply(text, text, text, text, text), public.ride_remind(), private.ride_may_send(), private.is_owner() to authenticated;   -- the last two are used in row rules

-- The whole team that looks after people may let tuk-tuk drivers in, open their papers, stop them, name testers and answer reports: everybody with
-- the power "people". Before, only the owner could. The main switch, booking open or closed for everybody, stays with the owner.
create or replace function private.ride_owner() returns void language plpgsql stable security definer set search_path = '' as $$
begin if not private.can('people') then perform private.ride_no('not_allowed'); end if; end $$;
create or replace function public.ride_set_open(yes boolean) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_owner() then perform private.ride_no('not_allowed'); end if;
  perform private.ride_lock();
  if yes is null then perform private.ride_no('failed'); end if;
  update private.ride_switch set on_ = yes where on_ <> yes;
  if found then perform private.note(case when yes then 'opened the tuk-tuk booking' else 'closed the tuk-tuk booking' end, ''); end if;
  perform private.ride_move();
  return yes;
end $$;
drop policy "open driver papers" on storage.objects;
drop policy "delete driver papers" on storage.objects;
create policy "open driver papers" on storage.objects for select to authenticated using (bucket_id = 'driver_papers' and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.can('people'))));
create policy "delete driver papers" on storage.objects for delete to authenticated using (bucket_id = 'driver_papers' and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.can('people'))));

-- The owner's phone hears of a broken screen: one alert when an error comes that was not known before (20261228_crash_alarm.sql), none when it comes again.
-- At most 3 alerts in 24 hours, with 30 minutes between two. The others are only in the list, under Dashboard, Broken screens.
alter table private.crashes add column told_at timestamptz;   -- when the owner got an alert about it

create function private.owner_phones() returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('e', s.endpoint, 'k', s.p256dh, 'a', s.auth)), '[]') from public.push_subs s join public.team t on t.person = s.person join public.profiles p on p.id = t.person where t.owner and p.admin and not p.blocked $$;

-- Writing the error down matters more than the alert: whatever goes wrong here, the error stays in the list.
create function private.push_crash() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if private.owner_phones() = '[]' or not pg_try_advisory_xact_lock(hashtextextended('push_crash', 0)) then return null; end if;   -- another error is being told right now
  if exists (select 1 from private.crashes where told_at > now() - interval '30 minutes') or (select count(*) from private.crashes where told_at > now() - interval '24 hours') >= 3 then return null; end if;
  update private.crashes set told_at = now() where id = new.id;
  perform private.push_out('crash', new.id::text, 0);
  return null;
exception when others then raise warning 'crash alert: %', sqlerrm; return null;
end $$;
create trigger push_crash after insert on private.crashes for each row execute function private.push_crash();

-- The words of the error are not in the alert, only where it was. They are in the list.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_crash;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if what = 'crash' then return (select jsonb_build_object('title', 'A screen broke in the app', 'body', 'Screen: ' || c.screens[1] || '. ' || c.browsers[1] || '. Open Broken screens.', 'url', '#crashes', 'tag', 'crash', 'to', private.owner_phones()) from private.crashes c where c.id::text = row_id); end if;
  return private.push_job_before_crash(what, row_id, page);
end $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_crash(text, text, integer), private.owner_phones(), private.push_crash() from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;

-- One order for everybody: first the lock for all rides, then the rows. Two places took a row first, so two calls could wait for each other
-- until Postgres ended one of them. Nothing else changes.
-- A driver's position: the lock came only after the driver's row was changed.
create or replace function public.ride_here(lat double precision default null, lng double precision default null, heading double precision default null, speed double precision default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); ok boolean := private.ride_inside(ride_here.lat, ride_here.lng);
begin
  if ride_here.lat is not null and ride_here.lng is not null then
    perform private.ride_lock();
    update private.ride_drivers d set lat = case when ok then ride_here.lat end, lng = case when ok then ride_here.lng end, at = clock_timestamp(),
      heading = case when ok and ride_here.heading between -360 and 720 then (ride_here.heading::numeric % 360 + 360) % 360 end, speed = case when ok and ride_here.speed between 0 and 60 then ride_here.speed end where d.person = me and d.duty;
  end if;
  perform private.ride_move();
  return private.ride_driver_state(me);
end $$;
-- An account that is deleted without the app (by hand, in the dashboard): the lock comes before its first row is touched here.
-- In the app delete_me() has it already, and taking it twice is nothing.
create function private.ride_before_leaving() returns trigger language plpgsql security definer set search_path = '' as $$ begin perform private.ride_lock(); return null; end $$;
create trigger ride_before_leaving before delete on public.profiles for each statement execute function private.ride_before_leaving();
revoke all on function private.ride_before_leaving() from public, anon, authenticated;

-- The app now asks every student for the student ID. Not every student lives in a hostel, so the hostel may be left out.
-- Such a request waits for a person like the others, and opens no group.
do $$ declare r record; d text := pg_get_functiondef('public.id_claim(text, integer, text, boolean, uuid, boolean, jsonb)'::regprocedure); begin
  for r in select * from (values
    ('or not private.fits_hostel(hostel, id_claim.sex) then', 'or coalesce(id_claim.sex, '''') not in (''f'', ''m'') or (hostel is not null and not private.fits_hostel(hostel, id_claim.sex)) then'),
    ('if st = ''ok'' then perform private.into_hostel(me, hostel); return st; end if;', 'if st = ''ok'' and hostel is not null then perform private.into_hostel(me, hostel); return st; end if;'),
    ('insert into public.space_asks (space, person) values (hostel, me) on conflict do nothing;', 'insert into public.space_asks (space, person) select hostel, me where hostel is not null on conflict do nothing;')
  ) v(a, b) loop
    if position(r.a in d) = 0 then raise exception 'id_claim is not as expected'; end if; d := replace(d, r.a, r.b);
  end loop;
  execute d;
end $$;

-- The student ID decides which batch a student belongs to. The year of study follows from the year of admission and moves on every July by itself.
-- The groups of a class, a department and a college open for a student when the ID is accepted, or at once when the card was read without anything odd:
-- the name was there, the course and the year agree, and nobody else gave the number. Everything odd waits for a person.
-- Who was in such a group before stays in it until somebody rejects the ID.

-- 2025 and no lateral entry, in January 2027: 2nd year. A session begins in July. The same rule as A.joinedIn in campus/app/ids.js.
create function private.study_year(joined integer, lateral_entry boolean) returns text language sql stable set search_path = '' as $$
  select case when n <= 1 then '1st year' when n = 2 then '2nd year' when n = 3 then '3rd year' when n in (4, 5) then n || 'th year' else 'Later' end
  from (select extract(year from d)::integer - case when extract(month from d) < 7 then 1 else 0 end - joined + 1 + case when lateral_entry then 1 else 0 end as n from (select now() at time zone 'Asia/Kolkata' as d) t) x $$;
create function private.letters(t text) returns text language sql immutable set search_path = '' as $$ select lower(regexp_replace(coalesce(t, ''), '[^[:alnum:]]+', '', 'g')) $$;
create function private.id_sure(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i join public.profiles p on p.id = i.person where i.person = who and (i.state = 'ok' or i.state = 'waiting'
    and i.card_says -> 'name' = 'true' and i.card_says ->> 'year' = i.joined::text and p.degree <> '' and p.department <> ''
    and private.letters(i.card_says ->> 'course') = private.letters(p.degree || p.department)
    and not exists (select 1 from public.student_ids o where o.num = i.num and o.person <> i.person))) $$;

-- Into the groups only with a sure ID, or when the person is in the group already.
do $$ declare d text := pg_get_functiondef('private.place()'::regprocedure); a text := 'select id into s from public.spaces where key = g ->> ''k'';'; begin
  if position(a in d) = 0 then raise exception 'place is not as expected'; end if;
  execute replace(d, a, a || ' if new.role = ''student'' and g ->> ''t'' in (''class'', ''department'', ''college'') and not private.id_sure(new.id) and not exists (select 1 from public.space_members m where m.space = s and m.person = new.id) then continue; end if;');
end $$;

-- A change of the ID moves the person. After a no, and when the ID is deleted, the groups of the batch close.
create function private.id_moves() returns trigger language plpgsql security definer set search_path = '' as $$
declare who uuid := case when tg_op = 'DELETE' then old.person else new.person end;
begin
  if pg_trigger_depth() > 1 then return null; end if;
  if tg_op = 'DELETE' or new.state = 'no' then delete from public.space_members m using public.spaces x where x.id = m.space and x.kind in ('class', 'department', 'college') and m.person = who and exists (select 1 from public.profiles p where p.id = who and p.role = 'student'); end if;
  update public.profiles set year = year where id = who and role = 'student';
  return null;
end $$;
create trigger id_moves after insert or delete or update of state, num, joined, lateral_entry, card_says on public.student_ids for each row execute function private.id_moves();

-- The year of a student with an ID is not typed but counted. Another degree, branch or college needs another yes.
create function private.keep_year() returns trigger language plpgsql security definer set search_path = '' as $$
declare i public.student_ids;
begin
  if new.role <> 'student' or new.year = 'Driver' then return new; end if;
  select * into i from public.student_ids x where x.person = new.id; if i.person is null or i.state = 'no' then return new; end if;
  new.year := private.study_year(i.joined, i.lateral_entry);
  if i.state = 'ok' and (old.degree, old.department, old.college) is distinct from (new.degree, new.department, new.college) then update public.student_ids x set state = 'waiting', created_at = now() where x.person = new.id; end if;
  return new;
end $$;
create trigger keep_year before update on public.profiles for each row execute function private.keep_year();
create trigger place_year after update on public.profiles for each row when (old.year is distinct from new.year) execute function private.place();

-- One number, one student: the second can be rejected, never accepted.
do $$ declare d text := pg_get_functiondef('public.id_decide(uuid, boolean, text)'::regprocedure); a text := 'update public.student_ids x set state = case when yes'; begin
  if position(a in d) = 0 then raise exception 'id_decide is not as expected'; end if;
  execute replace(d, a, 'if yes and exists (select 1 from public.student_ids o where o.num = i.num and o.person <> who and o.state = ''ok'') then raise exception ''number taken'' using errcode = ''P0001''; end if; ' || a);
end $$;
-- A woman who lives in no hostel has no one who looks after her group. Her request holds no photo, so the team may answer it.
do $$ declare d text := pg_get_functiondef('private.may_check(uuid, text)'::regprocedure); a text := 'private.can(''ids_'' || s)'; begin
  if position(a in d) = 0 then raise exception 'may_check is not as expected'; end if; execute replace(d, a, a || ' or (h is null and s = ''f'' and private.can(''people''))');
end $$;
revoke all on function private.study_year(integer, boolean), private.letters(text), private.id_sure(uuid), private.id_moves(), private.keep_year() from public, anon, authenticated;

-- A yes counts for the photos that were looked at. Each stored file has a number of its own; the numbers of the three papers are kept when they are sent.
-- Another photo under the same name has another number: then the papers count as missing, and the driver cannot go on duty before a new yes.
alter table private.ride_drivers add column paper_ids uuid[] not null default '{}';
create function private.ride_paper_ids() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  new.paper_ids := coalesce((select array_agg(o.id) from storage.objects o where o.bucket_id = 'driver_papers' and o.name in (new.licence, new.registration, new.insurance)), '{}'); return new;
end $$;
-- Papers that lie there now are taken as they are.
update private.ride_drivers d set paper_ids = coalesce((select array_agg(o.id) from storage.objects o where o.bucket_id = 'driver_papers' and o.name in (d.licence, d.registration, d.insurance)), '{}');
create trigger ride_paper_ids before insert or update of licence, registration, insurance on private.ride_drivers for each row execute function private.ride_paper_ids();
create or replace function private.ride_has_papers(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from private.ride_drivers d where d.person = who and 3 = (select count(distinct o.name) from storage.objects o where o.bucket_id = 'driver_papers' and o.name in (d.licence, d.registration, d.insurance) and o.id = any (d.paper_ids))) $$;
revoke all on function private.ride_paper_ids() from public, anon, authenticated;

-- Whom I may check and who was accepted in the last 14 days, so that a wrong yes can be taken back (id_decide with a no does that).
-- It shows no number: that is not needed any more.
create function public.id_accepted() returns table (person uuid, name text, line text, sex text, hostel_name text, decided_at timestamptz) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), i.sex, coalesce(s.name, ''), i.decided_at from public.student_ids i join public.profiles p on p.id = i.person left join public.spaces s on s.id = i.space
  where i.state = 'ok' and i.decided_at > now() - interval '14 days' and i.person <> (select auth.uid()) and private.may_check(i.space, i.sex) order by i.decided_at desc limit 50 $$;
revoke all on function public.id_accepted() from public, anon; grant execute on function public.id_accepted() to authenticated;

-- A yes to a driver counts for the papers that the team had open. If the driver has sent others in the meantime, the yes is refused and the team looks again.
-- The numbers of the stored photos are written down when a driver sends papers, and at no other time: stopping a driver and letting them in again changes nothing.
create or replace function private.ride_paper_ids() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'UPDATE' and (old.licence, old.registration, old.insurance, old.papers_at) is not distinct from (new.licence, new.registration, new.insurance, new.papers_at) then return new; end if;
  new.paper_ids := coalesce((select array_agg(o.id) from storage.objects o where o.bucket_id = 'driver_papers' and o.name in (new.licence, new.registration, new.insurance)), '{}'); return new;
end $$;
-- `looked`: when the papers were sent that the team looked at (papers.at in ride_drivers). An older copy of the app does not say it.
alter function public.ride_decide(uuid, text, text) set schema private;
create function public.ride_decide(who uuid, what text, words text, looked timestamptz default null) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform private.ride_owner(); perform private.ride_lock();
  if what = 'ok' and looked is not null and exists (select 1 from private.ride_drivers d where d.person = who and d.papers_at is distinct from looked) then perform private.ride_no('papers_new'); end if;
  perform private.ride_decide(who, what, words);
end $$;
revoke all on function private.ride_decide(uuid, text, text), public.ride_decide(uuid, text, text, timestamptz) from public, anon, authenticated;
grant execute on function public.ride_decide(uuid, text, text, timestamptz) to authenticated;

-- The person who decides about a student ID sees the photo of the card. The phone still reads the card first. The photo is private, and it is deleted with the decision.
-- Men's cards: the owner, the team members with the power ids_m, and who looks after that hostel's group. Women's cards: the owner, the team members with the new power
-- ids_f, and who looks after that hostel's group. Decided by the owner on 2 January 2027, until women are on the team; then the power goes to them. The app and the
-- privacy policy say so before a photo is sent, and women may cover their picture.

-- The new power. It is never given by itself: the owner has to choose it.
do $$ declare r record; begin
  for r in select c.conname, c.conrelid::regclass t from pg_constraint c where c.contype = 'c' and c.conrelid in ('public.team'::regclass, 'public.team_invites'::regclass) and pg_get_constraintdef(c.oid) like '%ids_m%' loop
    execute format('alter table %s drop constraint %I', r.t, r.conname);
    execute format('alter table %s add constraint %I check (powers <@ array[''posts'', ''people'', ''news'', ''ids_m'', ''ids_f''])', r.t, r.conname);
  end loop;
end $$;

-- The owner may check women's IDs too. Before this the owner was left out.
do $$ declare d text := pg_get_functiondef('private.can(text)'::regprocedure); a text := 't.owner and p <> ''ids_f'' or'; begin
  if position(a in d) = 0 then raise exception 'can is not as expected'; end if; execute replace(d, a, 't.owner or');
  d := pg_get_functiondef('public.team_me()'::regprocedure); a := 'when t.owner then array[''posts'', ''people'', ''news'', ''ids_m'']';
  if position(a in d) = 0 then raise exception 'team_me is not as expected'; end if; execute replace(d, a, 'when t.owner then array[''posts'', ''people'', ''news'', ''ids_m'', ''ids_f'']');
end $$;

-- Who may open the photo.
create function private.may_open_card(h uuid, s text) returns boolean language sql stable security definer set search_path = '' as $$
  select private.can('ids_' || s) or (private.keeps(h) and exists (select 1 from public.spaces x where x.id = h and x.kind = 'hostel')) $$;
create or replace function private.may_see_card(path text) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i where i.card = path and i.card <> '' and i.state = 'waiting' and private.may_open_card(i.space, i.sex)) $$;
create or replace function private.checks() returns boolean language sql stable security definer set search_path = '' as $$
  select private.can('ids_m') or private.can('ids_f') or exists (select 1 from public.space_admins a join public.spaces x on x.id = a.space where a.person = (select auth.uid()) and x.kind = 'hostel') $$;

-- Is a photo asked for, and is mine still missing? Asked of everybody now; the app asks first, so that it can be switched off here.
create function private.photo_goes(h uuid, s text) returns boolean language sql immutable set search_path = '' as $$ select true $$;
create function public.id_photo_goes(hostel uuid, sex text) returns boolean language sql stable security definer set search_path = '' as $$ select private.may_post() and id_photo_goes.sex in ('f', 'm') and private.photo_goes(hostel, id_photo_goes.sex) $$;
create function public.id_photo_missing() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i where i.person = (select auth.uid()) and i.state = 'waiting' and i.card = '' and private.photo_goes(i.space, i.sex)) $$;
-- The photo that was just sent belongs to my request that waits. Gives back whether it was taken.
create function public.id_photo(card text) returns boolean language plpgsql security definer set search_path = '' as $$
declare me uuid := (select auth.uid());
begin
  if not private.may_post() then raise exception 'not allowed' using errcode = '42501'; end if;
  if card is null or card !~ ('^' || me || '/[0-9a-z]{8,40}\.jpg$') or not exists (select 1 from storage.objects o where o.bucket_id = 'cards' and o.name = id_photo.card) then raise exception 'not valid' using errcode = '22023'; end if;
  update public.student_ids i set card = id_photo.card where i.person = me and i.state = 'waiting' and private.photo_goes(i.space, i.sex);
  return found;
end $$;
-- Before a yes the photo is deleted; so the app asks first whether the yes can be given.
create function public.id_taken(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i join public.student_ids o on o.num = i.num and o.person <> i.person and o.state = 'ok' where i.person = who and i.num <> '' and private.may_check(i.space, i.sex)) $$;

-- Students send a photo again, into their own folder, a few at most.
create function private.may_send_card() returns boolean language sql stable security definer set search_path = '' as $$
  select private.may_post() and exists (select 1 from public.profiles p where p.id = (select auth.uid()) and p.role = 'student')
    and (select count(*) from storage.objects o where o.bucket_id = 'cards' and (storage.foldername(o.name))[1] = (select auth.uid())::text) < 5 $$;
create policy "give own card" on storage.objects for insert to authenticated with check (bucket_id = 'cards' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_send_card());

do $$ declare d text; a text; r record; n integer := 0; begin
  -- The same details sent again (another hostel) keep the photo.
  select pg_get_functiondef(p.oid) into d from pg_proc p where p.proname = 'id_claim' and p.pronamespace = 'public'::regnamespace; a := 'space = excluded.space, card = '''',';
  if position(a in d) = 0 then raise exception 'id_claim is not as expected'; end if;
  execute replace(d, a, 'space = excluded.space, card = case when same then i.card else '''' end,');
  -- Who may not open the photo does not get its address either.
  d := pg_get_functiondef('public.id_list()'::regprocedure); a := 'i.card,';
  if position(a in d) = 0 then raise exception 'id_list is not as expected'; end if;
  execute replace(d, a, 'case when i.card <> '''' and private.may_open_card(i.space, i.sex) then i.card else '''' end,');
  -- A woman without a hostel is answered by the same people as other women, and no longer by everybody who confirms teachers.
  d := pg_get_functiondef('private.may_check(uuid, text)'::regprocedure); a := ' or (h is null and s = ''f'' and private.can(''people''))';
  if position(a in d) = 0 then raise exception 'may_check is not as expected'; end if;
  execute replace(d, a, '');
  -- Who hears of a new request: also the owner and the members with the new power.
  a := '(i.sex = ''m'' and exists (select 1 from public.team t where t.person = s.person and (t.owner or ''ids_m'' = any (t.powers))))';
  for r in select p.oid from pg_proc p where p.proname like 'push_job%' and position(a in p.prosrc) > 0 loop
    execute replace(pg_get_functiondef(r.oid), a, a || ' or (i.sex = ''f'' and exists (select 1 from public.team t where t.person = s.person and (t.owner or ''ids_f'' = any (t.powers))))'); n := n + 1;
  end loop;
  if n <> 1 then raise exception 'push_job is not as expected (%)', n; end if;
end $$;

revoke all on function private.may_open_card(uuid, text), private.photo_goes(uuid, text), private.may_send_card() from public, anon, authenticated;
grant execute on function private.may_send_card() to authenticated;
revoke all on function public.id_photo_goes(uuid, text), public.id_photo_missing(), public.id_photo(text), public.id_taken(uuid) from public, anon;
grant execute on function public.id_photo_goes(uuid, text), public.id_photo_missing(), public.id_photo(text), public.id_taken(uuid) to authenticated;

-- The ID card comes first: a student's name, course and year are read from it, and the student only adds woman, man or "rather not say", and the hostel.
-- Here: the third answer, 'x'. Hostel groups are for women or for men, so with 'x' only a hostel for everybody fits (private.fits_hostel does that already).
-- Requests with 'x' are checked by the people who check the cards of women, and by the owner: the smaller group.
alter table public.student_ids drop constraint student_ids_sex_check;
alter table public.student_ids add constraint student_ids_sex_check check (sex in ('f', 'm', 'x'));
create function private.checks_as(s text) returns text language sql immutable set search_path = '' as $$ select 'ids_' || case when s = 'x' then 'f' else s end $$;
create or replace function public.id_photo_goes(hostel uuid, sex text) returns boolean language sql stable security definer set search_path = '' as $$ select private.may_post() and id_photo_goes.sex in ('f', 'm', 'x') and private.photo_goes(hostel, id_photo_goes.sex) $$;
do $$ declare r record; d text; n integer := 0; begin
  for r in select * from (values
    ('public', 'id_claim', 'not in (''f'', ''m'')', 'not in (''f'', ''m'', ''x'')'),
    ('private', 'may_check', 'private.can(''ids_'' || s)', 'private.can(private.checks_as(s))'),
    ('private', 'may_open_card', 'private.can(''ids_'' || s)', 'private.can(private.checks_as(s))')) v(s, f, a, b) loop
    select pg_get_functiondef(p.oid) into strict d from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = r.s and p.proname = r.f;
    if position(r.a in d) = 0 then raise exception '% is not as expected', r.f; end if; execute replace(d, r.a, r.b);
  end loop;
  for r in select p.oid from pg_proc p where p.proname like 'push_job%' and position('(i.sex = ''f'' and exists' in p.prosrc) > 0 loop
    execute replace(pg_get_functiondef(r.oid), '(i.sex = ''f'' and exists', '(i.sex in (''f'', ''x'') and exists'); n := n + 1;
  end loop;
  if n <> 1 then raise exception 'push_job is not as expected (%)', n; end if;
end $$;
-- When the system found everything on the card in order (private.id_sure), the group of the hostel opens at once too, like the groups of the batch. Decided by the owner
-- on 2 January 2027. Not for women's hostels: no card tells whether its holder is a woman, so there a person says yes first. A later no takes the person out again.
do $$ declare d text; a text := '  if not exists (select 1 from public.student_ids i where i.state = ''waiting'' and i.person <> me) then'; begin
  select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = 'id_claim' and p.pronamespace = 'public'::regnamespace;
  if position(a in d) = 0 then raise exception 'id_claim is not as expected'; end if;
  execute replace(d, a, '  if hostel is not null and private.id_sure(me) and exists (select 1 from public.spaces h where h.id = hostel and h.sex <> ''f'') then perform private.into_hostel(me, hostel); end if;' || chr(10) || a);
end $$;
revoke all on function private.checks_as(text) from public, anon, authenticated;

-- Every hostel group opens only after a person's yes, men's hostels too. Decided by the owner on 2 January 2027.
-- This takes back the last part of 20270110_card_first.sql;
-- the groups of the batch still open when the system finds the card in order (private.id_sure).
-- Whoever came into a hostel group that way, and whom no person has checked yet, goes back to waiting: the ID and its photo stay, only the group closes. Admins of a hostel group stay.
-- One block: all of it happens, or nothing.
do $$ declare d text; n integer; a text := '  if hostel is not null and private.id_sure(me) and exists (select 1 from public.spaces h where h.id = hostel and h.sex <> ''f'') then perform private.into_hostel(me, hostel); end if;' || chr(10); begin
  select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = 'id_claim' and p.pronamespace = 'public'::regnamespace;
  if position(a in d) = 0 then raise exception 'id_claim is not as expected'; end if;
  execute replace(d, a, '');
  insert into public.space_asks (space, person) select m.space, m.person from public.space_members m join public.spaces s on s.id = m.space and s.kind = 'hostel' join public.student_ids i on i.person = m.person
    where i.state = 'waiting' and i.decided_at is null and not exists (select 1 from public.space_admins x where x.space = m.space and x.person = m.person) on conflict do nothing;
  delete from public.space_members m using public.spaces s, public.student_ids i where s.id = m.space and s.kind = 'hostel' and i.person = m.person
    and i.state = 'waiting' and i.decided_at is null and not exists (select 1 from public.space_admins x where x.space = m.space and x.person = m.person);
  get diagnostics n = row_count; raise notice '% people wait for a check before their hostel group opens again', n;
end $$;

-- Tuk-tuk rides: short ready-made messages between the student and the driver, and a link with which somebody the student trusts can follow the ride.
-- The messages are chosen from a list, never typed: nothing has to be checked, no number can be passed on, and each side reads them in its own language.
-- The link is a random word of 32 letters. It works without a login, only while the ride is open and ten minutes after, and only until the student takes it back.
-- Both stand in a table of their own, which goes with the ride and is emptied when the ride's points are (24 hours after the end).
create table private.ride_extra (
  ride uuid primary key references private.rides (id) on delete cascade,
  said jsonb not null default '[]' check (jsonb_typeof(said) = 'array'),   -- the last six: who, what, at
  count smallint not null default 0,
  link text unique check (link ~ '^[0-9a-f]{32}$')
);
alter table private.ride_extra enable row level security; revoke all on private.ride_extra from public, anon, authenticated;
create function private.ride_extra_gone() returns trigger language plpgsql security definer set search_path = '' as $$ begin delete from private.ride_extra x where x.ride = new.id; return null; end $$;
create trigger ride_extra_gone after update of from_lat on private.rides for each row when (old.from_lat is not null and new.from_lat is null) execute function private.ride_extra_gone();

-- What may be said, and how it reads in a phone alert. Null: not on the list. The same words are in campus/tuktuk/rideTalk.js.
create function private.ride_word(what text, drives boolean) returns text language sql immutable set search_path = '' as $$
  select case when drives then case what when 'coming' then 'I am on my way.' when 'here' then 'I am here.' when 'wait' then 'I need a few minutes more.' when 'where' then 'Where are you?' when 'ok' then 'OK.' end
    else case what when 'coming' then 'मैं आ रहा/रही हूँ। / I am coming.' when 'here' then 'मैं यहाँ खड़ा/खड़ी हूँ। / I am at the pickup place.' when 'wait' then '2 मिनट रुकिए। / Please wait 2 minutes.' when 'where' then 'आप कहाँ हैं? / Where are you?' when 'ok' then 'ठीक है। / OK.' end end $$;
create function public.ride_say(ride uuid, what text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_say.ride, me); drives boolean := r.driver is not distinct from me; side text := case when drives then 'driver' else 'student' end; x private.ride_extra; last jsonb; t timestamptz := clock_timestamp();
begin
  if r.state not in ('accepted', 'arrived') then perform private.ride_no('gone'); end if;
  if private.ride_word(what, drives) is null then perform private.ride_no('failed'); end if;
  insert into private.ride_extra (ride) values (r.id) on conflict do nothing; select * into x from private.ride_extra e where e.ride = r.id for update;
  last := x.said -> -1;
  -- A double tap says it once. Thirty in one ride are enough.
  if last ->> 'who' = side and last ->> 'what' = what and (last ->> 'at')::timestamptz > t - interval '10 seconds' then return private.ride_answer_for(r, me); end if;
  if x.count >= 30 then perform private.ride_no('slow'); end if;
  update private.ride_extra e set count = e.count + 1, said = (select coalesce(jsonb_agg(v order by n), '[]') from (select v, n from jsonb_array_elements(e.said) with ordinality a(v, n) order by n desc limit 5) k) || jsonb_build_object('who', side, 'what', what, 'at', t) where e.ride = r.id;
  perform private.ride_tell(case when drives then r.student else r.driver end, 'ridesaid', r.id || '.' || side || '.' || what);
  return private.ride_answer_for(r, me);
end $$;

-- Only the student makes the link, and can take it back. The same link for the whole ride.
create function public.ride_link(ride uuid, yes boolean) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(false); r private.rides := private.ride_side(ride_link.ride, me);
begin
  if r.student <> me then perform private.ride_no('not_allowed'); end if;
  if yes then
    if r.state not in ('accepted', 'arrived', 'riding') then perform private.ride_no('gone'); end if;
    insert into private.ride_extra as e (ride, link) values (r.id, replace(gen_random_uuid()::text, '-', '')) on conflict on constraint ride_extra_pkey do update set link = coalesce(e.link, excluded.link);
  else update private.ride_extra e set link = null where e.ride = r.id; end if;
  return private.ride_student_state(me);
end $$;
-- What the link shows: the driver's first name, the number, the newest position, where the ride goes. Nothing about the student, no start code, and it changes nothing.
create function public.ride_follow(link text) returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('now', clock_timestamp(), 'state', r.state, 'from', r.from_name, 'to', jsonb_build_object('name', r.to_name, 'lat', r.to_lat, 'lng', r.to_lng), 'ended_at', r.ended_at, 'started_at', r.started_at,
    'driver', jsonb_build_object('name', private.ride_first(d.name), 'tag', d.tag, 'lat', case when f.ok then d.lat end, 'lng', case when f.ok then d.lng end, 'heading', case when f.ok then d.heading end, 'at', case when f.ok then d.at end))
  from private.ride_extra x join private.rides r on r.id = x.ride join private.ride_drivers d on d.person = r.driver, lateral (select r.ended_at is null and d.lat is not null and d.at > clock_timestamp() - interval '2 minutes' ok) f
  where x.link = ride_follow.link and (r.ended_at is null or r.ended_at > clock_timestamp() - interval '10 minutes') $$;

-- Both sides of a ride see what was said; only the student sees the link.
alter function private.ride_json(private.rides, uuid) rename to ride_json_before_words;
create function private.ride_json(r private.rides, me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$
  select private.ride_json_before_words(r, me) || coalesce((select jsonb_build_object('said', case when r.ended_at is null then x.said else '[]' end, 'link', case when r.student = me and r.ended_at is null then x.link end) from private.ride_extra x where x.ride = r.id), '{"said": [], "link": null}'::jsonb) $$;

-- The alert. It is not sent any more once the ride has begun or ended.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_words;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare n text := split_part(row_id, '.', 1); drives boolean := split_part(row_id, '.', 2) = 'driver'; w text := private.ride_word(split_part(row_id, '.', 3), split_part(row_id, '.', 2) = 'driver');
begin
  if what = 'ridesaid' then return (select jsonb_build_object('title', case when drives then private.ride_first(d.name) || ', your driver' else 'छात्र का संदेश / From the student' end, 'body', w, 'url', case when drives then '#ride' else '#drive' end, 'to', private.ride_phones(case when drives then r.student else r.driver end), 'tag', 'ride', 'ttl', 180, 'urgent', true)
    from private.rides r join private.ride_drivers d on d.person = r.driver where r.id::text = n and r.state in ('accepted', 'arrived') and w is not null); end if;
  return private.push_job_before_words(what, row_id, page);
end $$;

revoke all on function public.push_job(text, text, integer), private.push_job_before_words(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;
revoke all on function private.ride_extra_gone(), private.ride_word(text, boolean), private.ride_json(private.rides, uuid), private.ride_json_before_words(private.rides, uuid), public.ride_say(uuid, text), public.ride_link(uuid, boolean), public.ride_follow(text) from public, anon, authenticated;
grant execute on function public.ride_say(uuid, text), public.ride_link(uuid, boolean) to authenticated;
grant execute on function public.ride_follow(text) to anon, authenticated;

-- Tuk-tuk rides when nobody drives just now. Most rides that came to nothing in the first days were asked for while no driver was on duty.
--   * A student can say "tell me when one is free" and need not sit and watch. Good for one hour.
--   * When a student asks or waits and no driver is free, the drivers who are off duty get an alert: at most one in 30 minutes each, and none between 10 at night and 6 in the morning.
--   * A driver sees how many are looking, without names. The team sees at which hours nobody drove.
-- What is kept of a waiting student: who, the name of the place, and until when. It goes when they are told, when they ask, when they stop it, or after the hour.
create table private.ride_waits (person uuid primary key references public.profiles (id) on delete cascade, place text not null default '' check (char_length(place) <= 60), at timestamptz not null, until timestamptz not null);
create table private.ride_calls (driver uuid primary key references private.ride_drivers (person) on delete cascade, at timestamptz not null);
alter table private.ride_waits enable row level security; alter table private.ride_calls enable row level security;
revoke all on private.ride_waits, private.ride_calls from public, anon, authenticated;

-- Drivers who could take a ride now.
create function private.ride_ready() returns integer language sql stable security definer set search_path = '' as $$
  select count(*)::integer from private.ride_drivers d join public.profiles p on p.id = d.person where d.state = 'ok' and d.duty and d.lat is not null and d.at > clock_timestamp() - interval '2 minutes' and p.ready and not p.blocked and private.ride_admits(d.person)
    and not exists (select 1 from private.rides r where r.driver = d.person and r.ended_at is null) $$;
-- People who look for one now: on the list, or asking this minute.
create function private.ride_looking() returns integer language sql stable security definer set search_path = '' as $$
  select ((select count(*) from private.ride_waits w where w.until > clock_timestamp()) + (select count(*) from private.rides r where r.state = 'searching'))::integer $$;

create function private.ride_call_drivers() returns void language plpgsql security definer set search_path = '' as $$
declare t timestamptz := clock_timestamp(); h integer := extract(hour from t at time zone 'Asia/Kolkata'); d record;
begin
  if h < 6 or h >= 22 or private.ride_ready() > 0 then return; end if;
  for d in select v.person from private.ride_drivers v join public.profiles p on p.id = v.person where v.state = 'ok' and not v.duty and p.ready and not p.blocked and private.ride_admits(v.person)
      and exists (select 1 from public.push_subs s where s.person = v.person) and not exists (select 1 from private.ride_calls c where c.driver = v.person and c.at > t - interval '30 minutes') loop
    insert into private.ride_calls as c (driver, at) values (d.person, t) on conflict on constraint ride_calls_pkey do update set at = excluded.at;
    perform private.ride_tell(d.person, 'ridewanted', d.person::text);
  end loop;
end $$;
-- A driver has become free: the two who have waited longest are told, for each driver whom nobody is asking for already.
create function private.ride_tell_waiting() returns void language plpgsql security definer set search_path = '' as $$
declare n integer := private.ride_ready() - (select count(*) from private.rides r where r.state = 'searching'); w record;
begin
  if n <= 0 then return; end if;
  for w in delete from private.ride_waits x where x.person in (select y.person from private.ride_waits y where y.until > clock_timestamp() order by y.at limit 2 * n for update skip locked) returning x.person loop
    perform private.ride_tell(w.person, 'ridefree', w.person::text);
  end loop;
end $$;
create function private.ride_waits_move() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_table_name = 'rides' and tg_op = 'INSERT' then delete from private.ride_waits w where w.person = new.student; perform private.ride_call_drivers(); else perform private.ride_tell_waiting(); end if;
  return null;
end $$;
create trigger ride_waits_asked after insert on private.rides for each row execute function private.ride_waits_move();
create trigger ride_waits_ended after update of state on private.rides for each row when (old.ended_at is null and new.ended_at is not null and new.driver is not null) execute function private.ride_waits_move();
create trigger ride_waits_duty after update on private.ride_drivers for each row when (new.duty and new.lat is not null and old.lat is null) execute function private.ride_waits_move();

-- "Tell me when one is free", or not any more. `alert`: whether this person has a phone that takes alerts; without one the page has to stay open.
create function public.ride_wait(yes boolean, a jsonb default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare me uuid := private.ride_me(coalesce(yes, false)); t timestamptz := clock_timestamp(); place text := ''; ends timestamptz;
begin
  perform private.ride_lock();
  if coalesce(yes, false) then
    if not private.ride_admits(me) then perform private.ride_no('closed'); end if;
    if exists (select 1 from private.rides r where me in (r.student, r.driver) and r.ended_at is null) then perform private.ride_no('busy'); end if;
    if jsonb_typeof(a) = 'object' then place := private.ride_place(a) ->> 'name'; end if;
    ends := t + interval '1 hour';
    insert into private.ride_waits as w (person, place, at, until) values (me, place, t, ends) on conflict on constraint ride_waits_pkey do update set place = excluded.place, until = excluded.until, at = case when w.until > t then w.at else excluded.at end;
    perform private.ride_call_drivers();
  else delete from private.ride_waits w where w.person = me; end if;
  return jsonb_build_object('now', t, 'until', ends, 'alert', exists (select 1 from public.push_subs s where s.person = me));
end $$;

-- For the team: the last 30 days by hour of the day. `none`: asked, and there was no driver whom it could be offered to.
create function public.ride_gaps() returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  perform private.ride_owner();
  return (select jsonb_build_object('asked', count(*), 'done', count(*) filter (where x.state = 'done'), 'none', count(*) filter (where x.none), 'looking', private.ride_looking(), 'hours', (select coalesce(jsonb_agg(jsonb_build_object('h', h, 'asked', n, 'none', m) order by h), '[]') from (select extract(hour from r.asked_at at time zone 'Asia/Kolkata')::integer h, count(*) n,
      count(*) filter (where not exists (select 1 from private.ride_offers o where o.ride = r.id)) m from private.rides r where r.asked_at > now() - interval '30 days' group by 1) g))
    from (select r.state, not exists (select 1 from private.ride_offers o where o.ride = r.id) none from private.rides r where r.asked_at > now() - interval '30 days') x);
end $$;

-- The driver's state also says how many are looking.
alter function private.ride_driver_state(uuid) rename to ride_driver_state_before_waits;
create function private.ride_driver_state(me uuid) returns jsonb language sql volatile security definer set search_path = '' as $$
  select private.ride_driver_state_before_waits(me) || jsonb_build_object('wanted', case when exists (select 1 from private.ride_drivers d where d.person = me and d.state = 'ok') and private.ride_admits(me) then private.ride_looking() else 0 end) $$;

-- After the hour a row goes, with the other old things.
alter function private.ride_old() rename to ride_old_before_waits;
create function private.ride_old() returns boolean language sql volatile security definer set search_path = '' as $$ select private.ride_old_before_waits() or exists (select 1 from private.ride_waits w where w.until <= clock_timestamp()) $$;
alter function private.ride_clean() rename to ride_clean_before_waits;
create function private.ride_clean() returns void language plpgsql security definer set search_path = '' as $$ begin perform private.ride_clean_before_waits(); delete from private.ride_waits w where w.until <= clock_timestamp(); end $$;

-- The two alerts. Neither is sent when it is no longer true.
alter function public.push_job(text, text, integer) set schema private; alter function private.push_job(text, text, integer) rename to push_job_before_waits;
create function public.push_job(what text, row_id text, page integer) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare n integer;
begin
  if what = 'ridewanted' then
    n := private.ride_looking(); if n = 0 or private.ride_ready() > 0 then return null; end if;
    return (select jsonb_build_object('title', case when n = 1 then 'एक छात्र टुक-टुक ढूँढ रहा है' else n || ' छात्र टुक-टुक ढूँढ रहे हैं' end, 'body', 'ड्यूटी चालू करें। ' || case when n = 1 then 'A student is' else n || ' students are' end || ' looking for a tuk-tuk. Go on duty.', 'url', '#drive', 'to', private.ride_phones(d.person), 'tag', 'ride', 'ttl', 900, 'urgent', true) from private.ride_drivers d where d.person::text = row_id and d.state = 'ok' and not d.duty);
  elsif what = 'ridefree' then
    if private.ride_ready() = 0 then return null; end if;
    return (select jsonb_build_object('title', 'A tuk-tuk is free now', 'body', 'Open the app and ask. It goes to who asks first.', 'url', '#ride', 'to', private.ride_phones(p.id), 'tag', 'ride', 'ttl', 300, 'urgent', true) from public.profiles p where p.id::text = row_id and not exists (select 1 from private.rides r where r.student = p.id and r.ended_at is null));
  end if;
  return private.push_job_before_waits(what, row_id, page);
end $$;
revoke all on function public.push_job(text, text, integer), private.push_job_before_waits(text, text, integer) from public, anon, authenticated; grant execute on function public.push_job(text, text, integer) to service_role;
revoke all on function private.ride_ready(), private.ride_looking(), private.ride_call_drivers(), private.ride_tell_waiting(), private.ride_waits_move(), private.ride_driver_state(uuid), private.ride_driver_state_before_waits(uuid), private.ride_old(), private.ride_old_before_waits(), private.ride_clean(), private.ride_clean_before_waits(), public.ride_wait(boolean, jsonb), public.ride_gaps() from public, anon, authenticated;
grant execute on function public.ride_wait(boolean, jsonb), public.ride_gaps() to authenticated;

-- The ID card decides what a student may open, a message goes only to people of the same batch or hostel, and a picture of a person has no open web address.
-- Decided by the owner on 3 January 2027. This takes back 20270111_hostel_after_a_person.sql for men's hostels; for women's hostels, and for Acharya Bhawan where women and men live, a person still says yes first.

-- What the phone read on the card fits the account: the name was there, and the course and the year are the same.
create function private.card_fits(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i join public.profiles p on p.id = i.person where i.person = who and i.card_says -> 'name' = 'true' and i.card_says ->> 'year' = i.joined::text
    and p.degree <> '' and private.letters(i.card_says ->> 'course') = private.letters(p.degree || p.department)) $$;
-- Whose card a person has rejected: after that only a person's yes opens class and hostel groups, however often the card is scanned again, also when the details were deleted in between.
create table private.id_refused (person uuid primary key references public.profiles (id) on delete cascade, at timestamptz not null default now());
alter table private.id_refused enable row level security; revoke all on private.id_refused from public, anon, authenticated;
-- A card in order: enough to use the app. Courses without a department count too.
create function private.card_ok(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i where i.person = who and (i.state = 'ok' or i.state = 'waiting' and (i.decided_at is not null or private.card_fits(who)
    and not exists (select 1 from public.student_ids o where o.num = i.num and o.person <> i.person and (o.state = 'ok' or o.state = 'waiting' and not exists (select 1 from private.id_refused f where f.person = o.person) and (o.decided_at is not null or (o.created_at, o.person) < (i.created_at, i.person))))))) $$;
-- For the groups of the class, the department, the college and a men's hostel.
create or replace function private.id_sure(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.student_ids i where i.person = who and i.state = 'ok') or private.card_ok(who) and not exists (select 1 from private.id_refused f where f.person = who) $$;
-- From here on, "waiting" with a day of decision means: accepted by a person before, and only the hostel is new. A number counts for who sent it first, so nobody can close another person's groups by sending theirs.
update public.student_ids set decided_at = null where state = 'waiting' and decided_at is not null;

-- Another degree, branch or college needs the card again, whatever else is changed with it (the role, or the word Driver). Before, the year alone was looked at first.
create or replace function private.keep_year() returns trigger language plpgsql security definer set search_path = '' as $$
declare i public.student_ids;
begin
  select * into i from public.student_ids x where x.person = new.id;
  if i.state in ('ok', 'waiting') and (old.degree, old.department, old.college) is distinct from (new.degree, new.department, new.college) then
    update public.student_ids x set state = 'waiting', card_says = '{}', decided_at = null where x.person = new.id; end if;
  if new.role <> 'student' or new.year = 'Driver' or i.person is null or i.state = 'no' then return new; end if;
  new.year := private.study_year(i.joined, i.lateral_entry);
  return new;
end $$;
-- A place in a class, department or college group that came from another role (a teacher, somebody from earlier years) does not stay when the person becomes a student.
do $$ declare d text := pg_get_functiondef('private.place()'::regprocedure); a text := 'and not exists (select 1 from public.space_members m where m.space = s and m.person = new.id) then continue;'; begin
  if position(a in d) = 0 then raise exception 'place is not as expected'; end if;
  execute replace(d, a, 'and not (old.role = ''student'' and exists (select 1 from public.space_members m where m.space = s and m.person = new.id)) then continue;');
end $$;

-- Without an ID card in order, a student opens no group at all. They stay on the list of a group, so everything is there again after the card. The team is not asked for a card.
create function private.let_in(who uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles p where p.id = who and (p.role <> 'student' or p.admin)) or exists (select 1 from public.team t where t.person = who) or private.card_ok(who) $$;
create or replace function private.in_space(s uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.space_members m where m.space = s and m.person = (select auth.uid())) and private.let_in((select auth.uid())) $$;
do $$ declare r record; d text; begin
  for r in select * from (values
    ('chat_list', 'where g.person = me', 'where g.person = me and private.let_in(me)'),
    ('chat_unread', 'where g.person = me and', 'where private.let_in(me) and g.person = me and'),
    ('my_spaces', 'where m.person = (select auth.uid())', 'where m.person = (select auth.uid()) and private.let_in((select auth.uid()))')) v(f, a, b) loop
    select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = r.f and p.pronamespace = 'public'::regnamespace;
    if position(r.a in d) = 0 then raise exception '% is not as expected', r.f; end if; execute replace(d, r.a, r.b);
  end loop;
  -- A notification carries the words of a message.
  select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = 'push_job_before_mail' and p.pronamespace = 'private'::regnamespace;
  if position('m.pushed = q.id)' in d) = 0 then raise exception 'push_job_before_mail is not as expected'; end if; execute replace(d, 'm.pushed = q.id)', 'm.pushed = q.id and private.let_in(m.person))');
end $$;

-- Changes one place in the text of a function, and stops when that place is not there. Only for this file.
create function private.swap(d text, a text, b text) returns text language plpgsql set search_path = '' as $$ begin if position(a in d) = 0 then raise exception 'not as expected: %', a; end if; return replace(d, a, b); end $$;

-- No card, no request: what the phone read has to fit. Only a change of the hostel goes without a new card, when the card was in order before.
do $$ declare d text; a text := '  if st = ''ok'' and hostel is not null then perform private.into_hostel(me, hostel); return st; end if;'; b text := '  if not exists (select 1 from public.student_ids i where i.state = ''waiting'' and i.person <> me) then'; begin
  select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = 'id_claim' and p.pronamespace = 'public'::regnamespace;
  if position(a in d) = 0 or position(b in d) = 0 or position('private.id_sure(me)' in d) > 0 then raise exception 'id_claim is not as expected'; end if;
  -- "The same details" includes lateral entry, because it decides the class. Who was accepted before may change the hostel without the card.
  d := private.swap(d, 'was.sex = id_claim.sex;', 'was.sex = id_claim.sex and was.lateral_entry = coalesce(id_claim.lateral_entry, false);');
  d := private.swap(d, 'created_at = now(), decided_at = case when same then i.decided_at end', 'created_at = case when i.num = excluded.num and i.state <> ''no'' then i.created_at else now() end, decided_at = case when same and i.state = ''ok'' then coalesce(i.decided_at, now()) when same and i.state = ''waiting'' then i.decided_at end');
  d := replace(d, a, '  if st <> ''ok'' and not private.card_fits(me) and not exists (select 1 from public.student_ids i where i.person = me and i.decided_at is not null) then raise exception ''card not read'' using errcode = ''P0001''; end if;' || chr(10) || a);
  -- The group of a men's hostel opens at once when the system found the card in order.
  execute replace(d, b, '  if hostel is not null and private.id_sure(me) and exists (select 1 from public.spaces h where h.id = hostel and h.sex = ''m'') then perform private.into_hostel(me, hostel); end if;' || chr(10) || b);
  -- The same when the hostel is changed from the list of groups.
  select pg_get_functiondef(p.oid) into strict d from pg_proc p where p.proname = 'id_save' and p.pronamespace = 'public'::regnamespace; a := 'if st = ''ok'' or not (select gate from public.spaces where id = hostel) then';
  d := private.swap(d, 'was.sex = id_save.sex and', 'was.sex = id_save.sex and was.lateral_entry = coalesce(id_save.lateral_entry, false) and');
  d := private.swap(d, 'created_at = now(), decided_at = case when same then i.decided_at end', 'created_at = case when i.num = excluded.num and i.state <> ''no'' then i.created_at else now() end, decided_at = case when same and i.state = ''ok'' then coalesce(i.decided_at, now()) when same then i.decided_at end');
  if position(a in d) = 0 then raise exception 'id_save is not as expected'; end if;
  execute replace(d, a, 'if st = ''ok'' or private.id_sure(me) and exists (select 1 from public.spaces h where h.id = hostel and h.sex = ''m'') then');
end $$;

-- Nothing about an ID is hidden from the people who check IDs: "rather not say" goes to everybody with either power, and the team can open the page of somebody who chose private.
do $$ declare r record; d text; begin
  for r in select * from (values
    ('private', 'may_check', 'private.can(private.checks_as(s))', '(private.can(private.checks_as(s)) or s = ''x'' and private.can(''ids_m''))'),
    ('private', 'may_open_card', 'private.can(private.checks_as(s))', '(private.can(private.checks_as(s)) or s = ''x'' and private.can(''ids_m''))'),
    ('public', 'person', 'or p.seen_as = ''public'')', 'or p.seen_as = ''public'' or private.is_admin())')) v(s, f, a, b) loop
    select pg_get_functiondef(p.oid) into strict d from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = r.s and p.proname = r.f;
    if position(r.a in d) = 0 then raise exception '% is not as expected', r.f; end if; execute replace(d, r.a, r.b);
  end loop;
end $$;

-- Names, pages and pictures of others, and starting or joining a group: also only with a card in order. One's own page stays open.
do $$ declare me text := 'private.let_in((select auth.uid()))'; begin
  execute private.swap(pg_get_functiondef('public.person(uuid)'::regprocedure), 'or p.seen_as = ''public'' or private.is_admin())', 'or (p.seen_as = ''public'' or private.is_admin()) and ' || me || ')');
  execute private.swap(pg_get_functiondef('public.department_people(text)'::regprocedure), 'where p.seen_as = ''public'' and', 'where ' || me || ' and p.seen_as = ''public'' and');
  execute private.swap(pg_get_functiondef('public.faces(uuid[])'::regprocedure), 'where private.may_post() and', 'where private.may_post() and (p.id = me.id or ' || me || ') and');
  execute private.swap((select pg_get_functiondef(p.oid) from pg_proc p where p.proname = 'start_group' and p.pronamespace = 'public'::regnamespace), 'if not private.may_post() then', 'if not private.may_post() or not ' || me || ' then');
  execute private.swap(pg_get_functiondef('public.join_group(uuid)'::regprocedure), 'if not private.may_post() or', 'if not private.may_post() or x.kind <> ''hostel'' and not ' || me || ' or');
end $$;
do $$ declare a text := 'if yes and i.space is not null then perform private.into_hostel'; begin
  execute private.swap(pg_get_functiondef('public.id_decide(uuid, boolean, text)'::regprocedure), a, 'if yes then delete from private.id_refused f where f.person = who; else insert into private.id_refused (person) values (who) on conflict do nothing; end if;' || chr(10) || '  ' || a);
end $$;
drop function private.swap(text, text, text);

-- Messages between two people: only inside the same class, batch or hostel group. Somebody who chose private is not written to first. The team may write to anyone, and may be answered.
create function private.together(other uuid) returns boolean language sql stable security definer set search_path = '' as $$
  select private.let_in((select auth.uid())) and private.let_in(other) and exists (select 1 from public.space_members a join public.space_members b on b.space = a.space join public.spaces s on s.id = a.space
    where a.person = (select auth.uid()) and b.person = other and s.kind in ('class', 'batch', 'hostel')) $$;
create or replace function private.may_write_to(other uuid) returns boolean language sql stable security definer set search_path to '' as $$
  select other <> (select auth.uid()) and private.may_post()
    and not exists (select 1 from private.direct_blocks k where (k.by = other and k.who = (select auth.uid())) or (k.by = (select auth.uid()) and k.who = other))
    and exists (select 1 from public.profiles p cross join lateral (select exists (select 1 from public.direct d where d.sender = other and d.a = least(other, (select auth.uid())) and d.b = greatest(other, (select auth.uid()))) wrote) w
      where p.id = other and p.ready and not p.blocked and (private.is_admin() or p.admin and w.wrote or (p.seen_as = 'public' or w.wrote) and private.together(other)))
$$;
-- Of these people, whom may I write to? So that the app shows the button only where it works.
create function public.dm_can(who uuid[]) returns table (id uuid) language sql stable security definer set search_path = '' as $$ select x from unnest(who[1:200]) x where private.may_write_to(x) $$;
create or replace function public.find_people(q text) returns table (id uuid, name text, line text, ok boolean, icon text, skills text) language sql stable security definer set search_path = '' as $$
  select p.id, p.name, private.line(p), p.confirmed, p.icon, p.skills from public.profiles p
  where p.seen_as = 'public' and p.listed and p.ready and not p.blocked and (select auth.uid()) is not null and (p.id = (select auth.uid()) or private.is_admin() or private.together(p.id))
    and not exists (select 1 from regexp_split_to_table(lower(left(btrim(q), 60)), '\s+') w where w <> '' and position(w in lower(concat_ws(' ', p.name, private.line(p), p.college, p.lab, p.skills, p.about))) = 0)
  order by p.last_seen desc limit 100
$$;

-- Pictures of people: a private box. The app fetches one with the login of the person who looks; its address alone opens nothing.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values ('faces', 'faces', false, 400000, array['image/jpeg']);
create function private.may_see_face(path text) returns boolean language sql stable security definer set search_path = '' as $$
  select private.may_post() and private.let_in((select auth.uid())) and exists (select 1 from public.profiles p where p.icon = path and p.ready and not p.blocked and (p.seen_as <> 'private' or private.is_admin() or private.knows(p))) $$;
create function private.may_add_face() returns boolean language sql stable security definer set search_path = '' as $$
  select private.may_post() and (select count(*) from storage.objects o where o.bucket_id = 'faces' and (storage.foldername(o.name))[1] = (select auth.uid())::text) < 5 $$;
create policy "see a face" on storage.objects for select to authenticated using (bucket_id = 'faces' and ((storage.foldername(name))[1] = (select auth.uid())::text or private.may_see_face(name)));
create policy "add own face" on storage.objects for insert to authenticated with check (bucket_id = 'faces' and name ~ '^[0-9a-f-]{36}/face-[0-9a-z]{1,40}\.jpg$' and (storage.foldername(name))[1] = (select auth.uid())::text and private.may_add_face());
create policy "delete own face" on storage.objects for delete to authenticated using (bucket_id = 'faces' and (storage.foldername(name))[1] = (select auth.uid())::text);

revoke all on function private.card_fits(uuid), private.let_in(uuid), private.together(uuid), private.may_see_face(text), private.may_add_face() from public, anon, authenticated;
grant execute on function private.may_see_face(text), private.may_add_face() to authenticated;
revoke all on function public.dm_can(uuid[]) from public, anon; grant execute on function public.dm_can(uuid[]) to authenticated;
