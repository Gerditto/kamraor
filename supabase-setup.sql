-- Kamraőr: egyszerű felhasználónév + jelszó fiókok (futtasd le egyszer az ajandoki projekt SQL Editorában)
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.kamraor_accounts (
  username   text primary key check (username ~ '^[a-z0-9._-]{3,40}$'),
  pass_hash  text not null,
  data       jsonb,
  updated_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);
create table if not exists public.kamraor_sessions (
  token_hash text primary key,
  username   text not null references public.kamraor_accounts(username) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.kamraor_accounts enable row level security;
alter table public.kamraor_sessions enable row level security;
revoke all on public.kamraor_accounts, public.kamraor_sessions from anon, authenticated;

create or replace function public.kamraor_register(p_user text, p_pass text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(p_user)); t text;
begin
  if u !~ '^[a-z0-9._-]{3,40}$' then raise exception 'invalid username'; end if;
  if length(coalesce(p_pass, '')) < 6 then raise exception 'short password'; end if;
  if exists (select 1 from kamraor_accounts where username = u) then raise exception 'username taken'; end if;
  insert into kamraor_accounts (username, pass_hash) values (u, crypt(p_pass, gen_salt('bf')));
  t := encode(gen_random_bytes(32), 'hex');
  insert into kamraor_sessions (token_hash, username) values (encode(digest(t, 'sha256'), 'hex'), u);
  return t;
end $$;

create or replace function public.kamraor_login(p_user text, p_pass text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(p_user)); h text; t text;
begin
  select pass_hash into h from kamraor_accounts where username = u;
  if h is null or crypt(coalesce(p_pass, ''), h) <> h then
    perform pg_sleep(0.7);
    raise exception 'invalid login';
  end if;
  t := encode(gen_random_bytes(32), 'hex');
  insert into kamraor_sessions (token_hash, username) values (encode(digest(t, 'sha256'), 'hex'), u);
  return t;
end $$;

create or replace function public.kamraor_load(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, extensions as $$
declare u text; d jsonb;
begin
  select s.username into u from kamraor_sessions s where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if u is null then raise exception 'invalid session'; end if;
  select data into d from kamraor_accounts where username = u;
  return d;
end $$;

create or replace function public.kamraor_save(p_token text, p_data jsonb)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare u text;
begin
  select s.username into u from kamraor_sessions s where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if u is null then raise exception 'invalid session'; end if;
  if pg_column_size(p_data) > 5000000 then raise exception 'payload too large'; end if;
  update kamraor_accounts set data = p_data, updated_at = now() where username = u;
end $$;

create or replace function public.kamraor_logout(p_token text)
returns void language sql security definer set search_path = public, extensions as $$
  delete from kamraor_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

revoke all on function public.kamraor_register(text, text), public.kamraor_login(text, text), public.kamraor_load(text), public.kamraor_save(text, jsonb), public.kamraor_logout(text) from public;
grant execute on function public.kamraor_register(text, text), public.kamraor_login(text, text), public.kamraor_load(text), public.kamraor_save(text, jsonb), public.kamraor_logout(text) to anon, authenticated;

-- a korábbi próbálkozások eltávolítása (ha léteznek)
drop function if exists public.kamraor_get(text);
drop function if exists public.kamraor_put(text, jsonb);
drop table if exists public.kamraor_sync;
drop table if exists public.kamraor_data;
