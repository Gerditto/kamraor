-- Kamraőr: profil és admin funkciók (futtasd le egyszer, a supabase-setup.sql után)
alter table public.kamraor_accounts add column if not exists is_admin boolean not null default false;
update public.kamraor_accounts set is_admin = true where username = 'gerda';

-- belső segédfüggvény: a munkamenet felhasználója (kívülről nem hívható)
create or replace function public.kamraor_session_user(p_token text)
returns text language plpgsql stable security definer set search_path = public, extensions as $$
declare u text;
begin
  select s.username into u from kamraor_sessions s where s.token_hash = encode(digest(coalesce(p_token,''),'sha256'),'hex');
  if u is null then raise exception 'invalid session'; end if;
  return u;
end $$;
revoke all on function public.kamraor_session_user(text) from public, anon, authenticated;

create or replace function public.kamraor_require_admin(p_token text)
returns text language plpgsql stable security definer set search_path = public, extensions as $$
declare u text := kamraor_session_user(p_token);
begin
  if not exists (select 1 from kamraor_accounts where username = u and is_admin) then raise exception 'not admin'; end if;
  return u;
end $$;
revoke all on function public.kamraor_require_admin(text) from public, anon, authenticated;

-- a regisztrációnál a „gerda” felhasználónév automatikusan admin lesz
create or replace function public.kamraor_register(p_user text, p_pass text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(p_user)); t text;
begin
  if u !~ '^[a-z0-9._-]{3,40}$' then raise exception 'invalid username'; end if;
  if length(coalesce(p_pass,'')) < 6 then raise exception 'short password'; end if;
  if exists (select 1 from kamraor_accounts where username = u) then raise exception 'username taken'; end if;
  insert into kamraor_accounts (username, pass_hash, is_admin) values (u, crypt(p_pass, gen_salt('bf')), u = 'gerda');
  t := encode(gen_random_bytes(32), 'hex');
  insert into kamraor_sessions (token_hash, username) values (encode(digest(t,'sha256'),'hex'), u);
  return t;
end $$;

create or replace function public.kamraor_me(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, extensions as $$
declare u text := kamraor_session_user(p_token); r jsonb;
begin
  select jsonb_build_object('username', username, 'is_admin', is_admin, 'created_at', created_at) into r from kamraor_accounts where username = u;
  return r;
end $$;

create or replace function public.kamraor_change_password(p_token text, p_old text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare u text := kamraor_session_user(p_token); h text;
begin
  select pass_hash into h from kamraor_accounts where username = u;
  if crypt(coalesce(p_old,''), h) <> h then perform pg_sleep(0.7); raise exception 'wrong password'; end if;
  if length(coalesce(p_new,'')) < 6 then raise exception 'short password'; end if;
  update kamraor_accounts set pass_hash = crypt(p_new, gen_salt('bf')) where username = u;
  -- a többi eszközön ki kell lépni
  delete from kamraor_sessions where username = u and token_hash <> encode(digest(p_token,'sha256'),'hex');
end $$;

create or replace function public.kamraor_admin_users(p_token text)
returns jsonb language plpgsql stable security definer set search_path = public, extensions as $$
begin
  perform kamraor_require_admin(p_token);
  return coalesce((select jsonb_agg(jsonb_build_object(
      'username', a.username, 'is_admin', a.is_admin, 'created_at', a.created_at, 'updated_at', a.updated_at,
      'types', coalesce((select count(*) from jsonb_object_keys(coalesce(a.data->'types','{}'::jsonb))), 0),
      'batches', coalesce((select count(*) from jsonb_object_keys(coalesce(a.data->'batches','{}'::jsonb))), 0),
      'sessions', (select count(*) from kamraor_sessions s where s.username = a.username))
    order by a.username) from kamraor_accounts a), '[]'::jsonb);
end $$;

create or replace function public.kamraor_admin_set_password(p_token text, p_user text, p_new text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  perform kamraor_require_admin(p_token);
  if length(coalesce(p_new,'')) < 6 then raise exception 'short password'; end if;
  update kamraor_accounts set pass_hash = crypt(p_new, gen_salt('bf')) where username = lower(p_user);
  if not found then raise exception 'no such user'; end if;
  delete from kamraor_sessions where username = lower(p_user) and token_hash <> encode(digest(p_token,'sha256'),'hex');
end $$;

create or replace function public.kamraor_admin_set_admin(p_token text, p_user text, p_admin boolean)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare me text := kamraor_require_admin(p_token);
begin
  if lower(p_user) = me then raise exception 'cannot change self'; end if;
  update kamraor_accounts set is_admin = p_admin where username = lower(p_user);
end $$;

create or replace function public.kamraor_admin_delete_user(p_token text, p_user text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare me text := kamraor_require_admin(p_token);
begin
  if lower(p_user) = me then raise exception 'cannot change self'; end if;
  delete from kamraor_accounts where username = lower(p_user);
end $$;

revoke all on function public.kamraor_me(text), public.kamraor_change_password(text,text,text), public.kamraor_admin_users(text),
  public.kamraor_admin_set_password(text,text,text), public.kamraor_admin_set_admin(text,text,boolean), public.kamraor_admin_delete_user(text,text) from public;
grant execute on function public.kamraor_me(text), public.kamraor_change_password(text,text,text), public.kamraor_admin_users(text),
  public.kamraor_admin_set_password(text,text,text), public.kamraor_admin_set_admin(text,text,boolean), public.kamraor_admin_delete_user(text,text) to anon, authenticated;
