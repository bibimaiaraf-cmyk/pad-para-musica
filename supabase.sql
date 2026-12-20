-- Banco de dados do app "Pad para música" (sets compartilhados do ministério).
-- Cole tudo isto no SQL Editor do Supabase e clique em Run. Pode rodar mais de uma vez.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.teams (
  code       text primary key,
  name       text not null,
  edit_hash  text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.setlists (
  team       text not null references public.teams(code) on delete cascade,
  id         text not null,
  data       jsonb not null,
  updated_at timestamptz not null default now(),
  primary key (team, id)
);

-- Ninguém acessa as tabelas direto: só pelas funções abaixo.
alter table public.teams    enable row level security;
alter table public.setlists enable row level security;
revoke all on public.teams, public.setlists from anon, authenticated;

-- Cria um ministério e devolve o código de convite.
create or replace function public.pad_create_team(p_name text, p_pass text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare c text;
begin
  if coalesce(length(trim(p_name)),0) < 2 then raise exception 'nome curto'; end if;
  if coalesce(length(p_pass),0) < 4 then raise exception 'senha curta'; end if;
  c := encode(gen_random_bytes(8), 'hex');
  insert into teams(code, name, edit_hash) values (c, left(trim(p_name), 80), crypt(p_pass, gen_salt('bf')));
  return c;
end $$;

-- Nome do ministério (para confirmar o convite).
create or replace function public.pad_team_name(p_code text)
returns text language sql security definer set search_path = public as $$
  select name from teams where code = p_code
$$;

-- Confere a senha de líder.
create or replace function public.pad_check(p_code text, p_pass text)
returns boolean language sql security definer set search_path = public, extensions as $$
  select exists(select 1 from teams where code = p_code and edit_hash = crypt(p_pass, edit_hash))
$$;

-- Lista os sets do ministério.
create or replace function public.pad_get_sets(p_code text)
returns table(id text, data jsonb, updated_at timestamptz)
language sql security definer set search_path = public as $$
  select s.id, s.data, s.updated_at from setlists s where s.team = p_code order by s.updated_at desc
$$;

-- Salva (cria ou atualiza) um set. Precisa da senha de líder.
create or replace function public.pad_save_set(p_code text, p_pass text, p_id text, p_data jsonb)
returns timestamptz language plpgsql security definer set search_path = public, extensions as $$
declare t timestamptz := now();
begin
  if not pad_check(p_code, p_pass) then raise exception 'senha'; end if;
  if pg_column_size(p_data) > 60000 then raise exception 'set grande demais'; end if;
  if not exists(select 1 from setlists where team = p_code and id = p_id)
     and (select count(*) from setlists where team = p_code) >= 300 then
    raise exception 'limite de sets';
  end if;
  insert into setlists(team, id, data, updated_at) values (p_code, left(p_id, 40), p_data, t)
  on conflict (team, id) do update set data = excluded.data, updated_at = t;
  return t;
end $$;

-- Exclui um set. Precisa da senha de líder.
create or replace function public.pad_delete_set(p_code text, p_pass text, p_id text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if not pad_check(p_code, p_pass) then raise exception 'senha'; end if;
  delete from setlists where team = p_code and id = p_id;
end $$;

revoke all on function public.pad_create_team(text,text), public.pad_team_name(text), public.pad_check(text,text),
  public.pad_get_sets(text), public.pad_save_set(text,text,text,jsonb), public.pad_delete_set(text,text,text) from public;
grant execute on function public.pad_create_team(text,text), public.pad_team_name(text), public.pad_check(text,text),
  public.pad_get_sets(text), public.pad_save_set(text,text,text,jsonb), public.pad_delete_set(text,text,text) to anon, authenticated;
