-- ZedPlay Store database setup
-- Run this entire file in Supabase Dashboard > SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'developer' check (role in ('developer','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.games (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  title text not null check (char_length(title) between 2 and 70),
  category text not null check (category in ('Action','Adventure','Racing','Sports','Simulation','Casual','Other')),
  version text not null check (char_length(version) between 1 and 20),
  size_label text not null default '' check (char_length(size_label) <= 20),
  description text not null check (char_length(description) between 5 and 1200),
  apk_path text not null,
  cover_path text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create index if not exists games_status_created_idx on public.games(status, created_at desc);
create index if not exists games_owner_idx on public.games(owner_id);

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id,email,role) values(new.id,new.email,'developer')
  on conflict (id) do update set email=excluded.email;
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public
as $$
  select exists(select 1 from public.profiles where id=auth.uid() and role='admin');
$$;

alter table public.profiles enable row level security;
alter table public.games enable row level security;

drop policy if exists "profiles read self or admin" on public.profiles;
create policy "profiles read self or admin" on public.profiles for select to authenticated
using (id=auth.uid() or public.is_admin());

drop policy if exists "public reads approved games" on public.games;
create policy "public reads approved games" on public.games for select to anon, authenticated
using (status='approved' or owner_id=auth.uid() or public.is_admin());

drop policy if exists "developers submit own games" on public.games;
create policy "developers submit own games" on public.games for insert to authenticated
with check (owner_id=auth.uid() and status='pending');

drop policy if exists "admins moderate games" on public.games;
create policy "admins moderate games" on public.games for update to authenticated
using (public.is_admin()) with check (public.is_admin());

-- Storage buckets: private APKs and public cover images.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values
 ('game-apks','game-apks',false,52428800,array['application/vnd.android.package-archive','application/octet-stream']),
 ('game-covers','game-covers',true,5242880,array['image/png','image/jpeg','image/webp'])
on conflict (id) do update set public=excluded.public,file_size_limit=excluded.file_size_limit,allowed_mime_types=excluded.allowed_mime_types;

drop policy if exists "developers upload own apks" on storage.objects;
create policy "developers upload own apks" on storage.objects for insert to authenticated
with check (bucket_id='game-apks' and (storage.foldername(name))[1]=auth.uid()::text);

drop policy if exists "developers read own apks" on storage.objects;
create policy "developers read own apks" on storage.objects for select to authenticated
using (bucket_id='game-apks' and ((storage.foldername(name))[1]=auth.uid()::text or public.is_admin()));

-- Anyone may create a signed download URL only for an APK belonging to an approved game.
drop policy if exists "public signed downloads for approved games" on storage.objects;
create policy "public signed downloads for approved games" on storage.objects for select to anon, authenticated
using (
  bucket_id='game-apks'
  and exists (
    select 1 from public.games g
    where g.apk_path = name and g.status = 'approved'
  )
);

drop policy if exists "admins delete apks" on storage.objects;
create policy "admins delete apks" on storage.objects for delete to authenticated
using (bucket_id='game-apks' and public.is_admin());

drop policy if exists "developers upload own covers" on storage.objects;
create policy "developers upload own covers" on storage.objects for insert to authenticated
with check (bucket_id='game-covers' and (storage.foldername(name))[1]=auth.uid()::text);

drop policy if exists "public reads covers" on storage.objects;
create policy "public reads covers" on storage.objects for select to anon, authenticated
using (bucket_id='game-covers');

drop policy if exists "owners and admins delete covers" on storage.objects;
create policy "owners and admins delete covers" on storage.objects for delete to authenticated
using (bucket_id='game-covers' and ((storage.foldername(name))[1]=auth.uid()::text or public.is_admin()));

-- IMPORTANT: after your first account is created, promote it to admin using:
-- update public.profiles set role='admin' where email='YOUR-LOGIN-EMAIL';
-- Run that statement manually in the SQL Editor. Never expose a service-role key in the app.
