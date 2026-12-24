-- Appliquer uniquement dans le nouveau projet DEMA.
create table public.dema_admins (user_id uuid primary key references auth.users(id) on delete cascade);
alter table public.dema_admins enable row level security;
revoke all on public.dema_admins from anon, authenticated;
grant select on public.dema_admins to authenticated;
create policy read_own_admin on public.dema_admins for select to authenticated using ((select auth.uid()) = user_id);
-- Attribution manuelle par un opérateur SQL autorisé uniquement.
