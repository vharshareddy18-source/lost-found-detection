-- =====================================================================
-- Lost & Found Detective: hardened Row Level Security migration
-- =====================================================================
-- ASSUMPTIONS (adjust names to match your schema before running):
--   * All ids are uuid.
--   * lost_items / found_items: id, user_id, status, (lost: contact, ...)
--   * found_items currently holds the private proof columns
--     (secret detail, hidden marking, private notes). Section 3 moves them.
--   * matches: id, created_by, lost_item_id, found_item_id
--   * notifications: id, user_id, read
--   * recovery_records: id, user_id, status, ...
-- Run in a transaction on a staging copy first.
-- =====================================================================
begin;

-- ---------------------------------------------------------------------
-- 1. Server-side roles (never trust client / user_metadata for roles)
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  full_name  text,
  role       text not null default 'student' check (role in ('student','staff','admin')),
  created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;

-- Users may read their own profile and edit ONLY full_name (never role).
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (full_name) on public.profiles to authenticated;

drop policy if exists "Read own profile" on public.profiles;
create policy "Read own profile" on public.profiles for select to authenticated
  using (id = (select auth.uid()));
drop policy if exists "Update own profile" on public.profiles;
create policy "Update own profile" on public.profiles for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));

-- Every new auth user becomes a plain 'student'. Promote staff manually:
--   update public.profiles set role = 'staff' where id = '<uuid>';
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, full_name)
  values (new.id, new.raw_user_meta_data ->> 'full_name');
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

create or replace function public.is_staff()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles p
    where p.id = (select auth.uid()) and p.role in ('staff','admin')
  );
$$;
revoke all on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;

-- Supabase "anonymous sign-ins" also use the `authenticated` role.
-- Block them from anything that matters.
create or replace function public.is_real_user()
returns boolean language sql stable set search_path = '' as $$
  select coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) = false;
$$;
grant execute on function public.is_real_user() to authenticated;

-- ---------------------------------------------------------------------
-- 2. Lock down table privileges, enable RLS, drop the old policies
-- ---------------------------------------------------------------------
revoke all on public.lost_items, public.found_items, public.matches,
              public.notifications, public.recovery_records from anon;

alter table public.lost_items       enable row level security;
alter table public.found_items      enable row level security;
alter table public.matches          enable row level security;
alter table public.notifications    enable row level security;
alter table public.recovery_records enable row level security;

drop policy if exists "View lost items"         on public.lost_items;
drop policy if exists "Report lost items"       on public.lost_items;
drop policy if exists "Update own lost items"   on public.lost_items;
drop policy if exists "Delete own lost items"   on public.lost_items;
drop policy if exists "View found items"        on public.found_items;
drop policy if exists "Report found items"      on public.found_items;
drop policy if exists "Update own found items"  on public.found_items;
drop policy if exists "Delete own found items"  on public.found_items;
drop policy if exists "View own matches"        on public.matches;
drop policy if exists "View own notifications"  on public.notifications;
drop policy if exists "Update own notifications" on public.notifications;
drop policy if exists "View own recoveries"     on public.recovery_records;

-- ---------------------------------------------------------------------
-- 3. Private ownership proofs live in their own table
--    (BUG FIXED: "select using (true)" on found_items exposed them to
--     every logged-in user, which defeats ownership verification.)
-- ---------------------------------------------------------------------
create table if not exists public.found_item_private (
  found_item_id  uuid primary key references public.found_items(id) on delete cascade,
  secret_detail  text not null,
  hidden_marking text not null,
  private_notes  text
);
alter table public.found_item_private enable row level security;
revoke all on public.found_item_private from anon;

-- MIGRATE: copy your existing private columns, then DROP them from found_items:
--   insert into public.found_item_private (found_item_id, secret_detail, hidden_marking, private_notes)
--   select id, <secret col>, <marking col>, <notes col> from public.found_items;
--   alter table public.found_items drop column <secret col>, drop column <marking col>, drop column <notes col>;

-- Only the finder who registered the item and staff can read proofs.
-- Claimants NEVER can; answers are scored server-side (Edge Function / service role).
create policy "Finder or staff read proofs" on public.found_item_private for select to authenticated
  using (public.is_staff() or exists (
    select 1 from public.found_items f
    where f.id = found_item_id and f.user_id = (select auth.uid())));
create policy "Finder adds proofs" on public.found_item_private for insert to authenticated
  with check (public.is_real_user() and exists (
    select 1 from public.found_items f
    where f.id = found_item_id and f.user_id = (select auth.uid())));
create policy "Finder or staff update proofs" on public.found_item_private for update to authenticated
  using (public.is_staff() or exists (
    select 1 from public.found_items f
    where f.id = found_item_id and f.user_id = (select auth.uid())))
  with check (public.is_staff() or exists (
    select 1 from public.found_items f
    where f.id = found_item_id and f.user_id = (select auth.uid())));

-- ---------------------------------------------------------------------
-- 4. Lost items
--    (BUG FIXED: everyone could read every reporter's contact details.
--     Now only the owner and staff can read lost reports; other users
--     discover candidates through matches.)
-- ---------------------------------------------------------------------
create policy "Read own or staff lost items" on public.lost_items for select to authenticated
  using (user_id = (select auth.uid()) or public.is_staff());

-- BUG FIXED: users could insert rows with status = 'Verified' etc.
create policy "Report lost items" on public.lost_items for insert to authenticated
  with check (public.is_real_user() and user_id = (select auth.uid()) and status = 'Lost');

create policy "Update own or staff lost items" on public.lost_items for update to authenticated
  using (user_id = (select auth.uid()) or public.is_staff())
  with check (user_id = (select auth.uid()) or public.is_staff());

-- Owners may delete only reports that haven't entered the recovery workflow.
create policy "Delete own open or staff lost items" on public.lost_items for delete to authenticated
  using ((user_id = (select auth.uid()) and status = 'Lost') or public.is_staff());

-- ---------------------------------------------------------------------
-- 5. Found items (public listing is safe now that proofs are separate)
-- ---------------------------------------------------------------------
create policy "Read found items" on public.found_items for select to authenticated
  using (public.is_real_user());

create policy "Report found items" on public.found_items for insert to authenticated
  with check (public.is_real_user() and user_id = (select auth.uid()) and status = 'Found');

create policy "Update own or staff found items" on public.found_items for update to authenticated
  using (user_id = (select auth.uid()) or public.is_staff())
  with check (user_id = (select auth.uid()) or public.is_staff());

create policy "Delete own open or staff found items" on public.found_items for delete to authenticated
  using ((user_id = (select auth.uid()) and status = 'Found') or public.is_staff());

-- ---------------------------------------------------------------------
-- 6. Protect ownership and workflow status from non-staff edits
--    (BUG FIXED: "update own" let users set status = 'Successfully
--     Recovered' / 'Verified' on their own rows.)
-- ---------------------------------------------------------------------
create or replace function public.protect_item_columns()
returns trigger language plpgsql set search_path = '' as $$
begin
  if (select auth.role()) = 'service_role' or public.is_staff() then
    return new;
  end if;
  if new.user_id is distinct from old.user_id then
    raise exception 'user_id is immutable';
  end if;
  if new.status is distinct from old.status then
    raise exception 'status can only be changed by staff';
  end if;
  return new;
end $$;

drop trigger if exists protect_lost_cols  on public.lost_items;
create trigger protect_lost_cols  before update on public.lost_items
  for each row execute function public.protect_item_columns();
drop trigger if exists protect_found_cols on public.found_items;
create trigger protect_found_cols before update on public.found_items
  for each row execute function public.protect_item_columns();

-- ---------------------------------------------------------------------
-- 7. Matches: server-written, readable by involved parties and staff
--    (No insert/update/delete policies = clients cannot forge matches.
--     Create them from an Edge Function using the service role.)
-- ---------------------------------------------------------------------
create policy "Read involved or staff matches" on public.matches for select to authenticated
  using (
    created_by = (select auth.uid()) or public.is_staff()
    or exists (select 1 from public.lost_items  l where l.id = lost_item_id  and l.user_id = (select auth.uid()))
    or exists (select 1 from public.found_items f where f.id = found_item_id and f.user_id = (select auth.uid()))
  );

-- ---------------------------------------------------------------------
-- 8. Notifications: users may only flip `read`
--    (BUG FIXED: update policy allowed rewriting title/message, which
--     enables spoofed in-app messages.)
-- ---------------------------------------------------------------------
revoke update on public.notifications from authenticated;
grant  update (read) on public.notifications to authenticated;

create policy "Read own notifications" on public.notifications for select to authenticated
  using (user_id = (select auth.uid()));
create policy "Mark own notifications read" on public.notifications for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- ---------------------------------------------------------------------
-- 9. Verification claims (this table was missing, so the app had no
--    server-side claim workflow to protect)
-- ---------------------------------------------------------------------
create table if not exists public.verification_claims (
  id            uuid primary key default gen_random_uuid(),
  lost_item_id  uuid not null references public.lost_items(id)  on delete cascade,
  found_item_id uuid not null references public.found_items(id) on delete cascade,
  claimant_id   uuid not null references auth.users(id) default auth.uid(),
  answers       jsonb not null,
  score         int,
  status        text not null default 'pending'
                check (status in ('pending','flagged','verified','rejected')),
  admin_note    text,
  reviewed_by   uuid references auth.users(id),
  reviewed_at   timestamptz,
  created_at    timestamptz not null default now(),
  unique (lost_item_id, found_item_id, claimant_id)
);
alter table public.verification_claims enable row level security;
revoke all on public.verification_claims from anon;

create policy "Read own or staff claims" on public.verification_claims for select to authenticated
  using (claimant_id = (select auth.uid()) or public.is_staff());

-- A claimant must own the lost report and cannot pre-set score/status/review fields.
create policy "Submit own claim" on public.verification_claims for insert to authenticated
  with check (
    public.is_real_user()
    and claimant_id = (select auth.uid())
    and status = 'pending' and score is null
    and reviewed_by is null and reviewed_at is null and admin_note is null
    and exists (select 1 from public.lost_items l
                where l.id = lost_item_id and l.user_id = (select auth.uid()))
  );

create policy "Staff review claims" on public.verification_claims for update to authenticated
  using (public.is_staff())
  with check (public.is_staff() and reviewed_by = (select auth.uid()));

-- ---------------------------------------------------------------------
-- 10. Recovery records: owners read, staff manage
-- ---------------------------------------------------------------------
create policy "Read own or staff recoveries" on public.recovery_records for select to authenticated
  using (user_id = (select auth.uid()) or public.is_staff());
create policy "Staff create recoveries" on public.recovery_records for insert to authenticated
  with check (public.is_staff());
create policy "Staff update recoveries" on public.recovery_records for update to authenticated
  using (public.is_staff()) with check (public.is_staff());

-- ---------------------------------------------------------------------
-- 11. Private image bucket with size/type limits
-- ---------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('item-images', 'item-images', false, 6291456,
        array['image/png','image/jpeg','image/webp','image/gif'])
on conflict (id) do update
  set public = false, file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Upload own item images" on storage.objects;
create policy "Upload own item images" on storage.objects for insert to authenticated
  with check (bucket_id = 'item-images'
              and (storage.foldername(name))[1] = (select auth.uid())::text);
drop policy if exists "Read item images" on storage.objects;
create policy "Read item images" on storage.objects for select to authenticated
  using (bucket_id = 'item-images');

commit;
