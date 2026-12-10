alter table public.lost_items enable row level security;
alter table public.found_items enable row level security;
alter table public.matches enable row level security;
alter table public.notifications enable row level security;
alter table public.recovery_records enable row level security;

-- Lost items
create policy "View lost items"
on public.lost_items for select
to authenticated
using (true);

create policy "Report lost items"
on public.lost_items for insert
to authenticated
with check (auth.uid() = user_id);

create policy "Update own lost items"
on public.lost_items for update
to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

create policy "Delete own lost items"
on public.lost_items for delete
to authenticated
using (auth.uid() = user_id);

-- Found items
create policy "View found items"
on public.found_items for select
to authenticated
using (true);

create policy "Report found items"
on public.found_items for insert
to authenticated
with check (auth.uid() = user_id);

create policy "Update own found items"
on public.found_items for update
to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

create policy "Delete own found items"
on public.found_items for delete
to authenticated
using (auth.uid() = user_id);

-- Matches: read only your own records
create policy "View own matches"
on public.matches for select
to authenticated
using (auth.uid() = created_by);

-- Notifications
create policy "View own notifications"
on public.notifications for select
to authenticated
using (auth.uid() = user_id);

create policy "Update own notifications"
on public.notifications for update
to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);

-- Recovery records: read only your own records
create policy "View own recoveries"
on public.recovery_records for select
to authenticated
using (auth.uid() = user_id);

