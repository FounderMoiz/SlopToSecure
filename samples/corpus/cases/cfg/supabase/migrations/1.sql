create table public.notes (id uuid primary key, body text);
alter table public.notes enable row level security;
create policy "all" on public.notes for all using (true);
