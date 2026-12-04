create table public.profiles (
  id uuid primary key,
  email text,
  role text default 'user'
);
alter table public.profiles enable row level security;
create policy "profiles are editable" on public.profiles for update using (true);

create table public.orders (
  id uuid primary key,
  user_id uuid,
  total numeric
);
