create table profiles (id uuid primary key, user_id uuid, bio text);
create table payments (id uuid primary key, amount int);
alter table payments enable row level security;
create policy "all" on payments for select using (true);
