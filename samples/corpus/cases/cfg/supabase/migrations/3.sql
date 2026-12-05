create table public.t (id int);
alter table public.t enable row level security;
grant all on public.t to anon;
