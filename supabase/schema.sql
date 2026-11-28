-- 方塊塔防 Voxel Defense — account system database
-- How to use: Supabase dashboard → SQL Editor → New query → paste this whole file → Run.
-- Safe to run again later (it drops and recreates its own policies / function / view).
--
-- Security model (why the public key in the game is OK):
--   * Everyone may READ nicknames and results (that is the leaderboard).
--   * A signed-in player may create / rename ONLY their own profile.
--   * Nobody may write results directly. The only way in is submit_result(), which
--     uses the caller's own login (auth.uid()), checks the numbers, and only ever
--     keeps the better result (more stars, faster time).

-- ---------- tables ----------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  nickname   text not null check (char_length(btrim(nickname)) between 1 and 16),
  updated_at timestamptz not null default now()
);

create table if not exists public.progress (
  user_id    uuid not null references auth.users(id) on delete cascade,
  stage      text not null check (stage in ('1-1', '1-2')),
  difficulty text not null check (difficulty in ('easy', 'normal', 'hard')),
  stars      smallint not null check (stars between 0 and 3),
  best_time  real check (best_time is null or best_time between 60 and 36000),  -- seconds
  updated_at timestamptz not null default now(),
  primary key (user_id, stage, difficulty)
);

-- nicknames must be unique (upper / lower case and spaces around them don't count as different)
create unique index if not exists profiles_nickname_unique on public.profiles (lower(btrim(nickname)));

-- ---------- Row Level Security ----------
alter table public.profiles enable row level security;
alter table public.progress enable row level security;

drop policy if exists "profiles are public"   on public.profiles;
drop policy if exists "insert own profile"    on public.profiles;
drop policy if exists "update own profile"    on public.profiles;
drop policy if exists "progress is public"    on public.progress;

create policy "profiles are public" on public.profiles
  for select using (true);
create policy "insert own profile" on public.profiles
  for insert to authenticated with check (id = auth.uid());
create policy "update own profile" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

create policy "progress is public" on public.progress
  for select using (true);
-- (no insert / update / delete policies on progress: direct writes are refused)

-- ---------- the only way to save a result ----------
create or replace function public.submit_result(p_stage text, p_difficulty text, p_stars integer, p_time real)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'not signed in';
  end if;
  if p_stage not in ('1-1', '1-2') or p_difficulty not in ('easy', 'normal', 'hard') then
    raise exception 'unknown stage or difficulty';
  end if;
  if p_stars is null or p_stars < 1 or p_stars > 3 then
    raise exception 'stars must be 1-3';
  end if;
  -- 20 waves can't be cleared in under a minute, even at 3x speed
  if p_time is not null and (p_time < 60 or p_time > 36000) then
    raise exception 'impossible time';
  end if;

  insert into public.progress (user_id, stage, difficulty, stars, best_time)
  values (auth.uid(), p_stage, p_difficulty, p_stars, p_time)
  on conflict (user_id, stage, difficulty) do update set
    stars      = greatest(progress.stars, excluded.stars),
    best_time  = case
                   when progress.best_time is null then excluded.best_time
                   when excluded.best_time is null then progress.best_time
                   else least(progress.best_time, excluded.best_time)
                 end,
    updated_at = now();
end;
$$;

revoke all on function public.submit_result(text, text, integer, real) from public, anon;
grant execute on function public.submit_result(text, text, integer, real) to authenticated;

-- ---------- leaderboard (results + nicknames) ----------
create or replace view public.leaderboard with (security_invoker = true) as
  select p.stage, p.difficulty, p.stars, p.best_time, p.updated_at, p.user_id, pr.nickname
  from public.progress p
  join public.profiles pr on pr.id = p.user_id;

grant select on public.leaderboard to anon, authenticated;
grant select on public.profiles, public.progress to anon, authenticated;
grant insert, update on public.profiles to authenticated;

-- ---------- page-open counter (shown on the main menu) ----------
create table if not exists public.site_stats (
  id     int primary key check (id = 1),
  visits bigint not null default 0
);
insert into public.site_stats (id, visits) values (1, 0) on conflict (id) do nothing;
alter table public.site_stats enable row level security;
drop policy if exists "stats are public" on public.site_stats;
create policy "stats are public" on public.site_stats for select using (true);
grant select on public.site_stats to anon, authenticated;

-- the game calls this once per browser tab; it adds 1 and returns the new total
create or replace function public.count_visit()
returns bigint
language sql
security definer
set search_path = public
as $$
  update public.site_stats set visits = visits + 1 where id = 1 returning visits;
$$;
revoke all on function public.count_visit() from public;
grant execute on function public.count_visit() to anon, authenticated;
