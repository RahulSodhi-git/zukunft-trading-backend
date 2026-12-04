export const DEMO_DAYS = 7;

export async function ensureLifecycleSchema(query) {
  await query('alter table otp_codes add column if not exists attempts integer not null default 0');
  await query('alter table pending_signups add column if not exists verify_attempts integer not null default 0');
  // Remove only the obsolete payment hold, never reactivate a suspended account.
  await query("update users set account_status='active',updated_at=now() where account_status='pending_payment' and email_verified=true");
  await query(`update user_plans p set status='active',updated_at=now() from users u
    where p.user_id=u.id and u.account_status='active' and p.status='pending_payment'`);
  await query(`create table if not exists demo_cleanup_jobs (
    user_id uuid primary key, worker_id text, created_at timestamptz not null default now()
  )`);
  await query('alter table demo_cleanup_jobs add column if not exists worker_id text');
  await query(`create index if not exists demo_expiry_idx on user_plans(demo_expires_at)
    where plan_code='starter_demo'`);
}

export async function accountAccess(query, userId, lock = false) {
  const result = await query(`select u.id,u.account_type,u.account_status,p.demo_expires_at,
    (u.account_type='starter_demo' and (p.demo_expires_at is null or p.demo_expires_at<=now())) as expired
    from users u left join user_plans p on p.user_id=u.id where u.id=$1
    ${lock ? 'for update of u' : ''}`, [userId]);
  const account = result.rows[0];
  if (!account) throw Object.assign(new Error('Account no longer exists. Please create an account.'), {status:401});
  if (account.expired) throw Object.assign(new Error('Your 7-day Demo has expired. Access is disabled and its data is scheduled for deletion.'), {status:410});
  if (account.account_status !== 'active') throw Object.assign(new Error('This account is not active.'), {status:403});
  return account;
}

export async function expireDemoAccounts(transaction) {
  return transaction(async client => {
    // Lock selected accounts before deleting: saving keys and expiration cannot race.
    const expired = await client.query(`select u.id,s.assigned_worker_id from users u join user_plans p on p.user_id=u.id
      left join client_bot_setups s on s.user_id=u.id
      where u.account_type='starter_demo' and p.demo_expires_at<=now() for update of u skip locked`);
    const ids = expired.rows.map(row => row.id);
    if (!ids.length) return 0;
    // Only anonymous UUIDs remain temporarily, until workers confirm local state removal.
    await client.query(`insert into demo_cleanup_jobs(user_id,worker_id)
      select user_id,assigned_worker_id from client_bot_setups where user_id=any($1::uuid[])
      on conflict do nothing`, [ids]);
    await client.query(`delete from pending_signups where account_type='starter_demo'
      and lower(email) in (select lower(email) from users where id=any($1::uuid[]))`, [ids]);
    await client.query("delete from users where id=any($1::uuid[]) and account_type='starter_demo'", [ids]);
    return ids.length;
  });
}

export function startDemoMaintenance(transaction) {
  let running = false;
  const sweep = async () => {
    if (running) return;
    running = true;
    try { await expireDemoAccounts(transaction); }
    catch { console.error('Demo cleanup failed; access checks still enforce expiration.'); }
    finally { running = false; }
  };
  void sweep();
  const timer = setInterval(sweep, 60000);
  timer.unref();
  return () => clearInterval(timer);
}
