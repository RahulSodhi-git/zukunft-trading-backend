// Real PostgreSQL + HTTP + RSA + OTP, but simulated Binance/Coinalyze and email.
// Refuses non-local DBs; all fixtures live in a newly-created disposable schema.
import 'dotenv/config';
import pg from 'pg';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import assert from 'node:assert/strict';
const url=new URL(process.env.DATABASE_URL || 'postgres://localhost/missing');
if(!['localhost','127.0.0.1','[::1]'].includes(url.hostname))throw Error('Use a LOCAL PostgreSQL test database only');
const schema='zt_demo_test_'+Date.now();
const admin=new pg.Pool({connectionString:url.toString()});
await admin.query(`create schema ${schema}`);
url.searchParams.set('options',`-c search_path=${schema}`);
process.env.DATABASE_URL=url.toString();
process.env.JWT_SECRET=crypto.randomBytes(32).toString('hex');
process.env.WORKER_TOKEN='test-only-worker-token';
process.env.EMAIL_DELIVERY_MODE='console';
process.env.ACCOUNT_EMAIL_DELAY_MS='1';
process.env.HTTP_RATE_LIMIT='500';
delete process.env.SMS_WEBHOOK_URL;
const keys=crypto.generateKeyPairSync('rsa',{modulusLength:3072});
process.env.WORKER_PUBLIC_KEY_B64=Buffer.from(keys.publicKey.export({type:'spki',format:'pem'})).toString('base64');
const originalFetch=globalThis.fetch;
let providerCalls=0, pool,server;
globalThis.fetch=async (input,options)=>{
  const address=String(input);
  if(address.startsWith('http://127.0.0.1:'))return originalFetch(input,options);
  if(address.startsWith('https://api.coinalyze.net/')){providerCalls++;return {ok:true};}
  throw Error('External requests are blocked in integration tests');
};
try {
  ({pool}=await import('./db.js'));
  let sql=await fs.readFile(new URL('../sql/schema.sql',import.meta.url),'utf8');
  sql=sql.replace('create extension if not exists pgcrypto;','');
  await pool.query(sql);
  const {app,ensureRuntimeSchema}=await import('./server.js');
  await ensureRuntimeSchema();
  server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
  const base=`http://127.0.0.1:${server.address().port}`;
  const request=async(path,body,token,worker=false,legacy=false)=>{
    const response=await originalFetch(base+path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json',...(token?{Authorization:`Bearer ${token}`}:{ }),...(worker?{'X-Worker-Token':process.env.WORKER_TOKEN,...(!legacy?{'X-Worker-Protocol':'2'}:{})}:{})},body:body?JSON.stringify(body):undefined});
    return {status:response.status,body:await response.json()};
  };
  const password='DemoPassword123';
  const probe=crypto.randomUUID();
  await pool.query("insert into binance_verification_jobs(id,ciphertext,environment) values ($1,'test-probe','demo')",[probe]);
  assert.equal((await request('/worker/verification',null,null,true,true)).body.job,null,'Legacy verifier cannot receive Demo keys');
  assert.equal((await request('/worker/verification',null,null,true)).body.job.id,probe);
  await pool.query('delete from binance_verification_jobs where id=$1',[probe]);
  await request('/worker/verification',null,null,true);
  const users=[];
  for(const type of ['starter_demo','pro_live']){
    const signup=await request('/auth/signup',{accountType:type,firstName:'Integration',lastName:'Test',country:'Germany',email:'integration@example.test',password,...(type==='pro_live'?{dob:'2000-01-01',phoneCode:'+49',phone:'1700000009'}:{dob:null,phoneCode:null,phone:null})});
    assert.equal(signup.status,201,JSON.stringify(signup.body));
    const pending=signup.body.signupRequestId;
    await pool.query('update pending_signups set email_otp_hash=$2 where id=$1',[pending,await bcrypt.hash('123456',4)]);
    const created=await request('/auth/verify-signup',{signupRequestId:pending,emailOtp:'123456'});
    assert.equal(created.status,200,JSON.stringify(created.body));
    assert.equal((await request('/auth/verify-signup',{signupRequestId:pending,emailOtp:'123456'})).status,404,'OTP cannot be consumed twice');
    const login=await request('/auth/login',{accountType:type,identifier:'integration@example.test',password});
    assert.equal(login.status,200,JSON.stringify(login.body));
    await pool.query("update otp_codes set code_hash=$2 where user_id=$1 and target='login'",[login.body.userId,await bcrypt.hash('654321',4)]);
    const logged=await request('/auth/verify-login-otp',{userId:login.body.userId,loginOtp:'654321'});
    assert.equal(logged.status,200);
    const token=logged.body.token;
    const me=await request('/me',null,token);
    assert.equal(me.body.user.account_type,type);
    if(type==='starter_demo')assert.equal(Date.parse(me.body.user.demo_expires_at)-Date.parse(me.body.user.demo_started_at),7*86400000);
    assert.equal((await request('/payments/status',null,token)).body.paymentRequired,false);
    assert.equal((await request('/payments/checkout',{},token)).status,410);
    const connecting=request('/onboarding/binance',{binanceApiKey:'test-key-0123456789012345',binanceApiSecret:'test-secret-0123456789012345'},token);
    let job;
    for(let i=0;i<30&&!job;i++){
      await new Promise(r=>setTimeout(r,50));
      const response=await request('/worker/verification',null,null,true);job=response.body.job;
    }
    assert.ok(job,'Encrypted account-loading job created');
    const payload=JSON.parse(crypto.privateDecrypt({key:keys.privateKey,oaepHash:'sha256',padding:crypto.constants.RSA_PKCS1_OAEP_PADDING},Buffer.from(job.ciphertext,'base64')).toString());
    assert.equal(payload.environment,type==='starter_demo'?'demo':'live');
    await request(`/worker/verification/${job.id}`,{status:'verified',message:'Mock account loaded',account:{walletBalance:'1000',availableBalance:'1000',canTrade:true,unit:'USDT',loadedAt:new Date().toISOString()}},null,true);
    assert.equal((await connecting).status,200);
    assert.equal((await request('/onboarding/coinalyze',{coinalyzeApiKey:'coinalyze-test-key-1234567'},token)).status,200);
    const work=await request('/worker/accounts?workerId=integration-worker',null,null,true);
    assert.ok(work.body.accounts.some(row=>row.user_id===me.body.user.id),'Bot auto-provisioned BEFORE capital setup');
    const legacy=await request('/worker/accounts?workerId=integration-worker',null,null,true,true);
    assert.ok(legacy.body.accounts.every(row=>row.account_type==='pro_live'),'Legacy workers never receive Demo accounts');
    assert.equal((await request('/worker/accounts?workerId=other-worker',null,null,true)).body.accounts.length,0,'Other worker cannot claim same users');
    users.push({id:me.body.user.id,token,type});
  }
  const demo=users.find(u=>u.type==='starter_demo'),live=users.find(u=>u.type==='pro_live');
  await pool.query("update user_plans set demo_expires_at=now()-interval '1 second' where user_id=$1",[demo.id]);
  assert.equal((await request('/me',null,demo.token)).status,410,'Old JWT is blocked immediately at expiry');
  const {expireDemoAccounts}=await import('./account-lifecycle.js');
  const {transaction}=await import('./db.js');
  assert.equal(await expireDemoAccounts(transaction),1);
  assert.equal((await request('/me',null,demo.token)).status,401);
  for(const table of ['users','user_plans','otp_codes','client_profiles','client_bot_setups','client_bot_credentials','client_bot_snapshots']){
    const column=table==='users'?'id':'user_id';
    assert.equal((await pool.query(`select count(*)::int as count from ${table} where ${column}=$1`,[demo.id])).rows[0].count,0,table+' demo data deleted');
  }
  assert.equal((await request('/me',null,live.token)).status,200,'Live account preserved');
  assert.deepEqual((await request('/worker/cleanup?workerId=other-worker',null,null,true)).body.users,[]);
  assert.deepEqual((await request('/worker/cleanup?workerId=integration-worker',null,null,true)).body.users,[demo.id]);
  await request('/worker/cleanup',{users:[demo.id],workerId:'integration-worker'},null,true);
  assert.deepEqual((await request('/worker/cleanup?workerId=integration-worker',null,null,true)).body.users,[]);
  assert.equal(providerCalls,2);
  console.log('PASS: REAL local PostgreSQL/HTTP signup, OTP, Demo+Live no-payment access, RSA environment separation, automatic bot claim, ownership, 7-day expiration, cascade deletion, cleanup acknowledgement and Live preservation. Providers simulated; no orders or emails sent.');
} finally {
  globalThis.fetch=originalFetch;
  if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}
  if(pool)await pool.end();
  // Exact randomly-created test schema only. Never points at a user schema.
  if(!/^zt_demo_test_\d+$/.test(schema))throw Error('Unsafe test cleanup');
  await admin.query(`drop schema ${schema} cascade`);
  await admin.end();
}
