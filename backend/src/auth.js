'use strict';
const crypto = require('node:crypto');
const { hashPassword, verifyPassword, hmac, sha256, constantEqual, slugify } = require('./security');
const { requirePermission } = require('./permissions');

const COOKIE_NAME = 'opspilot_session';
const CSRF_COOKIE = 'opspilot_csrf';
const SESSION_SECONDS = 8 * 60 * 60;
function parseCookies(header = '') {
  const result = {};
  for (const part of header.split(';')) {
    const at = part.indexOf('='); if (at < 0) continue;
    try { result[part.slice(0, at).trim()] = decodeURIComponent(part.slice(at + 1).trim()); } catch {}
  }
  return result;
}
function cookieOptions(secure, maxAge = SESSION_SECONDS) { return `Path=/; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`; }
function issueCookie(res, token, csrf, secure) {
  res.append('Set-Cookie', `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; ${cookieOptions(secure)}`);
  res.append('Set-Cookie', `${CSRF_COOKIE}=${encodeURIComponent(csrf)}; ${cookieOptions(secure)}`);
}
function clearCookies(res, secure) {
  res.append('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; ${cookieOptions(secure, 0)}`);
  res.append('Set-Cookie', `${CSRF_COOKIE}=; ${cookieOptions(secure, 0)}`);
}
function signPayload(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${encoded}.${hmac(secret, encoded)}`;
}
function readPayload(token, secret) {
  const [encoded, signature, extra] = String(token || '').split('.');
  if (!encoded || !signature || extra || !constantEqual(signature, hmac(secret, encoded))) return null;
  try { return JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')); } catch { return null; }
}
function validEmail(value) { return typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value); }
function validPassword(value) { return typeof value === 'string' && value.length >= 12 && value.length <= 256; }
function validateName(value, min = 2, max = 160) { return typeof value === 'string' && value.trim().length >= min && value.trim().length <= max; }
function safeUser(row) { return { id: row.id, email: row.email, displayName: row.display_name, role: row.role, organizationId: row.org_id, organizationName: row.org_name }; }
function createAuth({ pool, sessionSecret, secureCookies, audit, tokenDelivery=async()=>{} }) {
  const TOKEN_TTL={email_verification:24*60*60,password_reset:30*60,invitation:72*60*60};
  const tokenHash=(purpose,token)=>sha256(`${purpose}.${token}`);
  const genericTokenError=(res)=>res.status(400).json({error:'Invalid or expired token.'});
  async function deliver(entry) { try { await tokenDelivery(entry);return{delivered:true}; } catch(error) { return{delivered:false,errorCode:String(error?.code||'ACCOUNT_EMAIL_DELIVERY_FAILED').replace(/[^A-Za-z0-9_.-]/g,'_').slice(0,80)}; } }
  async function issueToken({purpose,userId=null,orgId,email=null,role=null,createdBy=null,requestId=null}) {
    const token=crypto.randomBytes(32).toString('base64url');
    const expiresAt=new Date(Date.now()+TOKEN_TTL[purpose]*1000);
    await pool.query(`INSERT INTO opspilot_app.account_tokens(purpose,token_hash,user_id,org_id,email,role,created_by,expires_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,[purpose,tokenHash(purpose,token),userId,orgId,email?.toLowerCase()||null,role,createdBy,expiresAt]);
    await audit({orgId,actorId:createdBy||userId,action:`auth.${purpose}_issued`,resourceType:'account_token',outcome:'success',requestId,details:{purpose,expiresAt:expiresAt.toISOString(),role:role||undefined}});
    const delivery=await deliver({purpose,token,email:email?.toLowerCase()||null,organizationId:orgId,role,expiresAt:expiresAt.toISOString()});
    await audit({orgId,actorId:createdBy||userId,action:'auth.account_email_delivery',resourceType:'account_token',outcome:delivery.delivered?'success':'failed',requestId,details:{purpose,provider:'platform_smtp',errorCode:delivery.errorCode||null}});
    return expiresAt;
  }
  async function createSession(userId, orgId, res) {
    const membership = await pool.query(`SELECT u.id,u.email,u.display_name,m.role,o.id AS org_id,o.name AS org_name
      FROM opspilot_app.users u JOIN opspilot_app.organization_members m ON m.user_id=u.id
      JOIN opspilot_app.organizations o ON o.id=m.org_id WHERE u.id=$1 AND o.id=$2 AND u.status='active'`, [userId, orgId]);
    if (!membership.rowCount) { const e=new Error('Membership not found.');e.status=403;throw e; }
    const row = membership.rows[0];
    const sid = crypto.randomUUID();
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
    const token = signPayload({ sub: userId, org: orgId, sid, exp: expires }, sessionSecret);
    const csrf = crypto.randomBytes(32).toString('base64url');
    await pool.query('INSERT INTO opspilot_app.sessions(id,user_id,org_id,token_hash,csrf_hash,expires_at) VALUES($1,$2,$3,$4,$5,to_timestamp($6))', [sid,userId,orgId,sha256(token),sha256(csrf),expires]);
    issueCookie(res, token, csrf, secureCookies);
    await audit({ orgId, actorId: userId, action: 'auth.session_created', resourceType: 'session', resourceId: sid, outcome: 'success' });
    return { user: safeUser(row), csrfToken: csrf, expiresAt: new Date(expires * 1000).toISOString() };
  }

  async function register(req, res) {
    const { email, password, displayName, organizationName } = req.body || {};
    if (!validEmail(email) || !validPassword(password) || !validateName(displayName,2,120) || !validateName(organizationName,2,160)) return res.status(400).json({ error: 'Enter a valid email, a password of at least 12 characters, your name, and an organization name.' });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const orgId = crypto.randomUUID(); const userId = crypto.randomUUID();
      const slugBase = slugify(organizationName); const slug = `${slugBase}-${crypto.randomBytes(4).toString('hex')}`;
      const org = await client.query('INSERT INTO opspilot_app.organizations(id,name,slug) VALUES($1,$2,$3) RETURNING id', [orgId,organizationName.trim(),slug]);
      await client.query('INSERT INTO opspilot_app.users(id,email,display_name,password_hash) VALUES($1,$2,$3,$4)', [userId,email.toLowerCase(),displayName.trim(),hashPassword(password)]);
      await client.query("INSERT INTO opspilot_app.organization_members(org_id,user_id,role) VALUES($1,$2,'owner')", [orgId,userId]);
      await client.query('INSERT INTO opspilot_app.policies(org_id,name,risk_level,mode) VALUES($1,$2,$3,$4),($1,$5,$6,$7),($1,$8,$9,$10),($1,$11,$12,$13)', [orgId,'Automatic low-risk','low','automatic','Medium risk review','medium','policy_controlled','Human approval for high risk','high','approval_required','Never automatic','destructive','never_automatic']);
      await client.query(`INSERT INTO opspilot_app.alert_rules(org_id,name,metric,operator,threshold,severity) VALUES
        ($1,'Disk space low','disk_free_percent','lt',10,'warning'),($1,'Disk space critical','disk_free_percent','lt',5,'critical'),
        ($1,'CPU utilization high','cpu_percent','gt',90,'warning'),($1,'Memory utilization high','memory_percent','gt',90,'warning') ON CONFLICT(org_id,name) DO NOTHING`,[orgId]);
      await client.query('COMMIT');
      await issueToken({purpose:'email_verification',userId,orgId:org.rows[0].id,email,createdBy:userId,requestId:req.id});
      const session = await createSession(userId,org.rows[0].id,res);
      await audit({ orgId, actorId:userId, action:'organization.created', resourceType:'organization', resourceId:orgId, outcome:'success', requestId:req.id });
      return res.status(201).json(session);
    } catch (error) { await client.query('ROLLBACK').catch(()=>{}); if (error.code==='23505') return res.status(409).json({error:'An account with this email already exists.'}); throw error; }
    finally { client.release(); }
  }

  async function login(req, res) {
    const { email, password, organizationId } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string' || password.length > 256) return res.status(400).json({ error:'Invalid email or password.' });
    const result = await pool.query(`SELECT u.id,u.email,u.display_name,u.password_hash,u.status,m.org_id
      FROM opspilot_app.users u JOIN opspilot_app.organization_members m ON m.user_id=u.id
      WHERE u.email=$1 AND u.status='active' ORDER BY m.created_at`, [email.toLowerCase()]);
    const user = result.rows.find(row => !organizationId || row.org_id===organizationId);
    if (!user || !verifyPassword(password,user.password_hash)) { await audit({orgId:user?.org_id||null,actorId:user?.id||null,action:'auth.login',resourceType:'session',resourceId:null,outcome:'denied',requestId:req.id}); return res.status(401).json({error:'Invalid email or password.'}); }
    await pool.query('UPDATE opspilot_app.users SET last_login_at=now() WHERE id=$1',[user.id]);
    return res.json(await createSession(user.id,user.org_id,res));
  }

  async function requestVerification(req,res) {
    const email=req.auth.email;
    const existing=await pool.query('SELECT email_verified_at FROM opspilot_app.users WHERE id=$1',[req.auth.userId]);
    if (!existing.rows[0]?.email_verified_at) {
      await pool.query("UPDATE opspilot_app.account_tokens SET used_at=now() WHERE purpose='email_verification' AND user_id=$1 AND used_at IS NULL",[req.auth.userId]);
      await issueToken({purpose:'email_verification',userId:req.auth.userId,orgId:req.auth.orgId,email,createdBy:req.auth.userId,requestId:req.id});
    }
    return res.status(202).json({accepted:true});
  }
  async function confirmVerification(req,res) {
    const token=String(req.body?.token||''); if(!/^[A-Za-z0-9_-]{32,128}$/.test(token))return genericTokenError(res);
    const client=await pool.connect();try { await client.query('BEGIN');
      const result=await client.query(`SELECT id,user_id,org_id FROM opspilot_app.account_tokens WHERE purpose='email_verification' AND token_hash=$1 AND used_at IS NULL AND expires_at>now() FOR UPDATE`,[tokenHash('email_verification',token)]);
      if(!result.rowCount){await client.query('ROLLBACK');return genericTokenError(res);}
      const row=result.rows[0];await client.query('UPDATE opspilot_app.account_tokens SET used_at=now() WHERE id=$1',[row.id]);await client.query('UPDATE opspilot_app.users SET email_verified_at=COALESCE(email_verified_at,now()) WHERE id=$1',[row.user_id]);await client.query('COMMIT');
      await audit({orgId:row.org_id,actorId:row.user_id,action:'auth.email_verified',resourceType:'user',resourceId:row.user_id,outcome:'success',requestId:req.id});return res.json({verified:true});
    } catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;} finally{client.release();}
  }
  async function requestPasswordReset(req,res) {
    const email=String(req.body?.email||'').toLowerCase();
    if(validEmail(email)) { const result=await pool.query("SELECT u.id,m.org_id FROM opspilot_app.users u JOIN opspilot_app.organization_members m ON m.user_id=u.id WHERE u.email=$1 AND u.status='active' ORDER BY m.created_at LIMIT 1",[email]);
      if(result.rowCount){const user=result.rows[0];await pool.query("UPDATE opspilot_app.account_tokens SET used_at=now() WHERE purpose='password_reset' AND user_id=$1 AND used_at IS NULL",[user.id]);await issueToken({purpose:'password_reset',userId:user.id,orgId:user.org_id,email,requestId:req.id});}
    }
    return res.status(202).json({accepted:true});
  }
  async function confirmPasswordReset(req,res) {
    const token=String(req.body?.token||''),password=req.body?.password;if(!/^[A-Za-z0-9_-]{32,128}$/.test(token)||!validPassword(password))return genericTokenError(res);
    const client=await pool.connect();try {await client.query('BEGIN');const result=await client.query(`SELECT id,user_id,org_id FROM opspilot_app.account_tokens WHERE purpose='password_reset' AND token_hash=$1 AND used_at IS NULL AND expires_at>now() FOR UPDATE`,[tokenHash('password_reset',token)]);if(!result.rowCount){await client.query('ROLLBACK');return genericTokenError(res);}const row=result.rows[0];
      await client.query('UPDATE opspilot_app.account_tokens SET used_at=now() WHERE id=$1',[row.id]);await client.query('UPDATE opspilot_app.users SET password_hash=$2 WHERE id=$1',[row.user_id,hashPassword(password)]);await client.query('UPDATE opspilot_app.sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',[row.user_id]);await client.query('COMMIT');
      await audit({orgId:row.org_id,actorId:row.user_id,action:'auth.password_reset',resourceType:'user',resourceId:row.user_id,outcome:'success',requestId:req.id});return res.json({reset:true});
    }catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;}finally{client.release();}
  }
  async function createInvitation(req,res) {
    requirePermission(req,'users:manage');const {email,role='operator'}=req.body||{};if(!validEmail(email)||!['admin','operator','viewer'].includes(role))return res.status(400).json({error:'Provide a valid email and permitted role.'});if(req.auth.role==='admin'&&role==='admin')return res.status(403).json({error:'Only an owner can invite an administrator.'});
    const member=await pool.query('SELECT 1 FROM opspilot_app.organization_members m JOIN opspilot_app.users u ON u.id=m.user_id WHERE m.org_id=$1 AND u.email=$2',[req.auth.orgId,email.toLowerCase()]);if(member.rowCount)return res.status(409).json({error:'A member with this email already exists.'});
    await pool.query("UPDATE opspilot_app.account_tokens SET used_at=now() WHERE purpose='invitation' AND org_id=$1 AND email=$2 AND used_at IS NULL",[req.auth.orgId,email.toLowerCase()]);const expiresAt=await issueToken({purpose:'invitation',orgId:req.auth.orgId,email,role,createdBy:req.auth.userId,requestId:req.id});
    return res.status(202).json({accepted:true,expiresAt:expiresAt.toISOString()});
  }
  async function acceptInvitation(req,res) {
    const {token,password,displayName}=req.body||{};if(!/^[A-Za-z0-9_-]{32,128}$/.test(String(token||''))||!validPassword(password)||!validateName(displayName,2,120))return genericTokenError(res);
    const client=await pool.connect();try {await client.query('BEGIN');const result=await client.query(`SELECT id,org_id,email,role FROM opspilot_app.account_tokens WHERE purpose='invitation' AND token_hash=$1 AND used_at IS NULL AND expires_at>now() FOR UPDATE`,[tokenHash('invitation',token)]);if(!result.rowCount){await client.query('ROLLBACK');return genericTokenError(res);}const invitation=result.rows[0];const userId=crypto.randomUUID();
      try {await client.query('INSERT INTO opspilot_app.users(id,email,display_name,password_hash,email_verified_at) VALUES($1,$2,$3,$4,now())',[userId,invitation.email,displayName.trim(),hashPassword(password)]);await client.query('INSERT INTO opspilot_app.organization_members(org_id,user_id,role) VALUES($1,$2,$3)',[invitation.org_id,userId,invitation.role]);}catch(e){if(e.code==='23505'){await client.query('ROLLBACK');return genericTokenError(res);}throw e;}
      await client.query('UPDATE opspilot_app.account_tokens SET used_at=now() WHERE id=$1',[invitation.id]);await client.query('COMMIT');await audit({orgId:invitation.org_id,actorId:userId,action:'organization.invitation_accepted',resourceType:'user',resourceId:userId,outcome:'success',requestId:req.id,details:{role:invitation.role}});return res.status(201).json(await createSession(userId,invitation.org_id,res));
    }catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;}finally{client.release();}
  }

  async function authenticate(req,res,next) {
    const cookies=parseCookies(req.headers.cookie); const payload=readPayload(cookies[COOKIE_NAME],sessionSecret);
    if (!payload || payload.exp <= Math.floor(Date.now()/1000)) return res.status(401).json({error:'Sign in to continue.'});
    try {
      const result=await pool.query(`SELECT s.id,s.user_id,s.org_id,s.csrf_hash,s.expires_at,u.email,u.display_name,m.role,o.name AS org_name
        FROM opspilot_app.sessions s JOIN opspilot_app.users u ON u.id=s.user_id
        JOIN opspilot_app.organization_members m ON m.org_id=s.org_id AND m.user_id=s.user_id
        JOIN opspilot_app.organizations o ON o.id=s.org_id
        WHERE s.id=$1 AND s.user_id=$2 AND s.org_id=$3 AND s.token_hash=$4 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.status='active'`, [payload.sid,payload.sub,payload.org,sha256(cookies[COOKIE_NAME])]);
      if (!result.rowCount) return res.status(401).json({error:'Session expired. Sign in again.'});
      const row=result.rows[0]; req.auth={userId:row.user_id,orgId:row.org_id,role:row.role,email:row.email,displayName:row.display_name,orgName:row.org_name,sessionId:row.id,csrfHash:row.csrf_hash};
      return next();
    } catch(nextError){return next(nextError);}
  }
  async function optionalAuthenticate(req,res,next) {
    const cookies=parseCookies(req.headers.cookie);
    if(!cookies[COOKIE_NAME]){req.auth=null;return next();}
    return authenticate(req,res,next);
  }
  function csrf(req,res,next) {
    const path=req.originalUrl.split('?')[0];
    if (['GET','HEAD','OPTIONS'].includes(req.method) || path==='/api/auth/login' || path==='/api/auth/register') return next();
    const cookies=parseCookies(req.headers.cookie); const token=req.get('x-csrf-token');
    if (!req.auth || !token || !constantEqual(token,cookies[CSRF_COOKIE]) || !constantEqual(sha256(token),req.auth.csrfHash)) return res.status(403).json({error:'CSRF validation failed.'});
    return next();
  }
  async function logout(req,res) {
    await pool.query('UPDATE opspilot_app.sessions SET revoked_at=now() WHERE id=$1',[req.auth.sessionId]);
    clearCookies(res,secureCookies);
    await audit({orgId:req.auth.orgId,actorId:req.auth.userId,action:'auth.logout',resourceType:'session',resourceId:req.auth.sessionId,outcome:'success'});
    return res.status(204).end();
  }
  return { register,login,requestVerification,confirmVerification,requestPasswordReset,confirmPasswordReset,createInvitation,acceptInvitation,issueToken,authenticate,optionalAuthenticate,csrf,logout,createSession,sessionSeconds:SESSION_SECONDS };
}

module.exports={createAuth,parseCookies,clearCookies,COOKIE_NAME,CSRF_COOKIE,validEmail,validPassword,validateName,safeUser};
