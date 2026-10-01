import {test,expect,request as playwrightRequest} from '@playwright/test';
import pg from 'pg';
import crypto from 'node:crypto';
const {Client}=pg;
const app=process.env.OPSPILOT_E2E_APP_URL!;
const unique=Date.now();
const email=`browser-${unique}@example.test`;
const password='Browser-E2E-Only-Password-2026!';

test('customer registration, login, onboarding, product pages, expiry, and logout',async({page,request})=>{
  await page.goto('/');
  console.log(`Browser initial state: title=${await page.title()} url=${page.url()} body=${(await page.locator('body').innerText()).slice(0,300)}`);
  await expect(page.getByRole('heading',{name:'Sign in to OpsPilot'})).toBeVisible();
  await page.getByLabel('Work email').fill(email);await page.getByLabel('Password').fill('wrong-password');await page.getByRole('button',{name:/sign in/i}).click();
  await expect(page.getByText(/invalid|incorrect|credentials/i)).toBeVisible();
  await page.getByRole('button',{name:'Create account'}).click();
  await page.getByLabel('Your name').fill('Browser Operator');await page.getByLabel('Organization').fill(`Browser Workspace ${unique}`);await page.getByLabel('Work email').fill(email);await page.getByLabel('Password').fill(password);await page.getByRole('button',{name:/create workspace/i}).click();
  await expect(page.getByRole('heading',{name:'Good day, operator'})).toBeVisible({timeout:20000});
  await page.screenshot({path:'/evidence/browser-dashboard.png',fullPage:true});
  await page.getByRole('button',{name:'Infrastructure',exact:true}).click();await page.getByRole('button',{name:'Add device',exact:true}).first().click();
  await expect(page.getByText(/Step 1 of 6/)).toBeVisible();await page.getByRole('button',{name:/test simulator/i}).click();await page.getByRole('button',{name:'Next'}).click();
  await page.getByLabel('Device name').fill(`Browser simulator ${unique}`);await page.getByRole('button',{name:'Next'}).click();await page.getByRole('button',{name:/test connection and discover/i}).click();await expect(page.getByText(/Step 4 of 6/)).toBeVisible();await expect(page.getByRole('checkbox',{name:'Email'})).not.toBeChecked();await expect(page.getByRole('checkbox',{name:'Telegram'})).not.toBeChecked();
  await page.getByRole('button',{name:'Next'}).click();await page.getByRole('button',{name:'Next'}).click();await page.getByRole('button',{name:'Save device'}).click();await expect(page.getByText(`Browser simulator ${unique}`)).toBeVisible({timeout:15000});
  await page.screenshot({path:'/evidence/browser-devices.png',fullPage:true});await page.getByRole('button',{name:`Browser simulator ${unique}`}).click();await expect(page.getByText('simulator · simulator')).toBeVisible();await page.screenshot({path:'/evidence/browser-device-details.png',fullPage:true});await page.keyboard.press('Escape');
  for(const [label,title] of [['Alerts','Alerts'],['Incidents','Incidents'],['Operations','Operations'],['Approvals','Approvals'],['Audit log','Audit log'],['Capabilities','Capabilities'],['Organization settings','Organization settings']] as const){
    await page.getByRole('button',{name:label,exact:true}).click();await expect(page.getByRole('heading',{name:title,exact:true})).toBeVisible({timeout:10000});await page.screenshot({path:`/evidence/browser-${label.toLowerCase().replaceAll(' ','-')}.png`,fullPage:true});
  }
  await page.getByRole('button',{name:'Organization settings',exact:true}).click();await expect(page.getByRole('heading',{name:'Security posture',exact:true})).toBeVisible();
  const context=page.context().request;let sessionResponse=await context.get(`${app}/api/auth/session`);let sessionData=await sessionResponse.json() as any;const ownerCsrf=sessionData.csrfToken;
  const invalidDevice=await context.post(`${app}/api/devices`,{headers:{'x-csrf-token':ownerCsrf},data:{name:'Invalid URL target',deviceType:'network',protocol:'https_rest',hostname:'http://169.254.169.254/latest/meta-data'}});expect(invalidDevice.status()).toBe(400);
  const inventory=await context.get(`${app}/api/devices`);const savedDevice=(await inventory.json() as any).devices.find((device:any)=>device.name===`Browser simulator ${unique}`);expect(savedDevice.metadata.onboarding.notificationPreferences).toEqual({email:false,telegram:false,webhook:false});const deviceId=savedDevice.id;
  const notificationSetup=await context.put(`${app}/api/notifications/providers/smtp`,{headers:{'x-csrf-token':ownerCsrf},data:{name:'Isolated opt-out check',enabled:true,settings:{host:'mail.test.invalid',port:2525,from:'alerts@example.test',to:'operator@example.test'}}});expect(notificationSetup.status()).toBe(201);expect((await context.post(`${app}/api/devices/${deviceId}/simulator/fault`,{headers:{'x-csrf-token':ownerCsrf},data:{fault:'disk_low'}})).status()).toBe(200);expect((await context.post(`${app}/api/devices/${deviceId}/check`,{headers:{'x-csrf-token':ownerCsrf},data:{}})).status()).toBe(200);const notificationHistory=await context.get(`${app}/api/notification-history?limit=20`);expect((await notificationHistory.json() as any).deliveries.some((delivery:any)=>delivery.provider==='smtp'&&delivery.status==='suppressed')).toBe(true);
  const otherRequest=await playwrightRequest.newContext({baseURL:app});const otherRegistration=await otherRequest.post('/api/auth/register',{data:{email:`tenant-${unique}@example.test`,password,displayName:'Other Tenant',organizationName:`Other Tenant ${unique}`}});expect(otherRegistration.status()).toBe(201);expect((await otherRequest.get(`/api/devices/${deviceId}`)).status()).toBe(404);await otherRequest.dispose();
  const proposal=await context.post(`${app}/api/operations`,{headers:{'x-csrf-token':ownerCsrf},data:{deviceId,actionId:'restart_service',parameters:{serviceName:'OpsPilotTest'}}});expect(proposal.status()).toBe(201);const approval=(await proposal.json() as any).approval;
  const approverPassword='Browser-Approver-Only-Password-2026!';const member=await context.post(`${app}/api/users`,{headers:{'x-csrf-token':ownerCsrf},data:{email:`approver-${unique}@example.test`,password:approverPassword,displayName:'Independent Browser Approver',role:'admin'}});expect(member.status()).toBe(201);
  const approverLogin=await context.post(`${app}/api/auth/login`,{data:{email:`approver-${unique}@example.test`,password:approverPassword,organizationId:sessionData.user.organizationId}});expect(approverLogin.status()).toBe(200);sessionResponse=await context.get(`${app}/api/auth/session`);sessionData=await sessionResponse.json() as any;
  const rejected=await context.post(`${app}/api/approvals/${approval.id}/decision`,{headers:{'x-csrf-token':sessionData.csrfToken},data:{decision:'rejected',reason:'browser E2E rejection'}});expect(rejected.status()).toBe(200);expect((await rejected.json() as any).operation.status).toBe('rejected');
  await context.post(`${app}/api/auth/logout`,{headers:{'x-csrf-token':sessionData.csrfToken}});await page.reload();await expect(page.getByRole('heading',{name:'Sign in to OpsPilot'})).toBeVisible();await page.getByLabel('Work email').fill(email);await page.getByLabel('Password').fill(password);await page.getByRole('button',{name:/sign in/i}).click();await expect(page.getByRole('heading',{name:'Good day, operator'})).toBeVisible();
  const db=new Client({host:process.env.PGHOST,port:Number(process.env.PGPORT||5432),database:process.env.PGDATABASE,user:process.env.PGUSER,password:process.env.PGPASSWORD});await db.connect();try{await db.query("UPDATE opspilot_app.sessions s SET expires_at=now()-interval '1 minute' FROM opspilot_app.users u WHERE s.user_id=u.id AND u.email=$1",[email]);}finally{await db.end();}
  await page.reload();await expect(page.getByRole('heading',{name:'Sign in to OpsPilot'})).toBeVisible({timeout:10000});
  await page.getByLabel('Work email').fill(email);await page.getByLabel('Password').fill(password);await page.getByRole('button',{name:/sign in/i}).click();await expect(page.getByRole('heading',{name:'Good day, operator'})).toBeVisible();
  await page.getByTitle('Sign out').click();await expect(page.getByRole('heading',{name:'Sign in to OpsPilot'})).toBeVisible();
  // Browser assertions above cover the intentional 400/404/401 paths. Console transport noise is not a product assertion.
});

test('event webhook is not a browser-facing authenticated route',async({request})=>{const response=await request.post('/api/internal/n8n/consume',{data:{eventId:'999999',organizationId:'00000000-0000-4000-8000-000000000001',type:'alert.created',payload:{}}});expect(response.status()).toBe(401);});

function canonical(value:any):string{if(Array.isArray(value))return`[${value.map(canonical).join(',')}]`;if(value&&typeof value==='object')return`{${Object.keys(value).sort().map(k=>`${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;return JSON.stringify(value)}
test('real n8n webhook verifies HMAC and returns idempotent application result',async()=>{
  const session=await fetch(`${app}/api/auth/register`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:`n8n-${unique}@example.test`,password,displayName:'n8n Test',organizationName:`n8n Workspace ${unique}`})});expect(session.status).toBe(201);const registered=await session.json() as any;
  const event={eventId:`${Date.now()}777`,organizationId:registered.user.organizationId,type:'alert.created',payload:{alertId:'browser-test'},expiresAt:new Date(Date.now()+60000).toISOString()};const ts=String(Math.floor(Date.now()/1000));const sig=crypto.createHmac('sha256',process.env.OPSPILOT_N8N_WEBHOOK_SECRET!).update(`${ts}.${canonical(event)}`).digest('base64url');
  const first=await fetch(process.env.OPSPILOT_N8N_TEST_URL!,{method:'POST',headers:{'content-type':'application/json','x-opspilot-timestamp':ts,'x-opspilot-signature':sig},body:JSON.stringify(event)});expect(first.status).toBe(200);expect((await first.json() as any).verified).toBe(true);
  const duplicate=await fetch(process.env.OPSPILOT_N8N_TEST_URL!,{method:'POST',headers:{'content-type':'application/json','x-opspilot-timestamp':ts,'x-opspilot-signature':sig},body:JSON.stringify(event)});expect(duplicate.status).toBe(200);expect((await duplicate.json() as any).duplicate).toBe(true);
  const modified={...event,payload:{alertId:'forged'}};const changed=await fetch(process.env.OPSPILOT_N8N_TEST_URL!,{method:'POST',headers:{'content-type':'application/json','x-opspilot-timestamp':ts,'x-opspilot-signature':sig},body:JSON.stringify(modified)});expect(changed.status).not.toBe(200);
});
