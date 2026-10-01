'use strict';
const fs=require('node:fs');
const {Pool}=require('pg');
const {loadConfig}=require('./config');
const {createApp}=require('./app');
const {WorkflowOutbox}=require('./audit');

async function start(){
  const config=loadConfig();
  const pool=new Pool(config.pool);
  pool.on('error',error=>console.error(JSON.stringify({event:'database.pool_error',code:error.code||'DB_ERROR'})));
  await pool.query('SELECT 1');
  const schema=fs.readFileSync(config.schemaPath,'utf8');
  await pool.query(schema);
  const app=createApp({pool,config});
  const server=app.listen(config.port,config.host,()=>console.log(JSON.stringify({event:'server.ready',port:config.port,environment:config.nodeEnv})));
  const outbox=new WorkflowOutbox({pool,url:config.n8nWebhookUrl,secret:config.n8nWebhookSecret,production:config.production});
  const stopOutbox=outbox.start();
  let running=false;
  const tick=async()=>{if(running)return;running=true;try{
    const {rows}=await pool.query("SELECT org_id,id FROM opspilot_app.devices WHERE status<>'disabled' AND capabilities #>> '{health,supported}'='true' ORDER BY org_id,id");
    for(const device of rows){try{await app.locals.services.devices.collect(device.org_id,null,device.id,{trigger:'scheduled'});}catch(error){console.error(JSON.stringify({event:'monitor.collect_failed',deviceId:device.id,code:error.code||error.name||'COLLECTION_FAILED'}));}}
  }catch(error){console.error(JSON.stringify({event:'monitor.scheduler_failed',code:error.code||error.name||'SCHEDULER_FAILED'}));}finally{running=false;}};
  const timer=setInterval(tick,config.monitorIntervalMs);timer.unref();
  const stop=signal=>{console.log(JSON.stringify({event:'server.stopping',signal}));clearInterval(timer);stopOutbox();server.close(()=>pool.end().then(()=>process.exit(0)));setTimeout(()=>process.exit(1),10000).unref();};
  process.once('SIGINT',()=>stop('SIGINT'));process.once('SIGTERM',()=>stop('SIGTERM'));
  return{server,pool,timer};
}
if(require.main===module)start().catch(error=>{console.error(JSON.stringify({event:'server.start_failed',code:error.code||error.name||'START_FAILED'}));process.exit(1);});
module.exports={start};
