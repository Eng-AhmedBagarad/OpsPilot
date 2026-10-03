'use strict';
const nodemailer=require('nodemailer');

const PURPOSES=Object.freeze({
  email_verification:{path:'/account/verify',subject:'Verify your OpsPilot email address',intro:'Verify your email address to complete your OpsPilot account setup.'},
  password_reset:{path:'/account/reset',subject:'Reset your OpsPilot password',intro:'Use this link to choose a new OpsPilot password.'},
  invitation:{path:'/account/invitation',subject:'You are invited to OpsPilot',intro:'Use this link to accept your OpsPilot organization invitation.'},
});
const validEmail=value=>typeof value==='string'&&value.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);

function accountLink(publicUrl,purpose,token){
  const template=PURPOSES[purpose];if(!template||typeof token!=='string'||!/^[A-Za-z0-9_-]{32,128}$/.test(token))throw new Error('account_email_request_invalid');
  const url=new URL(publicUrl);url.hash=`${template.path}?token=${encodeURIComponent(token)}`;
  return url.toString();
}
class AccountEmailService {
  constructor({config,transportFactory=nodemailer.createTransport}){this.config=config;this.transportFactory=transportFactory;}
  async deliver({purpose,email,token,expiresAt}){
    const template=PURPOSES[purpose];if(!template||!validEmail(email))throw new Error('account_email_request_invalid');
    const link=accountLink(this.config.publicUrl,purpose,token);
    const text=`${template.intro}\n\n${link}\n\nThis link expires at ${expiresAt}. If you did not expect this message, you can ignore it.`;
    try {
      const transport=this.transportFactory({host:this.config.host,port:this.config.port,secure:true,requireTLS:true,auth:{user:this.config.user,pass:this.config.password},tls:{minVersion:'TLSv1.2',rejectUnauthorized:true},connectionTimeout:6000,greetingTimeout:6000,socketTimeout:8000});
      await transport.sendMail({from:this.config.from,to:email,subject:template.subject,text});
      return {provider:'platform_smtp',purpose};
    } catch { const error=new Error('account_email_delivery_failed');error.code='ACCOUNT_EMAIL_DELIVERY_FAILED';throw error; }
  }
}
module.exports={AccountEmailService,accountLink,PURPOSES};
