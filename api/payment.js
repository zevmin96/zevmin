const crypto = require('node:crypto');
module.exports = async function(req,res){
 res.setHeader('Cache-Control','no-store');
 const client=process.env.TOSS_CLIENT_KEY||'', secret=process.env.TOSS_SECRET_KEY||'';
 if(process.env.VERCEL_ENV!=='preview'||!client.startsWith('test_')||!secret.startsWith('test_')) return res.status(503).json({error:'Preview test keys required'});
 if(req.method!=='POST') return res.status(405).json({error:'POST required'});
 const b=req.body||{};
 const sign=s=>crypto.createHmac('sha256',secret).update(s).digest('hex');
 if(b.action==='start'){
 const orderId='zevmin-'+crypto.randomUUID(), amount=2000, expires=Date.now()+600000;
 const token=expires+'.'+sign(orderId+':'+amount+':'+expires);
 return res.json({clientKey:client,orderId,amount,token});
 }
 if(b.action!=='confirm')return res.status(400).json({error:'Invalid action'});
 const {orderId,amount,paymentKey,token}=b;
 if(typeof orderId!=='string'||!/^zevmin-[a-f0-9-]{36}$/.test(orderId)||amount!==2000||typeof paymentKey!=='string'||!paymentKey||typeof token!=='string')return res.status(400).json({error:'Invalid order'});
 const [expires,mac]=token.split('.');
 const expected=sign(orderId+':2000:'+expires);
 if(!/^\d+$/.test(expires)||Number(expires)<Date.now()||!mac||!/^[a-f0-9]{64}$/.test(mac)||!crypto.timingSafeEqual(Buffer.from(mac),Buffer.from(expected)))return res.status(400).json({error:'Invalid or expired order'});
 try{
 const response=await fetch('https://api.tosspayments.com/v1/payments/confirm',{method:'POST',headers:{Authorization:'Basic '+Buffer.from(secret+':').toString('base64'),'Content-Type':'application/json','Idempotency-Key':orderId},body:JSON.stringify({orderId,amount,paymentKey})});
 const p=await response.json();
 if(!response.ok||p.status!=='DONE'||p.orderId!==orderId||p.totalAmount!==2000)return res.status(400).json({error:p.code||'Confirmation failed'});
 return res.json({ok:true,orderId,amount:2000,status:'DONE',test:true});
 }catch{return res.status(502).json({error:'Payment service unavailable'});}
};
