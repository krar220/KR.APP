const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {db,hash,verifyHash,init}=require('./db');
const WWW=path.join(__dirname,'..','www'),PROD=process.env.NODE_ENV==='production';
const all=(q,...a)=>db.prepare(q).all(...a),get=(q,...a)=>db.prepare(q).get(...a),run=(q,...a)=>db.prepare(q).run(...a);
class E extends Error{constructor(s,m){super(m);this.status=s}}
const str=(v,max=100,min=1)=>{if(typeof v!=='string'||v.trim().length<min||v.length>max)throw new E(400,'بيانات غير صالحة');return v.trim()};
const int=(v,max=1e10)=>{const n=Number(v);if(!Number.isInteger(n)||n<0||n>max)throw new E(400,'رقم غير صالح');return n};
const STATUS=['new','processing','shipped','completed','cancelled'];
const PART_TYPES=['original','aftermarket'];
const IMG_RE=/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;
const SAFE_SETTINGS=['store_name','store_phone','currency','usd_rate','shipping_fee','free_shipping_threshold','bankak_account_name','bankak_account_number'];
const settings=()=>{
  const raw=Object.fromEntries(all('SELECT * FROM settings').map(r=>[r.key,r.value]));
  delete raw.admin_recovery_hash;
  return raw;
};
const activeCategories=()=>all('SELECT slug,label,imageUrl FROM categories WHERE active=1 ORDER BY rowid ASC');
const allCategories=()=>all('SELECT slug,label,imageUrl,active FROM categories ORDER BY rowid ASC');
const categoryExists=slug=>!!get('SELECT 1 FROM categories WHERE slug=? AND active=1',slug);
const categoryImage=slug=>get('SELECT imageUrl FROM categories WHERE slug=?',slug)?.imageUrl||'/assets/oil_filter.jpg';
const mapProduct=p=>({
  id:p.id,name:p.name,category:p.category,sku:p.sku,priceSdg:p.priceSdg,stock:p.stock,
  compatibility:p.compatibility||'',
  partType:PART_TYPES.includes(p.partType)?p.partType:'original',
  carBrands:p.carBrands||'',
  imageUrl:p.imageData||categoryImage(p.category)
});
const products=(q)=>{
  let sql='SELECT id,name,category,sku,priceSdg,stock,compatibility,partType,carBrands,imageData FROM products WHERE active=1';
  const args=[];
  if(q){
    const cat=q.get('category'),pt=q.get('partType'),car=q.get('car'),term=q.get('q');
    if(cat&&cat!=='all'){sql+=' AND category=?';args.push(cat)}
    if(pt&&PART_TYPES.includes(pt)){sql+=' AND partType=?';args.push(pt)}
    if(car&&car.trim()){const l=`%${car.trim().toLowerCase()}%`;sql+=' AND (LOWER(carBrands) LIKE ? OR LOWER(compatibility) LIKE ?)';args.push(l,l)}
    if(term&&term.trim()){const l=`%${term.trim().toLowerCase()}%`;sql+=' AND (LOWER(name) LIKE ? OR LOWER(sku) LIKE ? OR LOWER(carBrands) LIKE ? OR LOWER(compatibility) LIKE ?)';args.push(l,l,l,l)}
  }
  sql+=' ORDER BY id DESC';
  return all(sql,...args).map(mapProduct);
};
const orders=(w='',...a)=>all(`SELECT * FROM orders ${w} ORDER BY created_at DESC LIMIT 200`,...a).map(r=>({...JSON.parse(r.data),id:r.id,status:r.status}));
const pub=u=>({id:u.id,fullName:u.fullName,phone:u.phone,city:u.city,carModel:u.carModel,role:u.role});
const hits=new Map();
function limit(key,max,ms=15*60e3){const n=Date.now(),a=(hits.get(key)||[]).filter(t=>n-t<ms);if(a.length>=max)throw new E(429,'محاولات كثيرة، حاول بعد قليل');a.push(n);hits.set(key,a)}
const sha=t=>crypto.createHash('sha256').update(t).digest('hex');
function cookie(res,v,age){res.setHeader('Set-Cookie',`sid=${v}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${PROD?'; Secure':''}`)}
function login(res,u){const t=crypto.randomBytes(32).toString('hex'),csrf=crypto.randomBytes(24).toString('hex');
  run('INSERT INTO sessions VALUES(?,?,?,?)',sha(t),u.id,csrf,Date.now()+864e5);cookie(res,t,86400);return{user:pub(u),csrfToken:csrf}}
const audit=(c,action,type,id)=>run('INSERT INTO audit(actor_label,action,entity_type,entity_id,ip_address) VALUES(?,?,?,?,?)',c.user?.phone||'-',action,type,String(id),c.ip);
function cleanImageData(raw){
  if(raw===undefined||raw===null||raw==='')return null;
  if(typeof raw!=='string'||raw.length>2.2e6||!IMG_RE.test(raw))throw new E(400,'صورة المنتج غير صالحة (JPEG/PNG/WebP فقط)');
  return raw;
}
function product(b,existing=null){
  const cat=str(b.category,40);
  if(!categoryExists(cat))throw new E(400,'تصنيف غير صالح');
  const partType=b.partType===undefined||b.partType===''?'original':str(b.partType,20);
  if(!PART_TYPES.includes(partType))throw new E(400,'نوع القطعة غير صالح');
  const carBrands=str(b.carBrands||'',400,0);
  const uploaded=b.clearImage?'':(b.imageDataUrl!==undefined?cleanImageData(b.imageDataUrl):(existing?.imageData||''));
  return[str(b.name,150),cat,str(b.sku,60),int(b.priceSdg),int(b.stock,1e6),str(b.compatibility||'',300,0),partType,carBrands,uploaded||''];
}
function createOrder(c,b){
  const s=settings(),pay=b.paymentMethod;if(!['cod','bankak'].includes(pay))throw new E(400,'طريقة دفع غير صالحة');
  if(!Array.isArray(b.items)||!b.items.length||b.items.length>50)throw new E(400,'السلة غير صالحة');
  const o={customerName:str(b.customerName),customerPhone:str(b.customerPhone,20,9),city:str(b.city,60),carModel:str(b.carModel||'',100,0),paymentMethod:pay};
  if(pay==='bankak'){const r=b.receiptDataUrl;if(r&&!IMG_RE.test(r))throw new E(400,'صورة الإشعار غير صالحة');
    o.bankak={transactionRef:str(b.bankakRef||'',60,0),receiptUrl:r||''};if(!r&&!o.bankak.transactionRef)throw new E(400,'أرفق الإشعار أو رقم العملية')}
  db.exec('BEGIN IMMEDIATE');
  try{
    o.items=b.items.map(i=>{const qty=int(i.qty,100),p=get('SELECT * FROM products WHERE id=? AND active=1',int(i.productId));
      if(!qty||!p||!run('UPDATE products SET stock=stock-? WHERE id=? AND stock>=?',qty,p.id,qty).changes)throw new E(400,'الكمية غير متوفرة');
      return{productId:p.id,name:p.name,qty,lineTotalSdg:p.priceSdg*qty}});
    const sub=o.items.reduce((a,i)=>a+i.lineTotalSdg,0);o.totalSdg=sub+(sub>=+s.free_shipping_threshold?0:+s.shipping_fee);
    const id='WH-'+crypto.randomBytes(4).toString('hex').toUpperCase();
    run('INSERT INTO orders(id,userId,status,pay,data) VALUES(?,?,?,?,?)',id,c.user?.id??null,'new',pay,JSON.stringify(o));
    db.exec('COMMIT');return{order:{...o,id,status:'new'}};
  }catch(e){db.exec('ROLLBACK');throw e}
}
function api(c,m,p,q,b,res){
  const k=`${m} ${p}`;
  if(k==='GET /api/store/config'){const s=settings();return{storeName:s.store_name,phone:s.store_phone,currency:'SDG',usdRate:+s.usd_rate,shippingFee:+s.shipping_fee,freeShippingThreshold:+s.free_shipping_threshold,bankakAccountName:s.bankak_account_name,bankakAccountNumber:s.bankak_account_number}}
  if(k==='GET /api/categories')return{categories:activeCategories()};
  if(k==='GET /api/products')return{products:products(q)};
  if(k==='GET /api/auth/me')return c.user?{authenticated:true,user:pub(c.user),csrfToken:c.csrf}:{authenticated:false};
  if(k==='POST /api/auth/login'||k==='POST /api/auth/admin/login'){
    limit('l'+c.ip,10);const id=str(b.identifier),u=get('SELECT * FROM users WHERE phone=?',id),pw=str(b.password,100);
    const good=u&&verifyHash(pw,u.pass);
    const ok=good&&(!p.includes('admin')||u.role==='admin');audit(c,ok?'login':'login_failed','user',id);
    if(!ok)throw new E(401,'بيانات الدخول غير صحيحة');return login(res,u)}
  if(k==='POST /api/auth/admin/recover'){
    limit('rec'+c.ip,5);
    const phone=str(b.phone,20,9),recoveryKey=str(b.recoveryKey,128,10),newPassword=str(b.newPassword,100,10);
    const storedHash=get("SELECT value FROM settings WHERE key='admin_recovery_hash'")?.value;
    const envKey=process.env.ADMIN_RECOVERY_KEY;
    const validKey=(storedHash&&verifyHash(recoveryKey,storedHash))||(envKey&&envKey.length>=10&&recoveryKey===envKey);
    const admin=get("SELECT * FROM users WHERE phone=? AND role='admin'",phone);
    if(!validKey||!admin){audit(c,'recovery_failed','user',phone);throw new E(401,'بيانات الاستعادة غير صحيحة أو غير مفعّلة');}
    run('UPDATE users SET pass=? WHERE id=?',hash(newPassword),admin.id);
    run('DELETE FROM sessions WHERE userId=?',admin.id);
    audit(c,'password_recovered','user',phone);
    return{ok:true,message:'تم تحديث كلمة مرور الإدارة بنجاح، يمكنك تسجيل الدخول الآن'};
  }
  if(k==='POST /api/auth/register'){limit('r'+c.ip,5);const phone=str(b.phone,20,9);
    if(get('SELECT 1 FROM users WHERE phone=?',phone))throw new E(409,'الرقم مسجل مسبقاً');
    run('INSERT INTO users(fullName,phone,city,carModel,pass) VALUES(?,?,?,?,?)',str(b.fullName),phone,str(b.city,60),str(b.carModel||'',100,0),hash(str(b.password,100,8)));
    return login(res,get('SELECT * FROM users WHERE phone=?',phone))}
  if(k==='POST /api/auth/logout'){run('DELETE FROM sessions WHERE token=?',c.token);cookie(res,'',0);return{ok:true}}
  if(k==='POST /api/orders'){limit('o'+c.ip,20);return createOrder(c,b)}
  if(k==='GET /api/orders/mine'){if(!c.user)throw new E(401,'سجل الدخول أولاً');return{orders:orders('WHERE userId=?',c.user.id)}}
  if(!p.startsWith('/api/admin/'))throw new E(404,'غير موجود');
  if(c.user?.role!=='admin')throw new E(403,'غير مصرح');
  let x;
  if(k==='GET /api/admin/overview'){const o=orders();return{kpis:{revenueSdg:o.filter(i=>i.status==='completed').reduce((a,i)=>a+i.totalSdg,0),totalOrders:o.length,newOrders:o.filter(i=>i.status==='new').length,bankakPending:o.filter(i=>i.paymentMethod==='bankak'&&!i.bankak.verification&&i.status!=='cancelled').length,lowStock:get('SELECT COUNT(*) n FROM products WHERE active=1 AND stock<5').n},recentOrders:o.slice(0,8)}}
  if(k==='GET /api/admin/orders'){const s=q.get('status');return{orders:STATUS.includes(s)?orders('WHERE status=?',s):orders()}}
  if(k==='GET /api/admin/products')return{products:products(q)};
  if(k==='GET /api/admin/categories')return{categories:allCategories()};
  if(k==='POST /api/admin/categories'){
    const slug=str(b.slug,40,2).toLowerCase().replace(/[^a-z0-9_-]/g,'');
    if(!slug)throw new E(400,'معرف القسم يجب أن يكون بأحرف إنجليزية أو أرقام');
    if(get('SELECT 1 FROM categories WHERE slug=?',slug))throw new E(409,'القسم موجود مسبقاً');
    const img=str(b.imageUrl||'/assets/oil_filter.jpg',200,1);
    run('INSERT INTO categories(slug,label,imageUrl,active) VALUES(?,?,?,1)',slug,str(b.label,60),img);
    audit(c,'create','category',slug);return{ok:true,slug};
  }
  if((x=p.match(/^\/api\/admin\/categories\/([a-z0-9_-]+)$/))){
    const slug=x[1];
    if(m==='PUT'){
      if(!get('SELECT 1 FROM categories WHERE slug=?',slug))throw new E(404,'القسم غير موجود');
      const img=str(b.imageUrl||'/assets/oil_filter.jpg',200,1);
      run('UPDATE categories SET label=?,imageUrl=?,active=? WHERE slug=?',str(b.label,60),img,b.active===false||b.active===0?0:1,slug);
    }else if(m==='DELETE'){
      run('UPDATE categories SET active=0 WHERE slug=?',slug);
    }else throw new E(404,'غير موجود');
    audit(c,m,'category',slug);return{ok:true};
  }
  if(k==='GET /api/admin/settings')return{settings:{...settings(),hasRecoveryKey:!!(get("SELECT value FROM settings WHERE key='admin_recovery_hash'")?.value||process.env.ADMIN_RECOVERY_KEY)}};
  if(k==='GET /api/admin/audit-logs')return{logs:all('SELECT * FROM audit ORDER BY id DESC LIMIT 80')};
  if(k==='PUT /api/admin/settings'){
    for(const key of SAFE_SETTINGS)if(key in b){
      const v=['usd_rate','shipping_fee','free_shipping_threshold'].includes(key)?String(int(b[key])):str(String(b[key]),150,0);
      run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',key,v);
    }
    audit(c,'update','settings','-');return{ok:true};
  }
  if(k==='POST /api/admin/security'){
    if(b.newPassword){
      const cur=str(b.currentPassword,100),np=str(b.newPassword,100,10);
      if(!verifyHash(cur,c.user.pass))throw new E(401,'كلمة المرور الحالية غير صحيحة');
      run('UPDATE users SET pass=? WHERE id=?',hash(np),c.user.id);
      audit(c,'change_password','user',c.user.phone);
    }
    if(b.recoveryKey){
      const rk=str(b.recoveryKey,128,10);
      run(`INSERT INTO settings(key,value) VALUES('admin_recovery_hash',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,hash(rk));
      audit(c,'update_recovery_key','settings','-');
    }
    return{ok:true};
  }
  if(k==='POST /api/admin/products'){const r=run('INSERT INTO products(name,category,sku,priceSdg,stock,compatibility,partType,carBrands,imageData) VALUES(?,?,?,?,?,?,?,?,?)',...product(b));audit(c,'create','product',r.lastInsertRowid);return{ok:true}}
  if((x=p.match(/^\/api\/admin\/products\/(\d+)$/))){
    const existing=get('SELECT * FROM products WHERE id=?',+x[1]);
    if(!existing)throw new E(404,'المنتج غير موجود');
    if(m==='PUT')run('UPDATE products SET name=?,category=?,sku=?,priceSdg=?,stock=?,compatibility=?,partType=?,carBrands=?,imageData=? WHERE id=?',...product(b,existing),+x[1]);
    else if(m==='DELETE')run('UPDATE products SET active=0 WHERE id=?',+x[1]);else throw new E(404,'غير موجود');
    audit(c,m,'product',x[1]);return{ok:true}}
  if(m==='PATCH'&&(x=p.match(/^\/api\/admin\/orders\/([\w-]+)\/(status|payment)$/))){
    const r=get('SELECT * FROM orders WHERE id=?',x[1]);if(!r)throw new E(404,'الطلب غير موجود');const o=JSON.parse(r.data);
    if(x[2]==='status'){if(!STATUS.includes(b.status))throw new E(400,'حالة غير صالحة');
      if(r.status==='cancelled')throw new E(400,'الطلب ملغي');
      if(b.status==='cancelled')for(const i of o.items)run('UPDATE products SET stock=stock+? WHERE id=?',i.qty,i.productId);
      run('UPDATE orders SET status=? WHERE id=?',b.status,r.id)}
    else{if(!o.bankak||!['verified','rejected'].includes(b.verificationStatus))throw new E(400,'طلب غير صالح');o.bankak.verification=b.verificationStatus;run('UPDATE orders SET data=? WHERE id=?',JSON.stringify(o),r.id)}
    audit(c,x[2],'order',r.id);return{ok:true}}
  throw new E(404,'غير موجود');
}
const TYPES={'.html':'text/html; charset=utf-8','.js':'text/javascript','.json':'application/json','.jpg':'image/jpeg','.png':'image/png'};
init();
http.createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');
  if(PROD)res.setHeader('Strict-Transport-Security','max-age=31536000');
  try{
    const url=new URL(req.url,'http://x'),p=url.pathname;
    if(!p.startsWith('/api/')){
      const f=path.join(WWW,path.normalize(p==='/'?'index.html':p));
      if(!f.startsWith(WWW+path.sep)||!TYPES[path.extname(f)]||!fs.existsSync(f)){res.statusCode=404;return res.end('Not found')}
      res.setHeader('Content-Type',TYPES[path.extname(f)]);return fs.createReadStream(f).pipe(res)}
    // خلف وكيل الاستضافة: آخر عنوان في X-Forwarded-For هو الذي أضافه الوكيل
    const ip=(process.env.TRUST_PROXY&&req.headers['x-forwarded-for']?.split(',').pop().trim())||req.socket.remoteAddress;
    const token=sha(/(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie||'')?.[1]||'');
    const s=get('SELECT * FROM sessions WHERE token=? AND expires>?',token,Date.now());
    const c={ip,token,csrf:s?.csrf,user:s&&get('SELECT * FROM users WHERE id=?',s.userId)};
    let body={};
    if(req.method!=='GET'){
      const o=req.headers.origin;if(o&&new URL(o).host!==req.headers.host)throw new E(403,'نطاق غير مسموح');
      if(c.user&&!/\/login$|\/register$|\/recover$/.test(p)&&req.headers['x-csrf-token']!==c.csrf)throw new E(403,'رمز الحماية غير صالح');
      const parts=[];let n=0;for await(const d of req){if((n+=d.length)>3e6)throw new E(413,'الملف كبير جداً');parts.push(d)}
      if(n){try{body=JSON.parse(Buffer.concat(parts))}catch{throw new E(400,'طلب غير صالح')}if(!body||typeof body!=='object')throw new E(400,'طلب غير صالح')}
    }
    const out=api(c,req.method,p,url.searchParams,body,res);
    res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');res.end(JSON.stringify(out));
  }catch(e){if(!e.status)console.error(e);res.statusCode=e.status||500;res.setHeader('Content-Type','application/json');res.end(JSON.stringify({error:e.status?e.message:'خطأ في الخادم'}))}
}).listen(process.env.PORT||3000,()=>console.log('ready'));
