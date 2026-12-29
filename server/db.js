const {DatabaseSync}=require('node:sqlite'),fs=require('fs'),path=require('path'),crypto=require('crypto');
try{process.loadEnvFile(path.join(__dirname,'..','.env'))}catch{}
const file=process.env.DB_PATH||path.join(__dirname,'..','data','store.db');
fs.mkdirSync(path.dirname(file),{recursive:true});
const db=new DatabaseSync(file);
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,fullName TEXT,phone TEXT UNIQUE,city TEXT,carModel TEXT,pass TEXT,role TEXT DEFAULT 'customer');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,userId INTEGER,csrf TEXT,expires INTEGER);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,name TEXT,category TEXT,sku TEXT,priceSdg INTEGER,stock INTEGER,compatibility TEXT,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY,userId INTEGER,status TEXT,pay TEXT,data TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor_label TEXT,action TEXT,entity_type TEXT,entity_id TEXT,ip_address TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
const hash=(p,s=crypto.randomBytes(16).toString('hex'))=>s+':'+crypto.scryptSync(p,s,64).toString('hex');
function init(){
  const {ADMIN_PHONE:phone,ADMIN_PASSWORD:pw}=process.env;
  if(!phone||!pw||pw.length<10)throw new Error('ضع ADMIN_PHONE و ADMIN_PASSWORD (10 خانات على الأقل) في .env');
  db.prepare(`INSERT INTO users(fullName,phone,pass,role) VALUES('المدير',?,?,'admin') ON CONFLICT(phone) DO UPDATE SET pass=excluded.pass,role='admin'`).run(phone,hash(pw));
  const s=db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)');
  for(const [k,v] of Object.entries({store_name:'ود حميدة للاسبيرات الكورية واليابانية',store_phone:'0912345678',usd_rate:'2500',shipping_fee:'10000',free_shipping_threshold:'150000',bankak_account_name:'',bankak_account_number:''}))s.run(k,v);
}
module.exports={db,hash,init,file};
