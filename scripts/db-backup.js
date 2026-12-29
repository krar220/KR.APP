const {db,file}=require('../server/db'),path=require('path'),fs=require('fs');
const dir=path.join(path.dirname(file),'backups');fs.mkdirSync(dir,{recursive:true});
const out=path.join(dir,`store-${Date.now()}.db`);db.prepare('VACUUM INTO ?').run(out);console.log(out);
