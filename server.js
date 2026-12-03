require('dotenv').config();
const express=require('express'),session=require('cookie-session'),multer=require('multer'),Database=require('better-sqlite3'),crypto=require('crypto'),path=require('path'),fs=require('fs'),helmet=require('helmet'),rateLimit=require('express-rate-limit');
const E=process.env,PROD=E.NODE_ENV==='production',BASE=E.BASE_URL||'http://localhost:3000',HANDLE=E.CHANNEL_HANDLE||'devprime10';
if(!E.SESSION_SECRET||!E.ADMIN_PASSWORD){console.error('Set SESSION_SECRET and ADMIN_PASSWORD in .env');process.exit(1)}
const OAUTH=!!(E.GOOGLE_CLIENT_ID&&E.GOOGLE_CLIENT_SECRET);
const DATA=E.DATA_DIR||__dirname,STORE=path.join(DATA,'storage');
fs.mkdirSync(STORE,{recursive:true});
const db=new Database(path.join(DATA,'devprime.db'));
db.exec(`CREATE TABLE IF NOT EXISTS subjects(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS materials(id INTEGER PRIMARY KEY,subject_id INTEGER NOT NULL,category TEXT NOT NULL,chapter TEXT DEFAULT '',title TEXT NOT NULL,file TEXT NOT NULL,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS codes(code TEXT PRIMARY KEY,label TEXT DEFAULT '');`);
if(!db.prepare('SELECT 1 FROM subjects').get())['Mathematics','Science','Social Science','English','Hindi','Sanskrit'].forEach(n=>db.prepare('INSERT INTO subjects(name) VALUES(?)').run(n));
const CATS=['Notes','Chapter-wise PDF','Important Questions','Sample Papers','Revision Notes'];
const h=x=>crypto.createHash('sha256').update(String(x)).digest(),eq=(a,b)=>crypto.timingSafeEqual(h(a),h(b));
let chanId=null;
const app=express();
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{useDefaults:true,directives:{scriptSrc:["'self'","'unsafe-inline'"],scriptSrcAttr:["'none'"]}}}));
app.use(express.json({limit:'20kb'}));
app.use(session({name:'dp',secret:E.SESSION_SECRET,httpOnly:true,sameSite:'lax',secure:PROD,maxAge:7*864e5}));
app.use((q,s,n)=>(q.method!=='GET'&&q.get('x-requested-with')!=='devprime')?s.sendStatus(403):n());
const isAdmin=q=>q.session&&q.session.admin===true;
const access=(q,s,n)=>(isAdmin(q)||(q.session&&q.session.access))?n():s.status(401).json({error:'Subscribe to unlock'});
const admin=(q,s,n)=>isAdmin(q)?n():s.status(401).json({error:'Admin only'});

// ---- Google OAuth + real YouTube subscription check ----
app.get('/auth/google',(q,s)=>{
  if(!OAUTH)return s.redirect('/?error=oauth');
  q.session.state=crypto.randomBytes(16).toString('hex');
  s.redirect('https://accounts.google.com/o/oauth2/v2/auth?'+new URLSearchParams({client_id:E.GOOGLE_CLIENT_ID,redirect_uri:BASE+'/auth/callback',response_type:'code',scope:'openid email profile https://www.googleapis.com/auth/youtube.readonly',state:q.session.state,prompt:'select_account'}));
});
app.get('/auth/callback',async(q,s)=>{
  try{
    if(!OAUTH||!q.query.code||q.query.state!==q.session.state)throw 0;
    q.session.state=null;
    const t=await(await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code:q.query.code,client_id:E.GOOGLE_CLIENT_ID,client_secret:E.GOOGLE_CLIENT_SECRET,redirect_uri:BASE+'/auth/callback',grant_type:'authorization_code'})})).json();
    if(!t.access_token)throw 0;
    const H={Authorization:'Bearer '+t.access_token};
    const u=await(await fetch('https://openidconnect.googleapis.com/v1/userinfo',{headers:H})).json();
    if(!chanId){const c=await(await fetch('https://www.googleapis.com/youtube/v3/channels?part=id&forHandle='+encodeURIComponent(HANDLE),{headers:H})).json();chanId=c.items&&c.items[0]&&c.items[0].id}
    if(!chanId)throw 0;
    const r=await(await fetch('https://www.googleapis.com/youtube/v3/subscriptions?part=id&mine=true&forChannelId='+chanId,{headers:H})).json();
    if(r.error)throw 0;
    const ok=!!(r.items&&r.items.length);
    q.session.user={name:u.name,email:u.email};
    q.session.access=ok?'youtube':null;
    s.redirect(ok?'/':'/?notsub=1');
  }catch(e){s.redirect('/?error=oauth')}
});
app.get('/api/me',(q,s)=>s.json({oauth:OAUTH,user:q.session.user||null,access:q.session.access||null,admin:isAdmin(q),cats:CATS}));
app.post('/api/logout',(q,s)=>{q.session=null;s.json({ok:1})});
// Clearly-labelled fallback: admin-issued access code (NOT verified by YouTube)
app.post('/api/code',rateLimit({windowMs:6e5,limit:10}),(q,s)=>{
  const c=db.prepare('SELECT 1 FROM codes WHERE code=?').get(String((q.body||{}).code||'').trim());
  if(!c)return s.status(400).json({error:'Invalid code'});
  q.session.access='code';s.json({ok:1});
});

// ---- Protected content ----
app.get('/api/subjects',access,(q,s)=>s.json(db.prepare('SELECT * FROM subjects ORDER BY id').all()));
app.get('/api/materials',access,(q,s)=>s.json(db.prepare('SELECT m.id,m.title,m.category,m.chapter,m.created,m.subject_id,s.name subject FROM materials m JOIN subjects s ON s.id=m.subject_id ORDER BY s.id,m.chapter,m.title').all()));
app.get('/api/files/:id',access,(q,s)=>{
  const m=db.prepare('SELECT * FROM materials WHERE id=?').get(q.params.id);
  if(!m)return s.sendStatus(404);
  s.set({'Content-Type':'application/pdf','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
  s.setHeader('Content-Disposition',(q.query.dl?'attachment':'inline')+'; filename="'+(m.title.replace(/[^\w\- ]/g,'')||'devprime')+'.pdf"');
  s.sendFile(path.join(STORE,m.file));
});

// ---- Admin ----
app.post('/admin/login',rateLimit({windowMs:9e5,limit:8}),(q,s)=>{
  if(eq((q.body||{}).password||'',E.ADMIN_PASSWORD)){q.session.admin=true;return s.json({ok:1})}
  s.status(401).json({error:'Wrong password'});
});
app.post('/admin/logout',(q,s)=>{q.session.admin=false;s.json({ok:1})});
app.post('/admin/api/subjects',admin,(q,s)=>{
  const n=String((q.body||{}).name||'').trim().slice(0,60);if(!n)return s.sendStatus(400);
  try{db.prepare('INSERT INTO subjects(name) VALUES(?)').run(n);s.json({ok:1})}catch(e){s.status(400).json({error:'Exists'})}
});
const rm=f=>fs.unlink(path.join(STORE,f),()=>{});
app.delete('/admin/api/subjects/:id',admin,(q,s)=>{
  db.prepare('SELECT file FROM materials WHERE subject_id=?').all(q.params.id).forEach(m=>rm(m.file));
  db.prepare('DELETE FROM materials WHERE subject_id=?').run(q.params.id);
  db.prepare('DELETE FROM subjects WHERE id=?').run(q.params.id);s.json({ok:1});
});
const up=multer({storage:multer.diskStorage({destination:STORE,filename:(q,f,cb)=>cb(null,crypto.randomBytes(16).toString('hex')+'.pdf')}),limits:{fileSize:50*1048576,files:1},fileFilter:(q,f,cb)=>cb(null,f.mimetype==='application/pdf')});
app.post('/admin/api/materials',admin,up.single('file'),(q,s)=>{
  const f=q.file&&q.file.path,b=q.body||{},bad=m=>{if(f)fs.unlink(f,()=>{});return s.status(400).json({error:m})};
  if(!f)return bad('PDF required');
  const fd=fs.openSync(f,'r'),buf=Buffer.alloc(4);fs.readSync(fd,buf,0,4,0);fs.closeSync(fd);
  if(buf.toString()!=='%PDF')return bad('Not a valid PDF');
  if(!CATS.includes(b.category)||!String(b.title||'').trim()||!db.prepare('SELECT 1 FROM subjects WHERE id=?').get(b.subject_id))return bad('Invalid fields');
  db.prepare('INSERT INTO materials(subject_id,category,chapter,title,file) VALUES(?,?,?,?,?)').run(b.subject_id,b.category,String(b.chapter||'').slice(0,100),String(b.title).trim().slice(0,150),q.file.filename);
  s.json({ok:1});
});
app.delete('/admin/api/materials/:id',admin,(q,s)=>{
  const m=db.prepare('SELECT file FROM materials WHERE id=?').get(q.params.id);
  if(m){rm(m.file);db.prepare('DELETE FROM materials WHERE id=?').run(q.params.id)}s.json({ok:1});
});
app.get('/admin/api/codes',admin,(q,s)=>s.json(db.prepare('SELECT * FROM codes').all()));
app.post('/admin/api/codes',admin,(q,s)=>{
  const c=crypto.randomBytes(4).toString('hex').toUpperCase();
  db.prepare('INSERT INTO codes(code,label) VALUES(?,?)').run(c,String((q.body||{}).label||'').slice(0,60));s.json({code:c});
});
app.delete('/admin/api/codes/:c',admin,(q,s)=>{db.prepare('DELETE FROM codes WHERE code=?').run(q.params.c);s.json({ok:1})});

app.use(express.static(path.join(__dirname,'public')));
app.use((e,q,s,n)=>s.status(400).json({error:e.message||'Error'}));
app.listen(E.PORT||3000,()=>console.log('DevPrime on '+BASE+(OAUTH?'':'  (Google OAuth NOT configured)')));
