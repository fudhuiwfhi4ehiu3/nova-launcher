const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.NEXUS_DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'nexus.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
const empty = () => ({ users: [], sessions: [], servers: [], messages: [], friends: [], calls: [], callSignals: [] });
let db;
try { db = { ...empty(), ...JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) }; } catch { db = empty(); }
function save() { const tmp = DB_FILE + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(db)); fs.renameSync(tmp, DB_FILE); }
const id = () => crypto.randomBytes(12).toString('hex');
const clean = (v, n=500) => String(v ?? '').replace(/[<>\u0000-\u001f]/g, '').trim().slice(0,n);
function send(res, status, obj) { res.writeHead(status, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}); res.end(JSON.stringify(obj)); }
function readBody(req) { return new Promise((resolve,reject)=>{ let s=''; req.on('data',c=>{ s+=c; if(s.length>20000) reject(new Error('Слишком большой запрос')); }); req.on('end',()=>{ try { resolve(JSON.parse(s||'{}')); } catch { reject(new Error('Неверный JSON')); } }); req.on('error',reject); }); }
function userFor(req) { const t=(req.headers.authorization||'').replace(/^Bearer /,''); const sess=db.sessions.find(x=>x.token===t); return sess && db.users.find(x=>x.id===sess.userId); }
function publicUser(u) { return {id:u.id, username:u.username}; }
function defaultServer(uid) { const s={id:id(),name:'Мой сервер',owner:uid,channels:[{id:id(),name:'общий'}],members:[uid]}; db.servers.push(s); return s; }
async function route(req,res) {
  const url = new URL(req.url,'http://localhost');
  if(req.method==='GET' && url.pathname==='/health') return send(res,200,{ok:true,service:'NEXUS'});
  if(req.method==='GET' && url.pathname==='/api/state') {
    const u=userFor(req); if(!u) return send(res,401,{error:'Войди в аккаунт'});
    const servers=db.servers.filter(s=>s.members.includes(u.id));
    const friends=db.friends.filter(f=>f.a===u.id||f.b===u.id).map(f=>{const other=db.users.find(x=>x.id===(f.a===u.id?f.b:f.a));return other?publicUser(other):null;}).filter(Boolean);
    return send(res,200,{user:publicUser(u),servers,friends});
  }
  if(req.method==='POST' && (url.pathname==='/api/register'||url.pathname==='/api/login')) {
    const b=await readBody(req); const username=clean(b.username,20); const key=username.toLowerCase(); const password=String(b.password||'');
    if(username.length<3 || password.length<8) return send(res,400,{error:'Имя — от 3 символов, пароль — от 8'});
    let u=db.users.find(x=>x.key===key);
    if(url.pathname==='/api/register') { if(u) return send(res,409,{error:'Это имя уже занято'}); const salt=crypto.randomBytes(16).toString('hex'); const hash=(await scrypt(password,salt,64)).toString('hex'); u={id:id(),username,key,salt,hash}; db.users.push(u); defaultServer(u.id); }
    else { if(!u || (await scrypt(password,u.salt,64)).toString('hex')!==u.hash) return send(res,401,{error:'Неверное имя или пароль'}); }
    const token=crypto.randomBytes(32).toString('hex'); db.sessions=db.sessions.filter(x=>x.userId!==u.id); db.sessions.push({userId:u.id,token}); save(); return send(res,200,{token,user:publicUser(u)});
  }
  const u=userFor(req); if(!u) return send(res,401,{error:'Войди в аккаунт'});
  if(req.method==='POST' && url.pathname==='/api/servers') {
    const b=await readBody(req); const name=clean(b.name,32)||'Новый сервер'; const s={id:id(),name,owner:u.id,channels:[{id:id(),name:'общий'}],members:[u.id]}; db.servers.push(s); save(); return send(res,200,{server:s});
  }
  if(req.method==='POST' && url.pathname==='/api/channels') {
    const b=await readBody(req); const s=db.servers.find(x=>x.id===b.serverId&&x.members.includes(u.id)); if(!s) return send(res,404,{error:'Сервер не найден'}); const name=clean(b.name,32); if(!name) return send(res,400,{error:'Введи название канала'}); const c={id:id(),name}; s.channels.push(c); save(); return send(res,200,{channel:c});
  }
  if(req.method==='POST' && url.pathname==='/api/friends') {
    const b=await readBody(req); const target=db.users.find(x=>x.key===clean(b.username,20).toLowerCase()); if(!target) return send(res,404,{error:'Пользователь не найден'}); if(target.id===u.id) return send(res,400,{error:'Нельзя добавить себя'}); if(db.friends.some(f=>(f.a===u.id&&f.b===target.id)||(f.a===target.id&&f.b===u.id))) return send(res,409,{error:'Вы уже друзья'}); db.friends.push({a:u.id,b:target.id}); save(); return send(res,200,{user:publicUser(target)});
  }
  if(req.method==='GET' && url.pathname==='/api/messages') {
    const channelId=url.searchParams.get('channel'); const s=db.servers.find(x=>x.members.includes(u.id)&&x.channels.some(c=>c.id===channelId)); if(!s) return send(res,404,{error:'Канал не найден'}); return send(res,200,{messages:db.messages.filter(m=>m.channelId===channelId).slice(-200)});
  }
  if(req.method==='POST' && url.pathname==='/api/messages') {
    const b=await readBody(req); const s=db.servers.find(x=>x.members.includes(u.id)&&x.channels.some(c=>c.id===b.channelId)); if(!s) return send(res,404,{error:'Канал не найден'}); const text=clean(b.text,1500); if(!text) return send(res,400,{error:'Пустое сообщение'}); const m={id:id(),channelId:b.channelId,userId:u.id,username:u.username,text,createdAt:Date.now()}; db.messages.push(m); if(db.messages.length>5000) db.messages=db.messages.slice(-5000); save(); return send(res,200,{message:m});
  }

  if(req.method==='POST' && url.pathname==='/api/calls') {
    const b=await readBody(req); const target=db.users.find(x=>x.id===String(b.to||'')); const isFriend=target&&db.friends.some(f=>(f.a===u.id&&f.b===target.id)||(f.a===target.id&&f.b===u.id));
    if(!isFriend) return send(res,404,{error:'Можно звонить только друзьям'});
    if(!['audio','video'].includes(b.mode)) return send(res,400,{error:'Неверный тип звонка'});
    const c={id:id(),from:u.id,fromName:u.username,to:target.id,toName:target.username,mode:b.mode,status:'ringing',createdAt:Date.now()};
    db.calls.push(c); db.calls=db.calls.filter(x=>Date.now()-x.createdAt<86400000); save(); return send(res,200,{call:{id:c.id}});
  }
  if(req.method==='GET' && url.pathname==='/api/calls/poll') {
    const after=Number(url.searchParams.get('after')||0);
    const calls=db.calls.filter(c=>c.to===u.id&&c.status==='ringing'&&Date.now()-c.createdAt<60000).map(c=>({id:c.id,from:c.from,fromName:c.fromName,mode:c.mode,createdAt:c.createdAt}));
    const signals=db.callSignals.filter(s=>s.to===u.id&&s.createdAt>after).slice(-100);
    return send(res,200,{calls,signals});
  }
  const callSignalMatch=url.pathname.match(new RegExp('^/api/calls/([a-f0-9]+)/signal$'));
  if(req.method==='POST' && callSignalMatch) {
    const c=db.calls.find(x=>x.id===callSignalMatch[1]&&(x.from===u.id||x.to===u.id)); if(!c) return send(res,404,{error:'Звонок не найден'});
    const b=await readBody(req); if(!['offer','answer','candidate','end'].includes(b.type)) return send(res,400,{error:'Неизвестный сигнал'});
    const data=b.data||{}; if(JSON.stringify(data).length>18000) return send(res,413,{error:'Слишком большой сигнал'});
    if(b.type==='end') { c.status='ended'; db.callSignals.push({id:id(),callId:c.id,from:u.id,to:c.from===u.id?c.to:c.from,type:'end',data:{},createdAt:Date.now()}); }
    else db.callSignals.push({id:id(),callId:c.id,from:u.id,to:c.from===u.id?c.to:c.from,type:b.type,data,createdAt:Date.now()});
    if(db.callSignals.length>2000) db.callSignals=db.callSignals.slice(-1500);
    save(); return send(res,200,{ok:true});
  }

  if(req.method==='POST' && url.pathname==='/api/logout') { const t=(req.headers.authorization||'').replace(/^Bearer /,''); db.sessions=db.sessions.filter(x=>x.token!==t); save(); return send(res,200,{ok:true}); }
  return send(res,404,{error:'Не найдено'});
}
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.svg':'image/svg+xml'};
const server=http.createServer(async(req,res)=>{ try { if(req.url.startsWith('/api/')||req.url==='/health') return await route(req,res); let p=decodeURIComponent(new URL(req.url,'http://localhost').pathname); if(p==='/') p='/index.html'; const file=path.join(__dirname,'public',p); if(!file.startsWith(path.join(__dirname,'public'))) return send(res,403,{error:'Запрещено'}); fs.readFile(file,(e,data)=>{ if(e) return send(res,404,{error:'Страница не найдена'}); res.writeHead(200,{'Content-Type':mime[path.extname(file)]||'application/octet-stream'}); res.end(data); }); } catch(e) { console.error(e); send(res,500,{error:'Ошибка сервера'}); } });
server.listen(PORT,'0.0.0.0',()=>console.log('NEXUS listening on '+PORT));
