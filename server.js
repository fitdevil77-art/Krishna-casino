// Royal Demo Casino - VIRTUAL COINS ONLY. No deposits, no withdrawals, no real money.
const fs=require('fs'),express=require('express'),http=require('http'),{Server}=require('socket.io'),pg=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),crypto=require('crypto'),helmet=require('helmet');
pg.types.setTypeParser(20,Number);pg.types.setTypeParser(1700,parseFloat);
const {DATABASE_URL,JWT_SECRET,ADMIN_EMAIL,PORT=3000}=process.env;
if(!DATABASE_URL||!JWT_SECRET||JWT_SECRET.length<24){console.error('Set DATABASE_URL and JWT_SECRET (24+ chars). See README.');process.exit(1)}
const db=new pg.Pool({connectionString:DATABASE_URL}),app=express(),srv=http.createServer(app),io=new Server(srv);
const q=(s,p)=>db.query(s,p).then(r=>r.rows);
const rnd=()=>crypto.randomInt(0,1e9)/1e9; // secure random in [0,1)
const err=(s,m)=>Object.assign(new Error(m),{status:s});
const wrap=f=>(req,res)=>f(req,res).catch(e=>{if(!e.status)console.error(e);res.status(e.status||500).json({error:e.status?e.message:'Server error'})});
const hits=new Map(),limit=n=>(req,res,next)=>{const k=req.ip+req.path,t=Date.now(),h=(hits.get(k)||[]).filter(x=>t-x<6e4);if(h.length>=n)return res.status(429).json({error:'Too many requests, slow down'});h.push(t);hits.set(k,h);next()};
app.use(helmet({contentSecurityPolicy:false}));app.use(express.json({limit:'10kb'}));app.use(express.static(__dirname+'/public'));

let CFG={};const loadCfg=async()=>{CFG={};(await q('select * from games')).forEach(g=>CFG[g.slug]=g)};
const gc=s=>{const g=CFG[s];if(!g||!g.enabled)throw err(403,'Game is disabled');return g};
const betOk=b=>{if(!Number.isInteger(b)||b<1||b>10000)throw err(400,'Bet must be a whole number from 1 to 10000')};
const balOf=async id=>(await q('select balance from users where id=$1',[id]))[0].balance;
async function bal(id,d,type,note){const [u]=await q('update users set balance=balance+$2::bigint where id=$1 and balance+$2::bigint>=0 returning balance',[id,d]);if(!u)throw err(400,'Not enough coins');await q('insert into tx(user_id,type,amount,balance_after,note) values($1,$2,$3,$4,$5)',[id,type,d,u.balance,note]);return u.balance}
const log=(id,game,bet,payout,detail)=>q('insert into rounds(user_id,game,bet,payout,detail) values($1,$2,$3,$4,$5)',[id,game,bet,payout,JSON.stringify(detail)]).catch(console.error);

// ---------- auth ----------
const sign=id=>jwt.sign({id},JWT_SECRET,{expiresIn:'7d'});
const pub=u=>({id:u.id,username:u.username,email:u.email,balance:u.balance,role:u.role});
async function auth(req,res,next){try{const {id}=jwt.verify((req.headers.authorization||'').slice(7),JWT_SECRET);const [u]=await q('select id,username,email,balance,role,banned from users where id=$1',[id]);if(!u||u.banned)throw 0;req.u=u;next()}catch{res.status(401).json({error:'Please login'})}}
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
app.post('/api/signup',limit(10),wrap(async(req,res)=>{const {username,email,password}=req.body||{};
if(!/^[a-zA-Z0-9_]{3,20}$/.test(username||''))throw err(400,'Username: 3-20 letters/numbers');
if(!/^\S+@\S+\.\S+$/.test(email||''))throw err(400,'Invalid email');
if(typeof password!=='string'||password.length<8)throw err(400,'Password must be 8+ characters');
const role=ADMIN_EMAIL&&email.toLowerCase()===ADMIN_EMAIL.toLowerCase()?'admin':'user';
let u;try{[u]=await q('insert into users(username,email,pass_hash,role) values($1,$2,$3,$4) returning id,username,email,balance,role',[username,email.toLowerCase(),await bcrypt.hash(password,10),role])}catch(e){if(e.code==='23505')throw err(409,'Username or email already used');throw e}
await q('insert into tx(user_id,type,amount,balance_after,note) values($1,$2,$3,$3,$4)',[u.id,'signup',u.balance,'welcome coins']);
res.json({token:sign(u.id),user:u})}));
app.post('/api/login',limit(10),wrap(async(req,res)=>{const {email,password}=req.body||{};const [u]=await q('select * from users where email=$1',[String(email||'').toLowerCase()]);
if(!u||u.banned||!(await bcrypt.compare(String(password||''),u.pass_hash)))throw err(401,'Wrong email or password');res.json({token:sign(u.id),user:pub(u)})}));
app.post('/api/reset/request',limit(5),wrap(async(req,res)=>{const [u]=await q('select id from users where email=$1',[String((req.body||{}).email||'').toLowerCase()]);
if(u){const t=crypto.randomBytes(16).toString('hex');await q("insert into reset_tokens values($1,$2,now()+interval '30 minutes')",[sha(t),u.id]);console.log('PASSWORD RESET TOKEN for user',u.id,':',t)}
res.json({msg:'If the email exists, a reset token was printed in the server console (connect an email service for production).'})}));
app.post('/api/reset/confirm',limit(5),wrap(async(req,res)=>{const {token,password}=req.body||{};if(typeof password!=='string'||password.length<8)throw err(400,'Password must be 8+ characters');
const [r]=await q('delete from reset_tokens where token_hash=$1 and expires>now() returning user_id',[sha(String(token||''))]);if(!r)throw err(400,'Invalid or expired token');
await q('update users set pass_hash=$2 where id=$1',[r.user_id,await bcrypt.hash(password,10)]);res.json({msg:'Password changed. You can login now.'})}));
app.get('/api/me',auth,(req,res)=>res.json(pub(req.u)));
app.get('/api/games',auth,wrap(async(req,res)=>res.json(await q('select slug,name,enabled from games'))));
app.get('/api/tx',auth,wrap(async(req,res)=>res.json(await q('select type,amount,note,created_at from tx where user_id=$1 order by id desc limit 50',[req.u.id]))));
app.get('/api/history',auth,wrap(async(req,res)=>res.json(await q('select game,bet,payout,created_at from rounds where user_id=$1 order by id desc limit 50',[req.u.id]))));
app.post('/api/daily',auth,wrap(async(req,res)=>{const [s]=await q("select value from settings where key='daily_coins'"),amt=+s.value;
const [r]=await q("update users set last_daily=now() where id=$1 and (last_daily is null or last_daily<now()-interval '24 hours') returning id",[req.u.id]);
if(!r)throw err(400,'Already claimed. Come back in 24 hours');res.json({amount:amt,balance:await bal(req.u.id,amt,'daily','daily free coins')})}));

// ---------- one-shot games (result decided here, on the server) ----------
const RED=[1,3,5,7,9,12,14,16,18,19,21,23,25,27,30,32,34,36],SEG=[0,.5,0,1.5,0,2,0,.5,0,1.2,0,5],SYM=['🍒','🍋','🔔','⭐','7️⃣'],PAY=[5,8,15,30,60];
const RK=['','A','2','3','4','5','6','7','8','9','10','J','Q','K'],ST=['♠','♥','♦','♣'],card=()=>({r:crypto.randomInt(1,14),s:crypto.randomInt(0,4)}),cs=c=>RK[c.r]+ST[c.s];
const need=(c,a)=>{if(!a.includes(c))throw err(400,'Bad choice')};
const deck=()=>{const d=[];for(let r=1;r<14;r++)for(let s=0;s<4;s++)d.push({r,s});for(let i=51;i>0;i--){const j=crypto.randomInt(0,i+1);[d[i],d[j]]=[d[j],d[i]]}return d};
const tp=h=>{let v=h.map(c=>c.r===1?14:c.r).sort((a,b)=>b-a);const fl=h.every(c=>c.s===h[0].s);let sq=v[0]-v[1]===1&&v[1]-v[2]===1;if(v[0]===14&&v[1]===3&&v[2]===2){sq=true;v=[3,2,1]}
const tr=v[0]===v[1]&&v[1]===v[2],pr=!tr&&(v[0]===v[1]||v[1]===v[2]);if(pr&&v[0]!==v[1])v=[v[1],v[2],v[0]];return[tr?6:sq&&fl?5:sq?4:fl?3:pr?2:1,...v]};
const PLAY={
dice:(b,g)=>{const t=+b.target;if(!(t>=2&&t<=98))throw err(400,'Target must be 2-98');const over=!!b.over,roll=crypto.randomInt(0,10000)/100,ch=over?100-t:t,win=over?roll>t:roll<t;return{m:win?Math.floor(100*(1-g.edge)*100/ch)/100:0,roll,win}},
roulette:b=>{const n=crypto.randomInt(0,37),k=b.kind;let win=false,m=2;
if(k==='num'){if(!Number.isInteger(b.num)||b.num<0||b.num>36)throw err(400,'Number 0-36');win=n===b.num;m=36}
else if(k==='red')win=RED.includes(n);else if(k==='black')win=n>0&&!RED.includes(n);else if(k==='even')win=n>0&&n%2===0;else if(k==='odd')win=n%2===1;else throw err(400,'Bad bet');
return{m:win?m:0,n,win,red:RED.includes(n)}},
wheel:()=>{const i=crypto.randomInt(0,12);return{m:SEG[i],i,seg:SEG}},
slots:()=>{const r=[0,0,0].map(()=>crypto.randomInt(0,5)),win=r[0]===r[1]&&r[1]===r[2];return{m:win?PAY[r[0]]:0,reels:r.map(x=>SYM[x]),win}},
dragontiger:b=>{const c=b.choice;need(c,['dragon','tiger','tie']);const d=card(),t=card(),o=d.r>t.r?'dragon':t.r>d.r?'tiger':'tie';return{m:c===o?(o==='tie'?11:2):(o==='tie'?0.5:0),show:`🐉 ${cs(d)} vs ${cs(t)} 🐯 → ${o}`}},
andarbahar:b=>{need(b.choice,['andar','bahar']);const j=card().r,seq=[];let w;for(let i=0;i<500;i++){const c=card();seq.push(cs(c));if(c.r===j){w=i%2?'bahar':'andar';break}}if(!w)w='andar';return{m:b.choice===w?1.9:0,show:`Joker ${RK[j]} · ${seq.length} cards dealt → ${w.toUpperCase()}`}},
baccarat:b=>{need(b.choice,['player','banker','tie']);const v=c=>c.r>=10?0:c.r,sm=h=>h.reduce((a,c)=>a+v(c),0)%10,P=[card(),card()],B=[card(),card()];if(sm(P)<=5)P.push(card());if(sm(B)<=5)B.push(card());
const p=sm(P),k=sm(B),o=p>k?'player':k>p?'banker':'tie';let m=0;if(o==='tie')m=b.choice==='tie'?9:1;else if(b.choice===o)m=o==='banker'?1.95:2;return{m,show:`Player ${P.map(cs).join(' ')} = ${p}<br>Banker ${B.map(cs).join(' ')} = ${k}`}},
teenpatti:()=>{const d=deck(),A=d.slice(0,3),Z=d.slice(3,6),a=tp(A),z=tp(Z),N=['','High card','Pair','Colour','Sequence','Pure sequence','Trail'];let k=0;for(let i=0;i<a.length&&!k;i++)k=Math.sign(a[i]-z[i]);
return{m:k>0?2:k===0?1:0,show:`You: ${A.map(cs).join(' ')} (${N[a[0]]})<br>Dealer: ${Z.map(cs).join(' ')} (${N[z[0]]})`}},
sicbo:b=>{need(b.choice,['small','big']);const d=[0,0,0].map(()=>crypto.randomInt(1,7)),s=d[0]+d[1]+d[2],tr=d[0]===d[1]&&d[1]===d[2],o=tr?'triple':s<=10?'small':'big';return{m:o===b.choice?2:0,show:d.map(x=>'⚀⚁⚂⚃⚄⚅'[x-1]).join(' ')+` = ${s} (${o})`}},
plinko:()=>{const M=[5.6,2,1.1,.9,.4,.9,1.1,2,5.6],p=[...Array(8)].map(()=>crypto.randomInt(0,2)),k=p.reduce((a,x)=>a+x,0);return{m:M[k],show:p.map(x=>x?'↘':'↙').join('')+`<br>Slot ${k+1} → ${M[k]}x`}},
numpred:b=>{const c=+b.choice,n=crypto.randomInt(0,10);if(!Number.isInteger(c)||c<0||c>9)throw err(400,'Pick 0-9');return{m:n===c?9:0,show:`Number: <b>${n}</b>`}},
keno:b=>{const p=b.picks;if(!Array.isArray(p)||p.length!==5||new Set(p).size!==5||!p.every(x=>Number.isInteger(x)&&x>=1&&x<=30))throw err(400,'Pick exactly 5 numbers (1-30)');
const a=[...Array(30).keys()].map(i=>i+1);for(let i=29;i>0;i--){const j=crypto.randomInt(0,i+1);[a[i],a[j]]=[a[j],a[i]]}const draw=a.slice(0,10),h=p.filter(x=>draw.includes(x)).length;return{m:[0,0,.5,2.5,10,50][h],draw,hits:h,show:`${h} hits`}}
};
app.post('/api/play/:game',auth,wrap(async(req,res)=>{const slug=req.params.game,f=PLAY[slug];if(!f)throw err(404,'No such game');const g=gc(slug),bet=(req.body||{}).bet;betOk(bet);
const r=f(req.body,g);await bal(req.u.id,-bet,'bet',slug);const w=Math.floor(bet*r.m);let balance;if(w)balance=await bal(req.u.id,w,'win',slug);else balance=await balOf(req.u.id);
await log(req.u.id,slug,bet,w,r);res.json({...r,win:w,balance,won:r.m>0})}));

// ---------- step games: Mines & Chicken Road (state kept in memory) ----------
const SES=new Map();
const minesM=(safe,mines,e)=>{let p=1;for(let k=0;k<safe;k++)p*=(25-k)/(25-mines-k);return Math.floor(100*(1-e)*p)/100};
app.post('/api/mines/start',auth,wrap(async(req,res)=>{const g=gc('mines'),{bet,mines}=req.body||{},id='m'+req.u.id;betOk(bet);if(!Number.isInteger(mines)||mines<1||mines>10)throw err(400,'Mines: 1-10');if(SES.has(id))throw err(400,'Round already running');
const c=[...Array(25).keys()];for(let i=24;i>0;i--){const j=crypto.randomInt(0,i+1);[c[i],c[j]]=[c[j],c[i]]}
const balance=await bal(req.u.id,-bet,'bet','mines');SES.set(id,{bet,mines,bombs:new Set(c.slice(0,mines)),open:new Set(),e:g.edge});res.json({balance})}));
async function cashM(uid,id,s){const w=Math.floor(s.bet*minesM(s.open.size,s.mines,s.e));SES.delete(id);const balance=w?await bal(uid,w,'win','mines'):await balOf(uid);await log(uid,'mines',s.bet,w,{mines:s.mines,safe:s.open.size});return{win:w,balance,bombs:[...s.bombs]}}
app.post('/api/mines/open',auth,wrap(async(req,res)=>{const id='m'+req.u.id,s=SES.get(id),i=(req.body||{}).i;if(!s)throw err(400,'No running round');if(!Number.isInteger(i)||i<0||i>24||s.open.has(i))throw err(400,'Bad tile');
if(s.bombs.has(i)){SES.delete(id);await log(req.u.id,'mines',s.bet,0,{mines:s.mines,safe:s.open.size});return res.json({boom:true,bombs:[...s.bombs]})}
s.open.add(i);const m=minesM(s.open.size,s.mines,s.e);if(s.open.size===25-s.mines)return res.json({...await cashM(req.u.id,id,s),m,done:true,i});res.json({m,i})}));
app.post('/api/mines/cash',auth,wrap(async(req,res)=>{const id='m'+req.u.id,s=SES.get(id);if(!s||!s.open.size)throw err(400,'Open at least one tile first');res.json(await cashM(req.u.id,id,s))}));
const cm=(n,e)=>Math.floor(100*(1-e)*Math.pow(1.25,n))/100; // 80% safe chance per step
app.post('/api/chicken/start',auth,wrap(async(req,res)=>{const g=gc('chicken'),bet=(req.body||{}).bet,id='c'+req.u.id;betOk(bet);if(SES.has(id))throw err(400,'Round already running');
const balance=await bal(req.u.id,-bet,'bet','chicken');SES.set(id,{bet,n:0,e:g.edge});res.json({balance,lanes:[...Array(10).keys()].map(i=>cm(i+1,g.edge))})}));
async function cashC(uid,id,s){const w=Math.floor(s.bet*cm(s.n,s.e));SES.delete(id);const balance=w?await bal(uid,w,'win','chicken'):await balOf(uid);await log(uid,'chicken',s.bet,w,{steps:s.n});return{win:w,balance}}
app.post('/api/chicken/step',auth,wrap(async(req,res)=>{const id='c'+req.u.id,s=SES.get(id);if(!s)throw err(400,'No running round');
if(rnd()>=0.8){SES.delete(id);await log(req.u.id,'chicken',s.bet,0,{steps:s.n});return res.json({dead:true,n:s.n+1})}
s.n++;if(s.n>=10)return res.json({...await cashC(req.u.id,id,s),n:s.n,done:true});res.json({n:s.n,m:cm(s.n,s.e)})}));
app.post('/api/chicken/cash',auth,wrap(async(req,res)=>{const id='c'+req.u.id,s=SES.get(id);if(!s||!s.n)throw err(400,'Take at least one step first');res.json(await cashC(req.u.id,id,s))}));

// ---------- admin API ----------
const adm=[auth,(req,res,next)=>req.u.role==='admin'?next():res.status(403).json({error:'Admins only'})];
app.get('/api/admin/stats',adm,wrap(async(req,res)=>{const [u]=await q('select count(*)::int users,coalesce(sum(balance),0) coins from users'),[r]=await q('select count(*)::int rounds,coalesce(sum(bet),0) bet,coalesce(sum(payout),0) payout from rounds'),
[a]=await q("select count(distinct user_id)::int active24h from rounds where created_at>now()-interval '24 hours'"),games=await q('select game,count(*)::int rounds,sum(bet) bet,sum(payout) payout from rounds group by game');res.json({...u,...r,...a,games})}));
app.get('/api/admin/users',adm,wrap(async(req,res)=>res.json(await q('select id,username,email,balance,role,banned,created_at from users order by id desc limit 100'))));
app.post('/api/admin/users/:id',adm,wrap(async(req,res)=>{const id=+req.params.id,{banned,grant}=req.body||{};if(typeof banned==='boolean')await q("update users set banned=$2 where id=$1 and role<>'admin'",[id,banned]);if(Number.isInteger(grant)&&grant!==0)await bal(id,grant,'admin','admin adjustment');res.json({ok:1})}));
app.get('/api/admin/games',adm,wrap(async(req,res)=>res.json(await q('select * from games order by category,slug'))));
app.post('/api/admin/games/:slug',adm,wrap(async(req,res)=>{const {enabled,edge}=req.body||{};if(typeof enabled==='boolean')await q('update games set enabled=$2 where slug=$1',[req.params.slug,enabled]);
if(typeof edge==='number'&&edge>=0&&edge<=0.2)await q('update games set edge=$2 where slug=$1',[req.params.slug,edge]);await loadCfg();res.json({ok:1})}));
app.get('/api/admin/settings',adm,wrap(async(req,res)=>res.json(await q('select * from settings'))));
app.post('/api/admin/settings',adm,wrap(async(req,res)=>{const {key,value}=req.body||{};if(!['daily_coins','site_name'].includes(key)||typeof value!=='string'||value.length>60)throw err(400,'Bad setting');await q('update settings set value=$2 where key=$1',[key,value]);res.json({ok:1})}));

// ---------- real-time: sockets ----------
io.use(async(s,n)=>{try{const {id}=jwt.verify(String(s.handshake.auth.token),JWT_SECRET),[u]=await q('select id,banned from users where id=$1',[id]);if(!u||u.banned)throw 0;s.uid=id;s.join('u'+id);n()}catch{n(new Error('auth'))}});
const ack=(f,v)=>typeof f==='function'&&f(v);

// Colour Trading: 4 rooms (30s,1m,3m,5m) on a shared clock. Result is drawn by the server when a round ends.
const D=[30,60,180,300],KN=['G','V','R'],rooms={};
D.forEach(d=>rooms[d]={p:Math.floor(Date.now()/(d*1000)),bets:[],hist:[]});
const cOf=n=>n===0?['R','V']:n===5?['G','V']:n%2?['G']:['R'];
setInterval(async()=>{for(const d of D){const R=rooms[d],now=Date.now(),p=Math.floor(now/(d*1000));
if(p!==R.p){const r=crypto.randomInt(0,10),bets=R.bets,old=R.p;R.bets=[];R.p=p;R.hist.unshift({p:old,r});R.hist=R.hist.slice(0,10);
for(const b of bets){let m=0;if(b.t==='n'){if(b.v===r)m=9}else if(cOf(r).includes(b.v))m=b.v==='V'?4.5:(r===0||r===5)?1.5:2;
const w=Math.floor(b.a*m);try{if(w){await bal(b.uid,w,'win','colour');io.to('u'+b.uid).emit('bal',await balOf(b.uid))}
await log(b.uid,'colour',b.a,w,{d,p:old,r,t:b.t,v:b.v});io.to('u'+b.uid).emit('colour:win',{d,p:old,r,bet:b.a,win:w})}catch(e){console.error(e)}}}
const pl={G:0,V:0,R:0};R.bets.forEach(b=>{if(b.t==='c')pl[b.v]+=b.a});
io.to('colour'+d).emit('colour:tick',{d,p:R.p,rem:d*1000-now%(d*1000),hist:R.hist,pool:pl})}},1000);

// Aviator: shared rounds. Crash point is drawn at takeoff and never sent to clients before the crash.
const av={ph:'bet',bets:new Map(),hist:[],cp:1,t0:0,m:1,end:Date.now()+6000};
const avm=t=>Math.floor(100*Math.exp(0.12*t/1000))/100;
setInterval(()=>{const now=Date.now();
if(av.ph==='bet'){io.emit('av:tick',{ph:'bet',left:Math.max(0,av.end-now),hist:av.hist});
if(now>=av.end){const e=(CFG.aviator&&CFG.aviator.edge)||0.03;av.cp=Math.min(1000,Math.max(1,Math.floor(100*(1-e)/(1-rnd()))/100));av.ph='fly';av.t0=now;av.m=1}}
else if(av.ph==='fly'){av.m=Math.min(avm(now-av.t0),av.cp);
if(av.m>=av.cp){av.ph='crash';av.end=now+4000;av.hist.unshift(av.cp);av.hist=av.hist.slice(0,12);
av.bets.forEach((b,uid)=>{if(!b.done)log(uid,'aviator',b.a,0,{crash:av.cp})});io.emit('av:tick',{ph:'crash',m:av.m,hist:av.hist})}
else io.emit('av:tick',{ph:'fly',m:av.m})}
else if(now>=av.end){av.ph='bet';av.bets=new Map();av.end=now+6000}},100);

io.on('connection',s=>{
s.on('colour:join',d=>{if(!D.includes(d))return;D.forEach(x=>s.leave('colour'+x));s.join('colour'+d)});
s.on('colour:bet',async(m,f)=>{try{const {d,t,v,a}=m||{};
if(!D.includes(d)||!((t==='c'&&KN.includes(v))||(t==='n'&&Number.isInteger(v)&&v>=0&&v<=9)))throw err(400,'Bad bet');betOk(a);gc('colour');
if(d*1000-Date.now()%(d*1000)<=5000)throw err(400,'Betting closed for this round');
const balance=await bal(s.uid,-a,'bet','colour');rooms[d].bets.push({uid:s.uid,t,v,a});ack(f,{ok:1,balance})}catch(e){ack(f,{error:e.status?e.message:'Server error'})}});
s.on('av:bet',async(m,f)=>{try{const a=(m||{}).a;betOk(a);gc('aviator');if(av.ph!=='bet')throw err(400,'Wait for the next round');if(av.bets.has(s.uid))throw err(400,'Already bet this round');
const balance=await bal(s.uid,-a,'bet','aviator');av.bets.set(s.uid,{a,done:false});ack(f,{ok:1,balance})}catch(e){ack(f,{error:e.status?e.message:'Server error'})}});
s.on('av:cash',async(m,f)=>{try{const b=av.bets.get(s.uid);if(!b||b.done||av.ph!=='fly')throw err(400,'Nothing to cash out');
b.done=true;const mult=av.m,w=Math.floor(b.a*mult),balance=await bal(s.uid,w,'win','aviator');log(s.uid,'aviator',b.a,w,{cashed:mult,crash:av.cp});ack(f,{m:mult,win:w,balance})}catch(e){ack(f,{error:e.status?e.message:'Server error'})}});
});

(async()=>{await db.query(fs.readFileSync(__dirname+'/schema.sql','utf8'));await loadCfg();srv.listen(PORT,()=>console.log('Running on http://localhost:'+PORT))})().catch(e=>{console.error(e);process.exit(1)});
