// MediStock Rx API: Express + MySQL. Tenant isolation: every query below is
// scoped by drugstore_id taken from the logged-in user's DATABASE row, never from the request.
const express=require('express'),cors=require('cors'),mysql=require('mysql2/promise'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),rateLimit=require('express-rate-limit');
const{DB_HOST,DB_USER,DB_PASSWORD,DB_NAME,DB_SSL,JWT_SECRET,ALLOWED_ORIGIN,PORT=3000}=process.env;
if(!JWT_SECRET||JWT_SECRET.length<32)throw new Error('Set JWT_SECRET to a random string of at least 32 characters.');
if(!ALLOWED_ORIGIN)throw new Error('Set ALLOWED_ORIGIN to your site origin, e.g. https://zjpayod.github.io');
const pool=mysql.createPool({host:DB_HOST,user:DB_USER,password:DB_PASSWORD,database:DB_NAME,ssl:DB_SSL?{minVersion:'TLSv1.2',rejectUnauthorized:true}:undefined,connectionLimit:10,dateStrings:true,timezone:'Z'});
const app=express();app.disable('x-powered-by');app.set('trust proxy',1);
app.use(express.json({limit:'50kb'}));app.use(cors({origin:ALLOWED_ORIGIN}));

const ROLES=['Admin','Pharmacist','Pharmacy Assistant','Inventory Staff'];
// Plans from section 1.6 of the study: Free P0, Basic P199/month, Premium P399/month, +P50/month per extra user.
// ASSUMPTION: the study does not list exact limits per plan. Seats, medicine caps and screens (f) are set here, edit freely.
const PLANS={
 free:{seats:1,meds:50,f:'dash inv add exp'},
 basic:{seats:3,meds:1e9,f:'dash inv add exp gen stock rep users'},
 premium:{seats:10,meds:1e9,f:'dash inv add exp gen stock rep users hist'}};
const seats=s=>PLANS[s.plan].seats+s.extra_seats;
const bad=(m,s=400)=>Object.assign(new Error(m),{status:s});
const w=f=>(q,r,n)=>f(q,r,n).catch(e=>{if(!e.status)console.error(e);r.status(e.status||500).json({error:e.status?e.message:'Server error. Please try again.'})});
const sign=id=>jwt.sign({id},JWT_SECRET,{expiresIn:'8h'});
const auth=roles=>w(async(q,r,n)=>{let p;try{p=jwt.verify((q.headers.authorization||'').replace('Bearer ',''),JWT_SECRET)}catch(e){throw bad('Please log in again.',401)}
 const[[u]]=await pool.query('SELECT id,drugstore_id,name,email,role FROM profiles WHERE id=?',[p.id]);
 if(!u)throw bad('Please log in again.',401);
 if(roles&&!roles.includes(u.role))throw bad('Your role is not allowed to do that.',403);
 q.u=u;n()});
const ANY=auth(),E=auth(['Admin','Pharmacist','Inventory Staff']),A=auth(['Admin']);
const getStore=async d=>(await pool.query('SELECT name,plan,extra_seats FROM drugstores WHERE id=?',[d]))[0][0];
const feat=k=>w(async(q,r,n)=>{const s=await getStore(q.u.drugstore_id);if(!PLANS[s.plan].f.split(' ').includes(k))throw bad('This feature is not in your '+s.plan+' plan. Basic costs ₱199 per month and Premium ₱399 per month.',402);n()});
const authLimit=rateLimit({windowMs:15*60*1000,max:30,message:{error:'Too many attempts. Try again in 15 minutes.'}});
const tx=async f=>{const c=await pool.getConnection();try{await c.beginTransaction();const x=await f(c);await c.commit();return x}catch(e){await c.rollback();throw e}finally{c.release()}};
const move=(u,name,type,qty,reason,c=pool)=>c.query('INSERT INTO stock_logs(drugstore_id,medicine_name,type,quantity,reason,user_id,user_name) VALUES(?,?,?,?,?,?,?)',[u.drugstore_id,name,type,qty,reason,u.id,u.name]);
const nm=m=>m.brand_name+' '+m.strength;
const find=async(q,id,table='medicines')=>{const[[m]]=await pool.query('SELECT * FROM '+table+' WHERE id=? AND drugstore_id=?',[id,q.u.drugstore_id]);if(!m)throw bad('Not found.',404);return m};
const ins=(c,m)=>c.query('INSERT INTO medicines(drugstore_id,brand_name,generic_name,strength,dosage_form,batch_no,quantity,reorder_level,expiry_date) VALUES(?,?,?,?,?,?,?,?,?)',[m.drugstore_id,m.brand_name,m.generic_name,m.strength,m.dosage_form,m.batch_no,m.quantity,m.reorder_level,m.expiry_date]);
const clean=b=>{const m={brand:String(b.brand||'').trim(),generic:String(b.generic||'').trim(),strength:String(b.strength||'').trim(),form:String(b.form||'Tablet').trim(),batch:String(b.batch||'').trim(),qty:Number(b.qty),reorder:Number(b.reorder),expiry:String(b.expiry||'')};
 if(!m.brand||!m.generic||!m.strength||!m.batch||!/^\d{4}-\d{2}-\d{2}$/.test(m.expiry)||!Number.isInteger(m.qty)||!Number.isInteger(m.reorder)||m.qty<0||m.reorder<0)throw bad('Check the medicine details.');return m};
const toMed=r=>({id:r.id,brand:r.brand_name,generic:r.generic_name,strength:r.strength,form:r.dosage_form,batch:r.batch_no,qty:r.quantity,reorder:r.reorder_level,expiry:r.expiry_date});
const utc=t=>new Date(String(t).replace(' ','T')+'Z').toISOString();

// ---- auth
app.post('/api/auth/register',authLimit,w(async(q,r)=>{const{store,name,password}=q.body,email=String(q.body.email||'').toLowerCase();
 if(q.body.consent!==true)throw bad('Please agree to the data privacy notice to register.');
 if(!store||!name||!/\S+@\S+\.\S+/.test(email)||String(password||'').length<8)throw bad('Enter the drugstore name, your name, a valid email and a password of at least 8 characters.');
 const hash=await bcrypt.hash(String(password),12);
 const id=await tx(async c=>{const[x]=await c.query('SELECT id FROM profiles WHERE email=?',[email]);if(x.length)throw bad('That email already has an account.',409);
  const[s]=await c.query('INSERT INTO drugstores(name) VALUES(?)',[String(store).trim()]);
  const[p]=await c.query('INSERT INTO profiles(drugstore_id,name,email,password_hash,role,consent_at) VALUES(?,?,?,?,?,UTC_TIMESTAMP())',[s.insertId,String(name).trim(),email,hash,'Admin']);return p.insertId});
 r.json({token:sign(id)})}));
app.post('/api/auth/login',authLimit,w(async(q,r)=>{const[[u]]=await pool.query('SELECT id,password_hash FROM profiles WHERE email=?',[String(q.body.email||'').toLowerCase()]);
 if(!u||!(await bcrypt.compare(String(q.body.password||''),u.password_hash)))throw bad('Wrong email or password.',401);r.json({token:sign(u.id)})}));

// ---- state (one call loads everything this user may see)
app.get('/api/state',ANY,w(async(q,r)=>{const d=q.u.drugstore_id,role=q.u.role,priv=['Admin','Pharmacist'].includes(role),edit=role!=='Pharmacy Assistant';
 const s=await getStore(d),F=PLANS[s.plan].f.split(' ');
 const meds=(await pool.query('SELECT * FROM medicines WHERE drugstore_id=? ORDER BY brand_name',[d]))[0].map(toMed);
 const users=role==='Admin'?(await pool.query('SELECT id,name,email,role FROM profiles WHERE drugstore_id=? ORDER BY id',[d]))[0]:[{id:q.u.id,name:q.u.name,email:q.u.email,role}];
 const log=priv&&F.includes('hist')?(await pool.query('SELECT * FROM stock_logs WHERE drugstore_id=? ORDER BY id DESC LIMIT 500',[d]))[0].map(x=>({id:x.id,at:utc(x.created_at),med:x.medicine_name,type:x.type,qty:x.quantity,reason:x.reason,by:x.user_name})):[];
 const wo=edit?(await pool.query('SELECT * FROM write_offs WHERE drugstore_id=? ORDER BY id DESC',[d]))[0].map(x=>({...toMed(x),woAt:utc(x.written_off_at)})):[];
 const ref=F.includes('gen')?(await pool.query('SELECT brand_name,generic_name FROM generic_reference ORDER BY brand_name'))[0].map(x=>({brand:x.brand_name,generic:x.generic_name})):[];
 r.json({me:{id:q.u.id,name:q.u.name,email:q.u.email,role},store:{name:s.name,plan:s.plan,seats:seats(s),extra:s.extra_seats,features:F},meds,users,log,wo,ref})}));

// ---- medicines
app.post('/api/medicines',E,w(async(q,r)=>{const d=q.u.drugstore_id,m=clean(q.body);
 const[[s]]=await pool.query('SELECT plan FROM drugstores WHERE id=?',[d]);const[[{n}]]=await pool.query('SELECT COUNT(*) n FROM medicines WHERE drugstore_id=?',[d]);
 if(n>=PLANS[s.plan].meds)throw bad('Your plan allows up to '+PLANS[s.plan].meds+' medicines. Upgrade to add more.',402);
 const row={drugstore_id:d,brand_name:m.brand,generic_name:m.generic,strength:m.strength,dosage_form:m.form,batch_no:m.batch,quantity:m.qty,reorder_level:m.reorder,expiry_date:m.expiry};
 await tx(async c=>{await ins(c,row);if(m.qty>0)await move(q.u,nm(row),'in',m.qty,'New medicine added',c)});r.json({ok:1})}));
app.put('/api/medicines/:id',E,w(async(q,r)=>{const o=await find(q,q.params.id),m=clean(q.body);
 await tx(async c=>{await c.query('UPDATE medicines SET brand_name=?,generic_name=?,strength=?,dosage_form=?,batch_no=?,quantity=?,reorder_level=?,expiry_date=? WHERE id=? AND drugstore_id=?',[m.brand,m.generic,m.strength,m.form,m.batch,m.qty,m.reorder,m.expiry,o.id,o.drugstore_id]);
  const d=m.qty-o.quantity;if(d)await move(q.u,m.brand+' '+m.strength,d>0?'in':'out',Math.abs(d),'Quantity edited',c)});r.json({ok:1})}));
app.delete('/api/medicines/:id',A,w(async(q,r)=>{const m=await find(q,q.params.id);
 await tx(async c=>{await c.query('DELETE FROM medicines WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'out',m.quantity,'Deleted from inventory',c)});r.json({ok:1})}));
app.post('/api/medicines/:id/stock',E,feat('stock'),w(async(q,r)=>{const m=await find(q,q.params.id),t=q.body.type,n=Number(q.body.qty);
 if(!['in','out'].includes(t)||!Number.isInteger(n)||n<=0)throw bad('Enter a quantity above 0.');
 await tx(async c=>{const[x]=await c.query('UPDATE medicines SET quantity=quantity'+(t==='in'?'+':'-')+'? WHERE id=? AND drugstore_id=?'+(t==='out'?' AND quantity>=?':''),t==='out'?[n,m.id,m.drugstore_id,n]:[n,m.id,m.drugstore_id]);
  if(!x.affectedRows)throw bad('Only '+m.quantity+' in stock.');await move(q.u,nm(m),t,n,t==='in'?'Stock in':'Stock out',c)});r.json({ok:1})}));
app.post('/api/medicines/:id/write-off',E,w(async(q,r)=>{const m=await find(q,q.params.id);
 await tx(async c=>{await c.query('INSERT INTO write_offs(drugstore_id,brand_name,generic_name,strength,dosage_form,batch_no,quantity,reorder_level,expiry_date,written_off_by) VALUES(?,?,?,?,?,?,?,?,?,?)',[m.drugstore_id,m.brand_name,m.generic_name,m.strength,m.dosage_form,m.batch_no,m.quantity,m.reorder_level,m.expiry_date,q.u.name]);
  await c.query('DELETE FROM medicines WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'out',m.quantity,'Written off (expired or expiring)',c)});r.json({ok:1})}));
app.post('/api/write-offs/:id/undo',E,w(async(q,r)=>{const m=await find(q,q.params.id,'write_offs');
 await tx(async c=>{await ins(c,m);await c.query('DELETE FROM write_offs WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'in',m.quantity,'Write-off undone',c)});r.json({ok:1})}));

// ---- staff (Admin only, always inside the Admin's own drugstore)
app.post('/api/users',A,feat('users'),w(async(q,r)=>{const{name,role,password}=q.body,d=q.u.drugstore_id,em=String(q.body.email||'').toLowerCase();
 if(!name||!/\S+@\S+\.\S+/.test(em)||!ROLES.includes(role)||String(password||'').length<8)throw bad('Enter a name, a valid email, a role and a password of at least 8 characters.');
 const[[s]]=await pool.query('SELECT plan,extra_seats FROM drugstores WHERE id=?',[d]);const[[{n}]]=await pool.query('SELECT COUNT(*) n FROM profiles WHERE drugstore_id=?',[d]);
 if(n>=seats(s))throw bad('Your '+s.plan+' plan includes '+seats(s)+' user seats. Additional user accounts cost ₱50 per month.',402);
 try{await pool.query('INSERT INTO profiles(drugstore_id,name,email,password_hash,role) VALUES(?,?,?,?,?)',[d,String(name).trim(),em,await bcrypt.hash(String(password),12),role])}catch(e){if(e.code==='ER_DUP_ENTRY')throw bad('That email already has an account.',409);throw e}
 r.json({ok:1})}));
app.put('/api/users/:id',A,feat('users'),w(async(q,r)=>{if(!ROLES.includes(q.body.role))throw bad('Invalid role.');if(+q.params.id===q.u.id)throw bad('You cannot change your own role.');
 const[x]=await pool.query('UPDATE profiles SET role=? WHERE id=? AND drugstore_id=?',[q.body.role,q.params.id,q.u.drugstore_id]);if(!x.affectedRows)throw bad('Not found.',404);r.json({ok:1})}));
app.delete('/api/users/:id',A,feat('users'),w(async(q,r)=>{if(+q.params.id===q.u.id)throw bad('You cannot remove yourself.');
 const[x]=await pool.query('DELETE FROM profiles WHERE id=? AND drugstore_id=?',[q.params.id,q.u.drugstore_id]);if(!x.affectedRows)throw bad('Not found.',404);r.json({ok:1})}));

// Plan switch. There is no billing yet: set ALLOW_PLAN_SWITCH=0 once you charge real customers and change plans by hand or after payment.
app.put('/api/plan',A,w(async(q,r)=>{if(process.env.ALLOW_PLAN_SWITCH!=='1')throw bad('Plan changes are not available yet because billing is not connected.',403);
 const plan=q.body.plan,x=Number(q.body.extra_seats||0),d=q.u.drugstore_id;if(!PLANS[plan]||!Number.isInteger(x)||x<0||x>20)throw bad('Invalid plan.');
 const[[{u}]]=await pool.query('SELECT COUNT(*) u FROM profiles WHERE drugstore_id=?',[d]),[[{n}]]=await pool.query('SELECT COUNT(*) n FROM medicines WHERE drugstore_id=?',[d]);
 if(u>PLANS[plan].seats+x)throw bad('You have '+u+' users. Remove users or add user accounts first.',409);
 if(n>PLANS[plan].meds)throw bad('You have '+n+' medicines, more than the '+plan+' plan allows.',409);
 await pool.query('UPDATE drugstores SET plan=?,extra_seats=? WHERE id=?',[plan,x,d]);r.json({ok:1})}));
app.get('/api/health',(q,r)=>r.json({ok:1}));
app.use((q,r)=>r.status(404).json({error:'Not found.'}));
app.use((e,q,r,n)=>r.status(400).json({error:'Bad request.'}));
app.listen(PORT,()=>console.log('MediStock Rx API on '+PORT));
