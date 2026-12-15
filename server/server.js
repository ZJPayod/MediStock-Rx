// MediStock Rx API: Express + MySQL. Tenant isolation: every query below is
// scoped by drugstore_id taken from the logged-in user's DATABASE row, never from the request.
const express=require('express'),cors=require('cors'),mysql=require('mysql2/promise'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),rateLimit=require('express-rate-limit');
const{DB_HOST,DB_USER,DB_PASSWORD,DB_NAME,DB_SSL,JWT_SECRET,ALLOWED_ORIGIN,PORT=3000}=process.env;
if(!JWT_SECRET||JWT_SECRET.length<32)throw new Error('Set JWT_SECRET to a random string of at least 32 characters.');
if(!ALLOWED_ORIGIN)throw new Error('Set ALLOWED_ORIGIN to your site origin, e.g. https://zjpayod.github.io');
const pool=mysql.createPool({host:DB_HOST,port:Number(process.env.DB_PORT||3306),user:DB_USER,password:DB_PASSWORD,database:DB_NAME,ssl:DB_SSL?{minVersion:'TLSv1.2',rejectUnauthorized:true}:undefined,connectionLimit:10,dateStrings:true,timezone:'Z'});
const app=express();app.disable('x-powered-by');app.set('trust proxy',1);
app.use(express.json({limit:'50kb'}));app.use(cors({origin:ALLOWED_ORIGIN}));

const ROLES=['Admin','Pharmacist','Pharmacy Assistant','Inventory Staff'];
const bad=(m,s=400)=>Object.assign(new Error(m),{status:s});
const w=f=>(q,r,n)=>f(q,r,n).catch(e=>{if(!e.status)console.error(e);r.status(e.status||500).json({error:e.status?e.message:'Server error. Please try again.'})});
const sign=id=>jwt.sign({id},JWT_SECRET,{expiresIn:'8h'});
const auth=roles=>w(async(q,r,n)=>{let p;try{p=jwt.verify((q.headers.authorization||'').replace('Bearer ',''),JWT_SECRET)}catch(e){throw bad('Please log in again.',401)}
 const[[u]]=await pool.query('SELECT id,drugstore_id,name,email,role FROM profiles WHERE id=?',[p.id]);
 if(!u)throw bad('Please log in again.',401);
 if(roles&&!roles.includes(u.role))throw bad('Your role is not allowed to do that.',403);
 q.u=u;n()});
const ANY=auth(),E=auth(['Admin','Pharmacist','Inventory Staff']),A=auth(['Admin']);
const getStore=async d=>(await pool.query('SELECT name,status,lto_expiry FROM drugstores WHERE id=?',[d]))[0][0];
const authLimit=rateLimit({windowMs:15*60*1000,max:30,message:{error:'Too many attempts. Try again in 15 minutes.'}});
const tx=async f=>{const c=await pool.getConnection();try{await c.beginTransaction();const x=await f(c);await c.commit();return x}catch(e){await c.rollback();throw e}finally{c.release()}};
const move=(u,name,type,qty,reason,c=pool)=>c.query('INSERT INTO stock_logs(drugstore_id,medicine_name,type,quantity,reason,user_id,user_name) VALUES(?,?,?,?,?,?,?)',[u.drugstore_id,name,type,qty,reason,u.id,u.name]);
const nm=m=>m.brand_name+' '+m.strength;
const find=async(q,id,table='medicines')=>{const[[m]]=await pool.query('SELECT * FROM '+table+' WHERE id=? AND drugstore_id=?',[id,q.u.drugstore_id]);if(!m)throw bad('Not found.',404);return m};
const ins=(c,m)=>c.query('INSERT INTO medicines(drugstore_id,brand_name,generic_name,strength,dosage_form,batch_no,quantity,reorder_level,expiry_date,price,rx) VALUES(?,?,?,?,?,?,?,?,?,?,?)',[m.drugstore_id,m.brand_name,m.generic_name,m.strength,m.dosage_form,m.batch_no,m.quantity,m.reorder_level,m.expiry_date,m.price||0,m.rx?1:0]);
const clean=b=>{const m={brand:String(b.brand||'').trim(),generic:String(b.generic||'').trim(),strength:String(b.strength||'').trim(),form:String(b.form||'Tablet').trim(),batch:String(b.batch||'').trim(),qty:Number(b.qty),reorder:Number(b.reorder),expiry:String(b.expiry||''),price:Math.round(Number(b.price||0)*100)/100,rx:b.rx===true||b.rx===1};
 if(!m.brand||!m.generic||!m.strength||!m.batch||!/^\d{4}-\d{2}-\d{2}$/.test(m.expiry)||!Number.isInteger(m.qty)||!Number.isInteger(m.reorder)||m.qty<0||m.reorder<0||!(m.price>=0&&m.price<=1e6))throw bad('Check the medicine details and price.');return m};
const toMed=r=>({id:r.id,brand:r.brand_name,generic:r.generic_name,strength:r.strength,form:r.dosage_form,batch:r.batch_no,qty:r.quantity,reorder:r.reorder_level,expiry:r.expiry_date,price:Number(r.price||0),rx:!!r.rx});
const utc=t=>new Date(String(t).replace(' ','T')+'Z').toISOString();

const OWNER=String(process.env.OWNER_EMAIL||'').toLowerCase(),isOwner=e=>!!OWNER&&String(e).toLowerCase()===OWNER,OWN=[ANY,(q,r,n)=>isOwner(q.u.email)?n():r.status(403).json({error:'Only the system owner can do that.'})];
const today=()=>new Date(Date.now()+288e5).toISOString().slice(0,10);
// ---- auth
app.post('/api/auth/register',authLimit,w(async(q,r)=>{const{store,name,password}=q.body,email=String(q.body.email||'').toLowerCase();
 if(q.body.consent!==true)throw bad('Please agree to the data privacy notice to register.');
 if(!store||!name||!/\S+@\S+\.\S+/.test(email)||String(password||'').length<8)throw bad('Enter the drugstore name, your name, a valid email and a password of at least 8 characters.');
 const ad=String(q.body.address||'').trim().slice(0,200),ph=String(q.body.phone||'').replace(/\D/g,''),lto=String(q.body.lto||'').trim().slice(0,60),lx=String(q.body.ltoExpiry||''),pn=String(q.body.pharmacist||'').trim().slice(0,100),prc=String(q.body.prc||'').trim().slice(0,40);
 if(!ad||ph.length<7||ph.length>12||!lto||!/^\d{4}-\d{2}-\d{2}$/.test(lx)||!pn||!prc)throw bad('Enter the drugstore address and phone number, the FDA LTO number and expiry date, and the pharmacist name and PRC license number.');
 if(lx<today())throw bad('The LTO has expired. Renew it before registering.');
 const hash=await bcrypt.hash(String(password),12);
 const id=await tx(async c=>{const[x]=await c.query('SELECT id FROM profiles WHERE email=?',[email]);if(x.length)throw bad('That email already has an account.',409);
  const[s]=await c.query('INSERT INTO drugstores(name,address,phone,lto_number,lto_expiry,pharmacist_name,prc_number) VALUES(?,?,?,?,?,?,?)',[String(store).trim(),ad,ph,lto,lx,pn,prc]);
  const[p]=await c.query('INSERT INTO profiles(drugstore_id,name,email,password_hash,role,consent_at) VALUES(?,?,?,?,?,UTC_TIMESTAMP())',[s.insertId,String(name).trim(),email,hash,'Admin']);return p.insertId});
 r.json({token:sign(id)})}));
app.post('/api/auth/login',authLimit,w(async(q,r)=>{const[[u]]=await pool.query('SELECT id,password_hash FROM profiles WHERE email=?',[String(q.body.email||'').toLowerCase()]);
 if(!u||!(await bcrypt.compare(String(q.body.password||''),u.password_hash)))throw bad('Wrong email or password.',401);r.json({token:sign(u.id)})}));

// ---- state (one call loads everything this user may see)
app.get('/api/state',ANY,w(async(q,r)=>{const d=q.u.drugstore_id,role=q.u.role,priv=['Admin','Pharmacist'].includes(role),edit=role!=='Pharmacy Assistant';
 const s=await getStore(d);
 const meds=(await pool.query('SELECT * FROM medicines WHERE drugstore_id=? ORDER BY brand_name',[d]))[0].map(toMed);
 const users=role==='Admin'?(await pool.query('SELECT id,name,email,role FROM profiles WHERE drugstore_id=? ORDER BY id',[d]))[0]:[{id:q.u.id,name:q.u.name,email:q.u.email,role}];
 const log=priv?(await pool.query('SELECT * FROM stock_logs WHERE drugstore_id=? ORDER BY id DESC LIMIT 500',[d]))[0].map(x=>({id:x.id,at:utc(x.created_at),med:x.medicine_name,type:x.type,qty:x.quantity,reason:x.reason,by:x.user_name})):[];
 const wo=edit?(await pool.query('SELECT * FROM write_offs WHERE drugstore_id=? ORDER BY id DESC',[d]))[0].map(x=>({...toMed(x),woAt:utc(x.written_off_at)})):[];
 const ref=(await pool.query('SELECT brand_name,generic_name FROM generic_reference ORDER BY brand_name'))[0].map(x=>({brand:x.brand_name,generic:x.generic_name}));
 r.json({me:{id:q.u.id,name:q.u.name,email:q.u.email,role,owner:isOwner(q.u.email)},store:{name:s.name,status:s.status,ltoExpiry:s.lto_expiry},meds,users,log,wo,ref})}));

// ---- medicines
app.post('/api/medicines',E,w(async(q,r)=>{const d=q.u.drugstore_id,m=clean(q.body);
 const row={drugstore_id:d,brand_name:m.brand,generic_name:m.generic,strength:m.strength,dosage_form:m.form,batch_no:m.batch,quantity:m.qty,reorder_level:m.reorder,expiry_date:m.expiry,price:q.u.role==='Admin'?m.price:0,rx:m.rx?1:0};
 await tx(async c=>{await ins(c,row);if(m.qty>0)await move(q.u,nm(row),'in',m.qty,'New medicine added',c)});r.json({ok:1})}));
app.put('/api/medicines/:id',E,w(async(q,r)=>{const o=await find(q,q.params.id),m=clean(q.body);
 await tx(async c=>{await c.query('UPDATE medicines SET brand_name=?,generic_name=?,strength=?,dosage_form=?,batch_no=?,quantity=?,reorder_level=?,expiry_date=?,price=?,rx=? WHERE id=? AND drugstore_id=?',[m.brand,m.generic,m.strength,m.form,m.batch,m.qty,m.reorder,m.expiry,q.u.role==='Admin'?m.price:o.price,m.rx?1:0,o.id,o.drugstore_id]);
  const d=m.qty-o.quantity;if(d)await move(q.u,m.brand+' '+m.strength,d>0?'in':'out',Math.abs(d),'Quantity edited',c)});r.json({ok:1})}));
app.delete('/api/medicines/:id',A,w(async(q,r)=>{const m=await find(q,q.params.id);
 await tx(async c=>{await c.query('DELETE FROM medicines WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'out',m.quantity,'Deleted from inventory',c)});r.json({ok:1})}));
app.post('/api/medicines/:id/stock',E,w(async(q,r)=>{const m=await find(q,q.params.id),t=q.body.type,n=Number(q.body.qty);
 if(!['in','out'].includes(t)||!Number.isInteger(n)||n<=0)throw bad('Enter a quantity above 0.');
 await tx(async c=>{const[x]=await c.query('UPDATE medicines SET quantity=quantity'+(t==='in'?'+':'-')+'? WHERE id=? AND drugstore_id=?'+(t==='out'?' AND quantity>=?':''),t==='out'?[n,m.id,m.drugstore_id,n]:[n,m.id,m.drugstore_id]);
  if(!x.affectedRows)throw bad('Only '+m.quantity+' in stock.');await move(q.u,nm(m),t,n,t==='in'?'Stock in':'Stock out',c)});r.json({ok:1})}));
app.post('/api/medicines/:id/write-off',E,w(async(q,r)=>{const m=await find(q,q.params.id);
 await tx(async c=>{await c.query('INSERT INTO write_offs(drugstore_id,brand_name,generic_name,strength,dosage_form,batch_no,quantity,reorder_level,expiry_date,price,rx,written_off_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',[m.drugstore_id,m.brand_name,m.generic_name,m.strength,m.dosage_form,m.batch_no,m.quantity,m.reorder_level,m.expiry_date,m.price,m.rx?1:0,q.u.name]);
  await c.query('DELETE FROM medicines WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'out',m.quantity,'Written off (expired or expiring)',c)});r.json({ok:1})}));
app.post('/api/write-offs/:id/undo',E,w(async(q,r)=>{const m=await find(q,q.params.id,'write_offs');
 await tx(async c=>{await ins(c,m);await c.query('DELETE FROM write_offs WHERE id=? AND drugstore_id=?',[m.id,m.drugstore_id]);if(m.quantity>0)await move(q.u,nm(m),'in',m.quantity,'Write-off undone',c)});r.json({ok:1})}));

// ---- staff (Admin only, always inside the Admin's own drugstore)
app.post('/api/users',A,w(async(q,r)=>{const{name,role,password}=q.body,d=q.u.drugstore_id,em=String(q.body.email||'').toLowerCase();
 if(!name||!/\S+@\S+\.\S+/.test(em)||!ROLES.includes(role)||String(password||'').length<8)throw bad('Enter a name, a valid email, a role and a password of at least 8 characters.');
 try{await pool.query('INSERT INTO profiles(drugstore_id,name,email,password_hash,role) VALUES(?,?,?,?,?)',[d,String(name).trim(),em,await bcrypt.hash(String(password),12),role])}catch(e){if(e.code==='ER_DUP_ENTRY')throw bad('That email already has an account.',409);throw e}
 r.json({ok:1})}));
app.put('/api/users/:id',A,w(async(q,r)=>{if(!ROLES.includes(q.body.role))throw bad('Invalid role.');if(+q.params.id===q.u.id)throw bad('You cannot change your own role.');
 const[x]=await pool.query('UPDATE profiles SET role=? WHERE id=? AND drugstore_id=?',[q.body.role,q.params.id,q.u.drugstore_id]);if(!x.affectedRows)throw bad('Not found.',404);r.json({ok:1})}));
app.delete('/api/users/:id',A,w(async(q,r)=>{if(+q.params.id===q.u.id)throw bad('You cannot remove yourself.');
 const[x]=await pool.query('DELETE FROM profiles WHERE id=? AND drugstore_id=?',[q.params.id,q.u.drugstore_id]);if(!x.affectedRows)throw bad('Not found.',404);r.json({ok:1})}));

// ---- customer bookings (public) and booking management (staff). Payment is a mockup: nothing is charged or stored.
const pubLimit=rateLimit({windowMs:15*60*1000,max:40,message:{error:'Too many requests. Try again later.'}}),BK=auth(['Admin','Pharmacist','Pharmacy Assistant']),METHODS=['pickup','gcash','card'],ref=id=>'B'+String(id).padStart(5,'0');
app.get('/api/public/stores',pubLimit,w(async(q,r)=>r.json((await pool.query("SELECT id,name,address,lto_number,lto_expiry FROM drugstores WHERE status='verified' AND lto_expiry>=? ORDER BY name",[today()]))[0].map(x=>({id:x.id,name:x.name,address:x.address,lto:x.lto_number,ltoExpiry:x.lto_expiry})))));
const schLimit=rateLimit({windowMs:15*60*1000,max:300,message:{error:'Too many searches. Try again later.'}});
app.get('/api/public/stores/:id/medicines',schLimit,w(async(q,r)=>{const t=String(q.query.search||'').trim().slice(0,50);if(t.length<2)return r.json([]);const like='%'+t.replace(/[\\%_]/g,'\\$&')+'%';
 r.json((await pool.query('SELECT id,brand_name,generic_name,strength,dosage_form,price,rx,LEAST(quantity,20) mx FROM medicines WHERE drugstore_id=? AND EXISTS(SELECT 1 FROM drugstores d WHERE d.id=medicines.drugstore_id AND d.status=\'verified\' AND d.lto_expiry>=CURDATE()) AND quantity>0 AND expiry_date>=CURDATE() AND (brand_name LIKE ? OR generic_name LIKE ?) ORDER BY brand_name LIMIT 10',[+q.params.id,like,like]))[0].map(x=>({id:x.id,name:x.brand_name+' '+x.strength,generic:x.generic_name,form:x.dosage_form,price:Number(x.price),rx:!!x.rx,max:x.mx})))}));
app.post('/api/public/bookings',pubLimit,w(async(q,r)=>{const b=q.body,d=+b.store_id,name=String(b.name||'').trim().slice(0,100),contact=String(b.contact||'').replace(/\D/g,''),note=String(b.note||'').trim().slice(0,200),pm=b.method,pd=String(b.pickup||''),items=Array.isArray(b.items)?b.items:[];
 if(b.consent!==true)throw bad('Please agree to the data privacy notice.');
 if(!d||!name||!/^(09\d{9}|639\d{9})$/.test(contact)||!METHODS.includes(pm)||!/^\d{4}-\d{2}-\d{2}$/.test(pd)||pd<new Date(Date.now()+288e5).toISOString().slice(0,10)||!items.length||items.length>10)throw bad('Check your name, pickup date and medicines. The contact number must be a Philippine mobile number: 11 digits starting with 09, or 12 digits starting with 639.');
 const id=await tx(async c=>{const[[s]]=await c.query("SELECT id FROM drugstores WHERE id=? AND status='verified' AND lto_expiry>=CURDATE()",[d]);if(!s)throw bad('Drugstore not found.',404);const rows=[];
  for(const it of items){const n=Number(it.qty),[[m]]=await c.query('SELECT id,brand_name,strength,quantity,price,rx FROM medicines WHERE id=? AND drugstore_id=? AND expiry_date>=CURDATE()',[+it.id,d]);
   if(!m||!Number.isInteger(n)||n<1||n>20||n>m.quantity)throw bad('A medicine you chose is not available in that quantity.');rows.push([m.id,m.brand_name+' '+m.strength,n,Number(m.price),m.rx?1:0])}
  if(rows.some(x=>x[4])&&b.rx_ack!==true)throw bad('Please confirm that you will bring a valid prescription.');
  const[x]=await c.query('INSERT INTO bookings(drugstore_id,customer_name,contact,pickup_date,note,payment_method,payment_status,consent_at) VALUES(?,?,?,?,?,?,?,UTC_TIMESTAMP())',[d,name,contact,pd,note,pm,pm==='pickup'?'Pay at pickup':'Demo only (no real payment)']);
  for(const[mid,nm2,n,pr,rx]of rows)await c.query('INSERT INTO booking_items(booking_id,medicine_id,medicine_name,quantity,unit_price,rx) VALUES(?,?,?,?,?,?)',[x.insertId,mid,nm2,n,pr,rx]);return x.insertId});
 r.json({ref:ref(id)})}));
app.get('/api/bookings',BK,w(async(q,r)=>{const bs=(await pool.query('SELECT * FROM bookings WHERE drugstore_id=? ORDER BY id DESC LIMIT 200',[q.u.drugstore_id]))[0],it=bs.length?(await pool.query('SELECT booking_id,medicine_name,quantity,unit_price,rx FROM booking_items WHERE booking_id IN (?)',[bs.map(x=>x.id)]))[0]:[];
 r.json(bs.map(x=>({id:x.id,ref:ref(x.id),name:x.customer_name,contact:x.contact,pickup:x.pickup_date,note:x.note,pay:x.payment_method,payStatus:x.payment_status,status:x.status,at:utc(x.created_at),items:it.filter(i=>i.booking_id===x.id).map(i=>({name:i.medicine_name,qty:i.quantity,price:Number(i.unit_price),rx:!!i.rx}))})))}));
const NEXT={Pending:['Approved','Cancelled'],Approved:['Ready','Cancelled'],Ready:['Completed','Cancelled']};
app.put('/api/bookings/:id',BK,w(async(q,r)=>{const st=q.body.status,d=q.u.drugstore_id;
 await tx(async c=>{const[[b]]=await c.query('SELECT * FROM bookings WHERE id=? AND drugstore_id=? FOR UPDATE',[+q.params.id,d]);if(!b)throw bad('Not found.',404);
  if(!(NEXT[b.status]||[]).includes(st))throw bad('That change is not allowed.');
  if(st==='Completed'){const[its]=await c.query('SELECT medicine_id,medicine_name,quantity FROM booking_items WHERE booking_id=?',[b.id]);
   for(const i of its){const[x]=await c.query('UPDATE medicines SET quantity=quantity-? WHERE id=? AND drugstore_id=? AND quantity>=?',[i.quantity,i.medicine_id,d,i.quantity]);if(!x.affectedRows)throw bad('Not enough stock for '+i.medicine_name+'.');await move(q.u,i.medicine_name,'out',i.quantity,'Booking '+ref(b.id)+' completed',c)}}
  await c.query('UPDATE bookings SET status=? WHERE id=?',[st,b.id])});r.json({ok:1})}));
app.post('/api/public/reports',pubLimit,w(async(q,r)=>{const d=+q.body.store_id,m=String(q.body.message||'').trim().slice(0,300);if(!d||m.length<5)throw bad('Please describe the problem (at least 5 letters).');
 const[[x]]=await pool.query('SELECT id FROM drugstores WHERE id=?',[d]);if(!x)throw bad('Drugstore not found.',404);await pool.query('INSERT INTO store_reports(drugstore_id,message) VALUES(?,?)',[d,m]);r.json({ok:1})}));
app.get('/api/owner/stores',OWN,w(async(q,r)=>r.json((await pool.query("SELECT d.*,(SELECT email FROM profiles WHERE drugstore_id=d.id AND role='Admin' ORDER BY id LIMIT 1) email FROM drugstores d ORDER BY d.id DESC"))[0].map(x=>({id:x.id,name:x.name,email:x.email,address:x.address,phone:x.phone,lto:x.lto_number,ltoExpiry:x.lto_expiry,pharmacist:x.pharmacist_name,prc:x.prc_number,status:x.status,at:utc(x.created_at)})))));
app.put('/api/owner/stores/:id',OWN,w(async(q,r)=>{const st=q.body.status;if(!['verified','rejected','pending'].includes(st))throw bad('Invalid status.');
 const[[x]]=await pool.query('SELECT lto_expiry FROM drugstores WHERE id=?',[+q.params.id]);if(!x)throw bad('Not found.',404);if(st==='verified'&&(!x.lto_expiry||x.lto_expiry<today()))throw bad('The LTO expiry date is missing or already passed.');
 await pool.query('UPDATE drugstores SET status=?,verified_at=IF(?=\'verified\',UTC_TIMESTAMP(),NULL) WHERE id=?',[st,st,+q.params.id]);r.json({ok:1})}));
app.get('/api/owner/reports',OWN,w(async(q,r)=>r.json((await pool.query('SELECT r.id,r.message,r.created_at,d.name FROM store_reports r JOIN drugstores d ON d.id=r.drugstore_id ORDER BY r.id DESC LIMIT 100'))[0].map(x=>({id:x.id,name:x.name,message:x.message,at:utc(x.created_at)})))));
app.get('/api/health',(q,r)=>r.json({ok:1}));
app.use((q,r)=>r.status(404).json({error:'Not found.'}));
app.use((e,q,r,n)=>r.status(400).json({error:'Bad request.'}));
app.listen(PORT,()=>console.log('MediStock Rx API on '+PORT));
