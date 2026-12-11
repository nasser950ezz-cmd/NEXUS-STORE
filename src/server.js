import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { rateLimit } from 'express-rate-limit';
import { randomBytes, createHash } from 'node:crypto';
import { hash, verify } from '@node-rs/argon2';
import { z } from 'zod';
import { pool, initDb } from './db.js';

const app = express();
const isProd = process.env.NODE_ENV === 'production';
const cookieSecure = process.env.COOKIE_SECURE === 'true';
const sessionSecret = process.env.SESSION_SECRET || '';
if (isProd && (sessionSecret.length < 32 || !process.env.DATABASE_URL)) throw new Error('Production requires DATABASE_URL and SESSION_SECRET (32+ characters).');
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' }, contentSecurityPolicy: { directives: { defaultSrc:["'self'"], scriptSrc:["'self'"], styleSrc:["'self'","'unsafe-inline'"], imgSrc:["'self'",'data:'], connectSrc:["'self'"], objectSrc:["'none'"], frameAncestors:["'none'"] } } }));
const allowedOrigins = (process.env.CORS_ORIGIN || '').split(',').map(x=>x.trim()).filter(Boolean);
if (allowedOrigins.length) app.use(cors({ origin: allowedOrigins, credentials: true }));
app.use(express.json({ limit: '32kb' }));
app.use(cookieParser());
app.use(express.static(new URL('../public', import.meta.url).pathname, { extensions:['html'], maxAge: isProd ? '1h' : 0 }));
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false, message:{error:'محاولات كثيرة. حاول لاحقًا.'} });
const apiLimiter = rateLimit({ windowMs: 60*1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false });
app.use('/api', (req,res,next)=>{ if(!['GET','HEAD','OPTIONS'].includes(req.method)){ const origin=req.get('origin'); const expected=`${req.protocol}://${req.get('host')}`; if(origin && origin!==expected && !allowedOrigins.includes(origin)) return res.status(403).json({error:'مصدر الطلب غير مسموح.'}); } next(); });
app.use('/api', apiLimiter);
const cookieName = 'nexus_session';
const hashToken = token => createHash('sha256').update(`${token}:${sessionSecret}`).digest('hex');
function setSessionCookie(res, token) { res.cookie(cookieName, token, { httpOnly:true, secure:cookieSecure, sameSite:'lax', path:'/', maxAge:7*24*60*60*1000 }); }
function clearSessionCookie(res) { res.clearCookie(cookieName,{httpOnly:true,secure:cookieSecure,sameSite:'lax',path:'/'}); }
async function auth(req,res,next) {
  try { const token=req.cookies[cookieName]; if(!token) return res.status(401).json({error:'سجّل الدخول أولًا.'});
    const {rows}=await pool.query('SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()', [hashToken(token)]);
    if(!rows[0]) { clearSessionCookie(res); return res.status(401).json({error:'انتهت الجلسة. سجّل الدخول مجددًا.'}); }
    req.user=rows[0]; next();
  } catch(e){next(e)}
}
const admin=(req,res,next)=>req.user?.role==='admin'?next():res.status(403).json({error:'هذه العملية للمسؤول فقط.'});
const emailSchema=z.string().trim().email().max(254).transform(v=>v.toLowerCase());
const passwordSchema=z.string().min(10).max(128);
const registerSchema=z.object({name:z.string().trim().min(2).max(100),email:emailSchema,password:passwordSchema});
const loginSchema=z.object({email:emailSchema,password:z.string().min(1).max(128)});
const orderSchema=z.object({productId:z.number().int().positive(),quantity:z.number().int().min(1).max(10),fields:z.record(z.string().trim().min(1).max(160)).default({}),paymentMethod:z.literal('manual').default('manual')});
const statusSchema=z.object({status:z.enum(['awaiting_payment','under_review','processing','completed','rejected','cancelled']),paymentStatus:z.enum(['unpaid','pending','paid','failed','refunded']).optional(),adminNote:z.string().max(1000).optional()});
const productSchema=z.object({slug:z.string().trim().min(2).max(120).regex(/^[a-z0-9-]+$/),name:z.string().trim().min(2).max(160),category:z.string().trim().min(2).max(80),description:z.string().max(1000).default(''),pricePiasters:z.number().int().min(0).max(100000000),emoji:z.string().max(12).default('🎮'),fields:z.array(z.tuple([z.string().max(50),z.string().max(100)])).max(12).default([]),active:z.boolean().default(true)});
app.get('/api/health', async (req,res)=>{try{await pool.query('SELECT 1');res.json({ok:true,service:'NEXUS STORE API',database:'connected'});}catch{res.status(503).json({ok:false,database:'unavailable'});}});
app.get('/api/products',async(req,res,next)=>{try{const {rows}=await pool.query('SELECT id,slug,name,category,description,price_piasters AS "pricePiasters",currency,emoji,fields FROM products WHERE active=true ORDER BY category,name');res.json({products:rows});}catch(e){next(e)}});
app.post('/api/auth/register',authLimiter,async(req,res,next)=>{try{const v=registerSchema.parse(req.body);const passwordHash=await hash(v.password);const {rows}=await pool.query('INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING id,name,email,role',[v.name,v.email,passwordHash]);await createSession(rows[0].id,res);res.status(201).json({user:rows[0]});}catch(e){if(e.code==='23505')return res.status(409).json({error:'البريد الإلكتروني مسجل بالفعل.'});next(e)}});
app.post('/api/auth/login',authLimiter,async(req,res,next)=>{try{const v=loginSchema.parse(req.body);const {rows}=await pool.query('SELECT id,name,email,role,password_hash FROM users WHERE email=$1',[v.email]);if(!rows[0]||!(await verify(rows[0].password_hash,v.password)))return res.status(401).json({error:'بيانات الدخول غير صحيحة.'});const u=rows[0];delete u.password_hash;await createSession(u.id,res);res.json({user:u});}catch(e){next(e)}});
async function createSession(userId,res){const token=randomBytes(32).toString('base64url');await pool.query('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL \'7 days\')',[hashToken(token),userId]);setSessionCookie(res,token)}
app.get('/api/auth/me',auth,(req,res)=>res.json({user:req.user}));
app.post('/api/auth/logout',auth,async(req,res,next)=>{try{await pool.query('DELETE FROM sessions WHERE token_hash=$1',[hashToken(req.cookies[cookieName])]);clearSessionCookie(res);res.json({ok:true});}catch(e){next(e)}});
app.post('/api/orders',auth,async(req,res,next)=>{let client;try{client=await pool.connect();const v=orderSchema.parse(req.body);await client.query('BEGIN');const {rows:pRows}=await client.query('SELECT * FROM products WHERE id=$1 AND active=true FOR SHARE',[v.productId]);if(!pRows[0]){await client.query('ROLLBACK');return res.status(404).json({error:'المنتج غير متاح.'})}const p=pRows[0];const allowed=new Set(p.fields.map(x=>x[0]));for(const key of Object.keys(v.fields))if(!allowed.has(key)){await client.query('ROLLBACK');return res.status(400).json({error:'بيانات المنتج غير صحيحة.'})}for(const [requiredKey] of p.fields) { const entry=v.fields[requiredKey]; if(!entry||!entry.trim()){await client.query('ROLLBACK');return res.status(400).json({error:'أكمل بيانات المنتج المطلوبة.'})} }
const code='NXS-'+randomBytes(5).toString('hex').toUpperCase();const total=Number(p.price_piasters)*v.quantity;const {rows}=await client.query(`INSERT INTO orders(order_code,user_id,product_id,product_name,quantity,unit_price_piasters,total_piasters,currency,customer_fields,payment_method,payment_status,order_status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'unpaid','awaiting_payment') RETURNING id,order_code AS code,product_name AS product,quantity,total_piasters AS "totalPiasters",currency,payment_status AS "paymentStatus",order_status AS status,created_at AS "createdAt"`,[code,req.user.id,p.id,p.name,v.quantity,p.price_piasters,total,p.currency,JSON.stringify(v.fields),v.paymentMethod]);await client.query('COMMIT');res.status(201).json({order:rows[0],notice:'تم تسجيل الطلب. الدفع غير مؤكد حتى تتحقق الإدارة أو بوابة الدفع.'});}catch(e){if(client)try{await client.query('ROLLBACK')}catch{}next(e)}finally{client?.release()}});
app.get('/api/orders',auth,async(req,res,next)=>{try{const {rows}=await pool.query('SELECT id,order_code AS code,product_name AS product,quantity,total_piasters AS "totalPiasters",currency,payment_method AS "paymentMethod",payment_status AS "paymentStatus",order_status AS status,payment_reference AS "paymentReference",created_at AS "createdAt" FROM orders WHERE user_id=$1 ORDER BY created_at DESC',[req.user.id]);res.json({orders:rows});}catch(e){next(e)}});
app.patch('/api/orders/:id/payment-reference',auth,async(req,res,next)=>{try{const v=z.object({reference:z.string().trim().min(4).max(160)}).parse(req.body);const {rows}=await pool.query("UPDATE orders SET payment_reference=$1,payment_status='pending',order_status='under_review',updated_at=NOW() WHERE id=$2 AND user_id=$3 AND payment_status IN ('unpaid','failed') AND order_status IN ('awaiting_payment','rejected') RETURNING order_code AS code,payment_status AS \"paymentStatus\",order_status AS status",[v.reference,req.params.id,req.user.id]);if(!rows[0])return res.status(409).json({error:'لا يمكن تحديث بيانات الدفع لهذا الطلب. حدّث الصفحة أو تواصل مع الدعم.'});res.json({order:rows[0],notice:'تم إرسال مرجع التحويل للمراجعة. لم يتم تأكيد الدفع بعد.'});}catch(e){next(e)}});
app.get('/api/admin/orders',auth,admin,async(req,res,next)=>{try{const {rows}=await pool.query('SELECT o.id,o.order_code AS code,o.product_name AS product,o.quantity,o.total_piasters AS "totalPiasters",o.currency,o.payment_method AS "paymentMethod",o.payment_status AS "paymentStatus",o.order_status AS status,o.payment_reference AS "paymentReference",o.customer_fields AS fields,o.admin_note AS "adminNote",o.created_at AS "createdAt",u.email AS customer FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 500');res.json({orders:rows});}catch(e){next(e)}});
app.patch('/api/admin/orders/:id',auth,admin,async(req,res,next)=>{try{const v=statusSchema.parse(req.body);const {rows}=await pool.query('UPDATE orders SET order_status=$1,payment_status=COALESCE($2,payment_status),admin_note=COALESCE($3,admin_note),updated_at=NOW() WHERE id=$4 RETURNING id,order_code AS code,order_status AS status,payment_status AS "paymentStatus"',[v.status,v.paymentStatus||null,v.adminNote??null,req.params.id]);if(!rows[0])return res.status(404).json({error:'الطلب غير موجود.'});res.json({order:rows[0]});}catch(e){next(e)}});
app.get('/api/admin/products',auth,admin,async(req,res,next)=>{try{const {rows}=await pool.query('SELECT id,slug,name,category,description,price_piasters AS "pricePiasters",emoji,fields,active FROM products ORDER BY id DESC');res.json({products:rows});}catch(e){next(e)}});
app.post('/api/admin/products',auth,admin,async(req,res,next)=>{try{const v=productSchema.parse(req.body);const {rows}=await pool.query('INSERT INTO products(slug,name,category,description,price_piasters,emoji,fields,active) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,slug,name,category,price_piasters AS "pricePiasters",active',[v.slug,v.name,v.category,v.description,v.pricePiasters,v.emoji,JSON.stringify(v.fields),v.active]);res.status(201).json({product:rows[0]});}catch(e){if(e.code==='23505')return res.status(409).json({error:'معرّف المنتج مستخدم بالفعل.'});next(e)}});
app.patch('/api/admin/products/:id',auth,admin,async(req,res,next)=>{try{const v=productSchema.partial().parse(req.body);const cols={slug:'slug',name:'name',category:'category',description:'description',pricePiasters:'price_piasters',emoji:'emoji',fields:'fields',active:'active'};const entries=Object.entries(v);if(!entries.length)return res.status(400).json({error:'لا توجد تغييرات.'});const sets=entries.map(([k],i)=>`${cols[k]}=$${i+1}`).join(',');const vals=entries.map(([k,x])=>k==='fields'?JSON.stringify(x):x);const {rows}=await pool.query(`UPDATE products SET ${sets},updated_at=NOW() WHERE id=$${vals.length+1} RETURNING id,slug,name,active`,[...vals,req.params.id]);if(!rows[0])return res.status(404).json({error:'المنتج غير موجود.'});res.json({product:rows[0]});}catch(e){next(e)}});
app.get('/api/admin/summary',auth,admin,async(req,res,next)=>{try{const {rows}=await pool.query(`SELECT (SELECT COUNT(*) FROM users WHERE role='customer')::int AS customers,(SELECT COUNT(*) FROM products WHERE active)::int AS products,(SELECT COUNT(*) FROM orders)::int AS orders,(SELECT COALESCE(SUM(total_piasters),0) FROM orders WHERE payment_status='paid')::bigint AS paid_piasters`);res.json({summary:rows[0]});}catch(e){next(e)}});
app.use('/api',(_req,res)=>res.status(404).json({error:'المسار غير موجود.'}));
app.use((err,req,res,next)=>{if(err instanceof z.ZodError)return res.status(400).json({error:'البيانات المدخلة غير صحيحة.',details:err.issues.map(x=>({path:x.path,message:x.message}))});console.error(err);res.status(500).json({error:'حدث خطأ داخلي. حاول مرة أخرى.'});});
const port=Number(process.env.PORT||3000);
initDb().then(()=>app.listen(port,'0.0.0.0',()=>console.log(`NEXUS STORE API listening on ${port}`))).catch(err=>{console.error('Startup failed:',err);process.exit(1)});
