import pg from 'pg';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const { Pool } = pg;
export const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: true } : undefined, max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
export async function initDb() {
  let lastError;
  for (let attempt = 1; attempt <= 10; attempt++) {
    try { await pool.query('SELECT 1'); lastError = null; break; }
    catch (error) { lastError = error; if (attempt === 10) break; await new Promise(resolve => setTimeout(resolve, Math.min(1000 * attempt, 8000))); }
  }
  if (lastError) throw lastError;
  const here = path.dirname(fileURLToPath(import.meta.url));
  const sql = await fs.readFile(path.join(here, '../db/schema.sql'), 'utf8');
  await pool.query(sql);
  const { rows } = await pool.query('SELECT COUNT(*)::int AS count FROM products');
  if (rows[0].count === 0) {
    const products = [
      ['pubg-uc','PUBG Mobile UC','شحن ألعاب','شحن UC لحساب PUBG Mobile.',15000,'🎯',[['player_id','Player ID'],['region','المنطقة']]],
      ['free-fire-diamonds','Free Fire Diamonds','شحن ألعاب','جواهر Free Fire.',10000,'🔥',[['player_id','Player ID']]],
      ['roblox-robux','Roblox Robux','شحن ألعاب','بطاقات ورصيد Roblox.',12000,'🧱',[['username','اسم المستخدم']]],
      ['valorant-points','Valorant Points','شحن ألعاب','نقاط Valorant.',20000,'⚡',[['riot_id','Riot ID'],['region','المنطقة']]],
      ['fc-points','FC Points','شحن ألعاب','نقاط EA SPORTS FC.',18000,'⚽',[['platform','المنصة'],['account_id','Account ID']]],
      ['steam-wallet','Steam Wallet','بطاقات رقمية','بطاقات محفظة Steam.',25000,'🎮',[['region','منطقة البطاقة']]],
      ['playstation','PlayStation Store','بطاقات رقمية','بطاقات PlayStation Store.',30000,'🕹️',[['region','منطقة الحساب']]],
      ['google-play','Google Play','بطاقات رقمية','بطاقات Google Play.',15000,'▶️',[['region','منطقة البطاقة']]],
      ['apple-gift','Apple Gift Card','بطاقات رقمية','بطاقات Apple Gift Card.',20000,'🍎',[['region','منطقة البطاقة']]],
      ['tiktok-coins','TikTok Coins','خدمات رقمية','طلب رصيد TikTok.',10000,'🎵',[['username','اسم المستخدم']]],
      ['discord-nitro','Discord Nitro','خدمات رقمية','اشتراك Discord Nitro.',35000,'💬',[['discord_user','Discord username']]],
      ['spotify','Spotify Premium','خدمات رقمية','اشتراك Spotify.',22000,'🎧',[['email','البريد المرتبط بالحساب']]]
    ];
    for (const [slug,name,category,description,price,emoji,fields] of products) {
      await pool.query('INSERT INTO products(slug,name,category,description,price_piasters,emoji,fields) VALUES($1,$2,$3,$4,$5,$6,$7)', [slug,name,category,description,price,emoji,JSON.stringify(fields)]);
    }
  }
  if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    const { rows: admins } = await pool.query("SELECT id FROM users WHERE role='admin' LIMIT 1");
    if (!admins.length) {
      const { hash } = await import('@node-rs/argon2');
      const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
      const passwordHash = await hash(process.env.ADMIN_PASSWORD);
      const created = await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin') ON CONFLICT(email) DO NOTHING RETURNING id", [process.env.ADMIN_NAME || 'Store Admin',email,passwordHash]);
      if (!created.rowCount) {
        const existing = await pool.query('SELECT role FROM users WHERE email=$1', [email]);
        if (existing.rows[0]?.role !== 'admin') throw new Error('ADMIN_EMAIL already belongs to a customer. Use a new unused admin email before first deployment.');
      }
    }
  }
  await pool.query("DELETE FROM sessions WHERE expires_at < NOW()");
}
