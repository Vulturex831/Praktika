const crypto = require('crypto');
const bcrypt = require('bcrypt');

function normalize(value) {
  if (typeof value !== 'string' || !/^[+\d\s()-]+$/.test(value)) return null;
  let digits = value.replace(/\D/g, '');
  if (digits.length === 11 && digits.startsWith('8')) digits = '7' + digits.slice(1);
  return /^7\d{10}$/.test(digits) ? '+' + digits : null;
}

function installPhoneAuth(app, pool, limiter, setCookie, secret) {
  const enabled = (_req, res, next) => {
    if (process.env.NODE_ENV !== 'development' || process.env.SMS_PROVIDER !== 'mock') return res.status(503).json({error:'Тестовая авторизация отключена'});
    next();
  };
  const hash = (phone, code) => crypto.createHmac('sha256', secret).update(`${phone}:${code}`).digest('hex');
  const safe = 'id, first_name, last_name, email, phone, role, status, created_at';
  app.post('/api/auth/phone/send', enabled, limiter, async (req,res) => {
    const phone = normalize(req.body.phone);
    if (!phone) return res.status(400).json({error:'Введите номер в формате +7XXXXXXXXXX'});
    const code = String(crypto.randomInt(100000, 1000000));
    const result = await pool.query(`INSERT INTO phone_codes(phone,code_hash,expires_at) VALUES($1,$2,NOW()+INTERVAL '5 minutes')
      ON CONFLICT(phone) DO UPDATE SET code_hash=EXCLUDED.code_hash,expires_at=EXCLUDED.expires_at,sent_at=NOW(),attempts=0,consumed=FALSE
      WHERE phone_codes.sent_at <= NOW()-INTERVAL '60 seconds' RETURNING phone`, [phone,hash(phone,code)]);
    if (!result.rowCount) return res.status(429).json({error:'Повторите запрос через 60 секунд'});
    console.log(`[MEKEN TEST SMS] ${phone}: ${code}`);
    res.json({message:'Тестовый код выведен в терминале сервера'});
  });
  for (const mode of ['login','register']) app.post('/api/auth/phone/'+mode, enabled, limiter, async (req,res) => {
    const phone = normalize(req.body.phone), code = req.body.code;
    if (!phone || typeof code !== 'string' || !/^\d{6}$/.test(code)) return res.status(400).json({error:'Проверьте телефон и код'});
    const {first_name,last_name,email} = req.body;
    if (mode==='register' && req.body.legal_consent !== '2026-12-14') return res.status(400).json({error:'Примите правила и политику конфиденциальности'});
    if (mode==='register' && (![first_name,last_name].every(v=>typeof v==='string'&&v.trim().length>=2&&v.trim().length<=100) || typeof email!=='string'||email.length>255||!/^\S+@\S+\.\S+$/.test(email))) return res.status(400).json({error:'Проверьте имя, фамилию и email'});
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const {rows} = await client.query('SELECT *, expires_at > NOW() AS valid FROM phone_codes WHERE phone=$1 FOR UPDATE',[phone]);
      const entry=rows[0];
      if (!entry || !entry.valid || entry.consumed || entry.attempts>=5) { await client.query('ROLLBACK'); return res.status(400).json({error:'Запросите новый код'}); }
      if (entry.code_hash!==hash(phone,code)) { await client.query('UPDATE phone_codes SET attempts=attempts+1 WHERE phone=$1',[phone]); await client.query('COMMIT'); return res.status(400).json({error:'Неверный код'}); }
      await client.query('UPDATE phone_codes SET consumed=TRUE WHERE phone=$1',[phone]);
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))',[phone]);
      const found=await client.query(`SELECT ${safe} FROM users WHERE regexp_replace(phone,'[^0-9]','','g') IN ($1,$2)`,[phone.slice(1),'8'+phone.slice(2)]);
      let user=found.rows[0];
      if (found.rowCount>1 || (user && (user.role!=='USER'||user.status!=='ACTIVE'))) { await client.query('COMMIT'); return res.status(403).json({error:'Вход недоступен. Обратитесь к администратору'}); }
      if (mode==='login' && !user) { await client.query('COMMIT'); return res.status(404).json({error:'Аккаунт не найден. Зарегистрируйтесь'}); }
      if (mode==='register') {
        if (user) { await client.query('COMMIT'); return res.status(409).json({error:'Номер уже зарегистрирован'}); }
        const password=await bcrypt.hash(crypto.randomBytes(32).toString('hex'),12);
        const inserted=await client.query(`INSERT INTO users(first_name,last_name,email,phone,password_hash,legal_accepted_at,legal_version) VALUES($1,$2,$3,$4,$5,NOW(),$6) RETURNING ${safe}`,[first_name.trim(),last_name.trim(),email.trim().toLowerCase(),phone,password,'2026-12-14']);
        user=inserted.rows[0];
      }
      await client.query('COMMIT');
      setCookie(res,user); res.json({message:mode==='login'?'Вход выполнен':'Регистрация выполнена',user});
    } catch(e) { await client.query('ROLLBACK'); if(e.code==='23505') return res.status(409).json({error:'Email уже зарегистрирован'}); throw e; } finally {client.release();}
  });
}
module.exports={installPhoneAuth,normalize};
