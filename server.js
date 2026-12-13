require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const nodemailer = require("nodemailer");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const db = new Database("zk-edition.db");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS otps (
  email TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_sent INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  sender TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL,
  stars INTEGER NOT NULL CHECK(stars BETWEEN 1 AND 5),
  comment TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const sessions = new Map();
const OTP_TTL_MS = 60_000;
const adminEmail = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const gmailReady = !!(process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD);
const transporter = gmailReady ? nodemailer.createTransport({
  service: "gmail",
  auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
}) : null;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 40, standardHeaders: true, legacyHeaders: false }));

const emailOk = e => typeof e === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;
const hash = s => crypto.createHash("sha256").update(s).digest("hex");
const clean = (s, max=1000) => String(s || "").trim().slice(0, max);
function sessionFor(req) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  const session = token && sessions.get(token);
  if (!session || session.expires < Date.now()) return null;
  return session;
}
function requireUser(req,res,next) {
  const user = sessionFor(req);
  if (!user) return res.status(401).json({error:"Entre com seu Gmail para continuar."});
  req.user=user; next();
}
function requireAdmin(req,res,next) {
  const user=sessionFor(req);
  if (!user || !user.admin) return res.status(403).json({error:"Acesso restrito ao administrador."});
  req.user=user; next();
}

app.post("/api/auth/send-code", async (req,res) => {
  const email=clean(req.body.email,254).toLowerCase();
  if (!emailOk(email)) return res.status(400).json({error:"Digite um Gmail válido."});
  if (!transporter) return res.status(503).json({error:"O envio de email ainda não foi configurado pelo administrador."});
  const now=Date.now();
  const old=db.prepare("SELECT last_sent FROM otps WHERE email=?").get(email);
  if (old && now-old.last_sent<30_000) return res.status(429).json({error:"Aguarde 30 segundos para pedir outro código."});
  const code=String(crypto.randomInt(0,10000)).padStart(4,"0");
  db.prepare(`INSERT INTO otps(email,code_hash,expires_at,attempts,last_sent) VALUES(?,?,?,?,?)
    ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,last_sent=excluded.last_sent`)
    .run(email,hash(code),now+OTP_TTL_MS,0,now);
  try {
    await transporter.sendMail({
      from:`"ZK EDITION" <${process.env.GMAIL_USER}>`, to:email,
      subject:"Seu código de acesso ZK EDITION",
      text:`Seu código ZK EDITION é: ${code}\nEle expira em 1 minuto. Se você não solicitou, ignore este email.`,
      html:`<div style="font-family:Arial,sans-serif"><h2>ZK EDITION</h2><p>Seu código de acesso:</p><div style="font-size:32px;font-weight:bold;letter-spacing:8px">${code}</div><p>Ele expira em <b>1 minuto</b>.</p><p>Se você não solicitou, ignore este email.</p></div>`
    });
    res.json({ok:true,message:"Código enviado! Confira sua caixa de entrada e spam."});
  } catch(e) {
    console.error("Erro no envio de email:",e.message);
    res.status(500).json({error:"Não foi possível enviar o código. Confira a configuração do Gmail."});
  }
});

app.post("/api/auth/verify",(req,res)=>{
  const email=clean(req.body.email,254).toLowerCase(), code=clean(req.body.code,4);
  if (!emailOk(email) || !/^\d{4}$/.test(code)) return res.status(400).json({error:"Confira o Gmail e o código de 4 dígitos."});
  const row=db.prepare("SELECT * FROM otps WHERE email=?").get(email);
  if (!row) return res.status(400).json({error:"Peça um código primeiro."});
  if (Date.now()>row.expires_at) { db.prepare("DELETE FROM otps WHERE email=?").run(email); return res.status(400).json({error:"Código expirado. Peça outro."}); }
  if (row.attempts>=5) { db.prepare("DELETE FROM otps WHERE email=?").run(email); return res.status(429).json({error:"Muitas tentativas. Peça outro código."}); }
  if (hash(code)!==row.code_hash) { db.prepare("UPDATE otps SET attempts=attempts+1 WHERE email=?").run(email); return res.status(400).json({error:"Código incorreto."}); }
  db.prepare("DELETE FROM otps WHERE email=?").run(email);
  db.prepare("INSERT OR IGNORE INTO users(email) VALUES(?)").run(email);
  const token=crypto.randomBytes(32).toString("hex");
  const isAdmin=!!adminEmail && email===adminEmail;
  sessions.set(token,{email,admin:isAdmin,expires:Date.now()+7*24*60*60*1000});
  res.json({ok:true,token,email,admin:isAdmin});
});

app.get("/api/me",requireUser,(req,res)=>res.json({email:req.user.email,admin:req.user.admin}));
app.post("/api/auth/logout",requireUser,(req,res)=>{
  const token=req.headers.authorization?.replace(/^Bearer\s+/i,""); sessions.delete(token); res.json({ok:true});
});

app.get("/api/messages",requireUser,(req,res)=>{
  const rows=req.user.admin
    ? db.prepare("SELECT * FROM messages ORDER BY id ASC LIMIT 500").all()
    : db.prepare("SELECT * FROM messages WHERE email=? ORDER BY id ASC LIMIT 150").all(req.user.email);
  res.json(rows);
});
app.post("/api/messages",requireUser,(req,res)=>{
  const body=clean(req.body.body,1500);
  if(!body) return res.status(400).json({error:"Escreva uma mensagem."});
  const target=req.user.admin?clean(req.body.email,254).toLowerCase():req.user.email;
  if(!emailOk(target)) return res.status(400).json({error:"Cliente inválido."});
  if(!req.user.admin && target!==req.user.email) return res.status(403).json({error:"Acesso negado."});
  const info=db.prepare("INSERT INTO messages(email,sender,body) VALUES(?,?,?)").run(target,req.user.admin?"admin":"client",body);
  res.json({ok:true,id:info.lastInsertRowid});
});
app.post("/api/admin/seen",requireAdmin,(req,res)=>{
  const email=clean(req.body.email,254).toLowerCase();
  db.prepare("UPDATE messages SET seen=1 WHERE email=? AND sender='client'").run(email);
  res.json({ok:true});
});
app.get("/api/admin/summary",requireAdmin,(_req,res)=>res.json({
  users:db.prepare("SELECT COUNT(*) n FROM users").get().n,
  messages:db.prepare("SELECT COUNT(*) n FROM messages").get().n,
  reviews:db.prepare("SELECT COUNT(*) n FROM reviews").get().n,
  unread:db.prepare("SELECT COUNT(*) n FROM messages WHERE sender='client' AND seen=0").get().n
}));
app.get("/api/admin/users",requireAdmin,(_req,res)=>res.json(db.prepare("SELECT email,created_at FROM users ORDER BY id DESC LIMIT 300").all()));

app.get("/api/reviews",(_req,res)=>{
  res.json(db.prepare("SELECT email,stars,comment,created_at FROM reviews ORDER BY id DESC LIMIT 50").all()
    .map(r=>({...r,email:r.email.replace(/^(.{2}).*(@.*)$/,"$1***$2")})));
});
app.post("/api/reviews",requireUser,(req,res)=>{
  const stars=Number(req.body.stars), comment=clean(req.body.comment,500);
  if(!Number.isInteger(stars)||stars<1||stars>5||comment.length<3) return res.status(400).json({error:"Escolha de 1 a 5 estrelas e escreva um comentário."});
  db.prepare("INSERT INTO reviews(email,stars,comment) VALUES(?,?,?)").run(req.user.email,stars,comment);
  res.json({ok:true});
});

app.post("/api/visitor-chat",async(req,res)=>{
  const message=clean(req.body.message,1000);
  if(!message) return res.status(400).json({error:"Digite uma pergunta."});
  if(!process.env.OPENAI_API_KEY) return res.json({reply:"Olá! Sou o assistente virtual da ZK EDITION. Posso ajudar com informações sobre a empresa. Para falar diretamente com a equipe, entre na Área VIP com seu Gmail. (A inteligência artificial ainda precisa ser conectada pelo administrador.)"});
  try {
    const response=await fetch("https://api.openai.com/v1/chat/completions",{
      method:"POST",headers:{"Authorization":`Bearer ${process.env.OPENAI_API_KEY}`,"Content-Type":"application/json"},
      body:JSON.stringify({model:process.env.OPENAI_MODEL||"gpt-4o-mini",messages:[
        {role:"system",content:"Você é o assistente virtual da ZK EDITION, empresa de edição de vídeos. Responda em português brasileiro. Não invente preços, prazos ou serviços. Quando não souber, oriente a pessoa a entrar na Área VIP para falar com a equipe."},
        {role:"user",content:message}
      ]})
    });
    const data=await response.json();
    if(!response.ok) throw new Error(data.error?.message||"Falha na IA");
    res.json({reply:data.choices?.[0]?.message?.content||"Não consegui responder agora."});
  } catch(e) { console.error(e.message); res.status(502).json({error:"A IA está indisponível no momento."}); }
});

app.listen(Number(process.env.PORT||3000),()=>console.log(`ZK EDITION rodando na porta ${process.env.PORT||3000}`));
