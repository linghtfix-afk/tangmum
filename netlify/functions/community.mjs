import { getStore } from '@netlify/blobs';
import { createHmac, randomUUID, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

const reply = (data, status = 200, cookie) => new Response(JSON.stringify(data), {
  status, headers: {'content-type':'application/json; charset=utf-8','cache-control':'no-store',
    'x-content-type-options':'nosniff', ...(cookie ? {'set-cookie':cookie} : {})}
});
const fail = (message, status = 400) => reply({ok:false,error:message},status);
const tidy = (value, max = 1000) => String(value ?? '').trim().slice(0,max + 1);
const validUrl = value => {
  const raw = tidy(value,500);
  if (!raw) return '';
  try { const url = new URL(raw); if (url.protocol === 'https:' || url.protocol === 'http:') return url.href; } catch {}
  throw new Error('ลิงก์ต้องขึ้นต้นด้วย https:// หรือ http://');
};
const mac = (secret, value) => createHmac('sha256',secret).update(value).digest('base64url');
const cookie = (value,maxAge) => `tm_session=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const store = name => getStore({name,consistency:'strong'});
const read = (s,key) => s.get(key,{type:'json',consistency:'strong'});
const safePost = post => { const {ownerId,...publicPost} = post; return publicPost; };
const nowThai = () => new Intl.DateTimeFormat('th-TH-u-ca-gregory',{timeZone:'Asia/Bangkok',day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date()).replace(',','');
function session(request, secret) {
  const token = (request.headers.get('cookie') || '').match(/(?:^|;\s*)tm_session=([^;]+)/)?.[1];
  if (!token) return null;
  const [id,expiry,signature] = token.split('.');
  if (!id || !expiry || !signature || Number(expiry) < Date.now()) return null;
  const expected = mac(secret,`${id}.${expiry}`);
  if (signature.length !== expected.length || !timingSafeEqual(Buffer.from(signature),Buffer.from(expected))) return null;
  return id;
}
async function legacy(action, input, secret) {
  const url = process.env.GAS_URL;
  if (!url || !/^https:\/\/script\.google\.com\/macros\/s\/.+\/exec$/.test(url)) throw new Error('ยังไม่ได้ตั้งค่า Google Apps Script');
  const upstream = await fetch(url,{method:'POST',headers:{'content-type':'text/plain; charset=utf-8'},body:JSON.stringify({secret,action,postId:input.postId,nickname:input.nickname,body:input.body,clientKey:input.clientKey}),redirect:'follow',signal:AbortSignal.timeout(20000)});
  const result = await upstream.json();
  if (!result.ok) throw new Error(result.error || 'เชื่อมต่อข้อมูลเดิมไม่สำเร็จ');
  return result;
}
async function all(storeRef) {
  const {blobs} = await storeRef.list();
  return (await Promise.all(blobs.map(item => read(storeRef,item.key)))).filter(Boolean);
}
export default async request => {
  if (request.method !== 'POST') return fail('Method not allowed',405);
  const secret = process.env.GAS_SECRET;
  if (!secret) return fail('ยังไม่ได้ตั้งค่า GAS_SECRET',500);
  const origin = request.headers.get('origin');
  if (origin && origin !== new URL(request.url).origin) return fail('คำขอจากเว็บไซต์อื่นถูกปฏิเสธ',403);
  let input; try { const raw = await request.text(); if(raw.length > 10000) return fail('ข้อมูลมีขนาดใหญ่เกินไป',413); input=JSON.parse(raw); } catch { return fail('ข้อมูลไม่ถูกต้อง'); }
  const action = input.action;
  const users = store('tm-users'); const posts = store('tm-posts'); const replies = store('tm-replies');
  const userId = session(request,secret);
  const ip = request.headers.get('x-nf-client-connection-ip') || (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || 'unknown';
  input.clientKey = createHmac('sha256',secret).update(ip).digest('hex').slice(0,40);
  try {
    if (action === 'register' || action === 'login') {
      const username = tidy(input.username,32);
      const key = username.toLocaleLowerCase('en-US');
      const password = String(input.password || '');
      if (!/^[\p{L}\p{N}_ .-]{3,32}$/u.test(username) || password.length < 10 || password.length > 128) return fail('ชื่อผู้ใช้ต้องยาว 3–32 ตัวอักษร และรหัสผ่านอย่างน้อย 10 ตัว');
      const existing = await read(users,key);
      if (action === 'register' && existing) return fail('ชื่อผู้ใช้นี้ถูกใช้แล้ว',409);
      if (action === 'login' && !existing) return fail('ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง',401);
      if (action === 'register') {
        const salt=randomBytes(16).toString('hex');
        const record={id:randomUUID(),username,salt,hash:scryptSync(password,salt,64).toString('hex')};
        await users.setJSON(key,record);
        const expiry=Date.now()+30*86400000;
        return reply({ok:true,user:{id:record.id,username}},200,cookie(`${record.id}.${expiry}.${mac(secret,`${record.id}.${expiry}`)}`,30*86400));
      }
      const actual=scryptSync(password,existing.salt,64);
      if (!timingSafeEqual(actual,Buffer.from(existing.hash,'hex'))) return fail('ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง',401);
      const expiry=Date.now()+30*86400000;
      return reply({ok:true,user:{id:existing.id,username:existing.username}},200,cookie(`${existing.id}.${expiry}.${mac(secret,`${existing.id}.${expiry}`)}`,30*86400));
    }
    if (action === 'logout') return reply({ok:true},200,cookie('',0));
    if (action === 'me') {
      if (!userId) return reply({ok:true,user:null});
      const found=(await all(users)).find(u=>u.id===userId);
      return reply({ok:true,user:found?{id:found.id,username:found.username}:null});
    }
    if (action === 'list') {
      const [original,newPosts]=await Promise.all([legacy('list',input,secret),all(posts)]);
      return reply({ok:true,posts:[...newPosts.map(post=>({...safePost(post),editable:post.ownerId===userId&&!!userId})),...(original.posts||[])].sort((a,b)=>(b.createdMs||0)-(a.createdMs||0))});
    }
    if (action === 'replies') {
      const postId=tidy(input.postId,80);
      if (postId.startsWith('tm-')) return reply({ok:true,replies:(await all(replies)).filter(r=>r.postId===postId).sort((a,b)=>a.createdMs-b.createdMs)});
      return reply(await legacy('replies',input,secret));
    }
    if (action === 'reply') {
      const postId=tidy(input.postId,80);
      if (!postId.startsWith('tm-')) return reply(await legacy('reply',input,secret));
      const post=await read(posts,postId); if(!post) return fail('ไม่พบหัวข้อนี้',404);
      const body=tidy(input.body,1000); if(body.length<2||body.length>1000) return fail('คำตอบต้องยาว 2–1,000 ตัวอักษร');
      const nickname=tidy(input.nickname,32)||'ผู้ใช้นิรนาม';
      const record={id:randomUUID(),postId,createdAt:nowThai(),createdMs:Date.now(),nickname,body};
      await replies.setJSON(record.id,record);post.replyCount=(post.replyCount||0)+1;await posts.setJSON(postId,post);
      return reply({ok:true});
    }
    if (action === 'add' || action === 'edit') {
      if (!userId) return fail('กรุณาเข้าสู่ระบบก่อนเผยแพร่หรือแก้ไขหัวข้อ',401);
      const title=tidy(input.title,150),body=tidy(input.body,1000),category=tidy(input.category,40),link=validUrl(input.link);
      if(title.length<5||title.length>150||body.length<20||body.length>1000||!['สังคม','การศึกษา','เทคโนโลยี','สิ่งแวดล้อม','ชีวิตประจำวัน'].includes(category)) return fail('กรุณาตรวจหัวข้อ หมวดหมู่ และข้อความอีกครั้ง');
      if (action === 'edit') {
        const id=tidy(input.postId,80),post=await read(posts,id);
        if(!post) return fail('หัวข้อนี้สร้างก่อนมีระบบบัญชี จึงแก้ไขผ่านบัญชีไม่ได้',404);
        if(post.ownerId!==userId) return fail('แก้ไขได้เฉพาะหัวข้อของบัญชีคุณ',403);
        Object.assign(post,{title,body,category,link,editedAt:nowThai()});await posts.setJSON(id,post);
        return reply({ok:true,post:{...safePost(post),editable:true}});
      }
      const usersList=await all(users),owner=usersList.find(u=>u.id===userId);
      if(!owner) return fail('กรุณาเข้าสู่ระบบอีกครั้ง',401);
      const post={id:`tm-${randomUUID()}`,ownerId:userId,nickname:owner.username,title,body,category,link,createdAt:nowThai(),createdMs:Date.now(),replyCount:0};
      await posts.setJSON(post.id,post);return reply({ok:true,post:{...safePost(post),editable:true}});
    }
    return fail('คำสั่งไม่ถูกต้อง');
  } catch(error) {return fail(error.message||'ระบบขัดข้อง กรุณาลองอีกครั้ง',500);}
};
