import { Pool } from "pg";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { randomUUID } from "node:crypto";

if (!process.env.DATABASE_URL || !process.env.NEON_AUTH_BASE_URL || !process.env.NEON_AUTH_JWKS_URL) {
  throw new Error("Missing server environment variables");
}
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 4, idleTimeoutMillis: 10000 });
const issuer = new URL(process.env.NEON_AUTH_BASE_URL).origin;
const jwks = createRemoteJWKSet(new URL(process.env.NEON_AUTH_JWKS_URL));

function send(res, status, data) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(data));
}
async function body(req) {
  if (req.body && typeof req.body === "object") return req.body;
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => { raw += chunk; if (raw.length > 600000) reject(new Error("Body too large")); });
    req.on("end", () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error("Invalid JSON")); } });
    req.on("error", reject);
  });
}
async function identity(req) {
  const h = req.headers.authorization || "";
  if (!h.startsWith("Bearer ")) return null;
  const verified = await jwtVerify(h.slice(7), jwks, { algorithms: ["EdDSA"], issuer, audience: issuer });
  const p = verified.payload;
  if (!p.sub || !p.email) return null;
  return { id: String(p.sub), email: String(p.email).toLowerCase(), name: String(p.name || p.email) };
}
async function bootstrapFirstAdmin(person) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE public.app_users IN EXCLUSIVE MODE");
    const appUsers = await client.query("SELECT count(*)::int AS count FROM public.app_users");
    if (Number(appUsers.rows[0]?.count) !== 0) {
      await client.query("COMMIT");
      return false;
    }

    // Only the single, already-created Neon Auth account may claim the empty app.
    // This prevents later public sign-ups from becoming administrators.
    const authUsers = await client.query(
      'SELECT id,email,name FROM neon_auth."user" ORDER BY "createdAt" LIMIT 2'
    );
    const first = authUsers.rows[0];
    if (
      authUsers.rows.length !== 1 ||
      !first ||
      String(first.id) !== person.id ||
      String(first.email || "").toLowerCase() !== person.email
    ) {
      await client.query("COMMIT");
      return false;
    }

    await client.query(
      "INSERT INTO public.app_users(auth_user_id,email,full_name,role,is_active) VALUES($1,$2,$3,'admin',true)",
      [person.id, person.email, String(first.name || person.name).slice(0, 200)]
    );
    await client.query("COMMIT");
    return true;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function getUser(req) {
  const person = await identity(req);
  if (!person) return { status: 401, error: "Connexion requise" };
  let result = await pool.query("SELECT auth_user_id,email,full_name,role,is_active FROM public.app_users WHERE auth_user_id=$1", [person.id]);
  let user = result.rows[0];
  if (!user) {
    result = await pool.query("UPDATE public.app_users SET auth_user_id=$1,updated_at=now() WHERE email=$2 AND auth_user_id LIKE 'pending:%' AND is_active=true RETURNING auth_user_id,email,full_name,role,is_active", [person.id, person.email]);
    user = result.rows[0];
  }
  if (!user || !user.is_active) return { status: 403, error: "Accès non autorisé. Demandez à l'administrateur de créer votre compte.", person };
  return { person, user };
}
const hasRole = (user, roles) => roles.includes(user.role);
const num = (v, fallback=0) => Number.isFinite(Number(v)) ? Number(v) : fallback;
const dateOnly = v => /^\d{4}-\d{2}-\d{2}$/.test(String(v || "").slice(0,10)) ? String(v).slice(0,10) : null;
const quantity = o => Math.max(.001, num(o.quantity, Number.parseFloat(String(o.qty || "")) || 1));
const unit = o => String(o.unit || (String(o.qty || "").includes("m²") ? "m²" : "travail")).slice(0,40);

async function loadSnapshot(user) {
  const financeAllowed = hasRole(user, ["admin","manager","cashier"]);
  const stockAllowed = hasRole(user, ["admin","manager","stock_manager"]);
  const salesAllowed = hasRole(user, ["admin","manager","commercial"]);
  const allAllowed = hasRole(user, ["admin","manager"]);
  const results = await Promise.all([
    pool.query("SELECT id,name,phone,email,customer_type FROM public.customers ORDER BY id"),
    pool.query("SELECT o.id,o.order_number,c.name AS client,o.title,o.description,o.quantity,o.unit,o.currency,o.total_amount,o.status,o.due_date,o.priority,o.width_mm,o.height_mm,o.material,o.finishing,o.print_side,o.color_mode,o.delivery_method,o.production_notes,COALESCE(p.paid,0) AS paid FROM public.orders o LEFT JOIN public.customers c ON c.id=o.customer_id LEFT JOIN (SELECT order_id,SUM(amount) AS paid FROM public.order_payments GROUP BY order_id) p ON p.order_id=o.id ORDER BY o.created_at DESC"),
    allAllowed ? pool.query("SELECT id,full_name,phone,role,is_active FROM public.employees ORDER BY id") : Promise.resolve({rows:[]}),
    stockAllowed ? pool.query("SELECT id,name,category,quantity,unit,minimum_quantity,unit_cost,currency,sku,location FROM public.inventory_items ORDER BY id") : Promise.resolve({rows:[]}),
    financeAllowed ? pool.query("SELECT id,transaction_type,label,amount,currency,category,reference,created_at FROM public.finance_transactions ORDER BY created_at DESC") : Promise.resolve({rows:[]}),
    stockAllowed ? pool.query("SELECT id,name,phone,email,address FROM public.suppliers ORDER BY id") : Promise.resolve({rows:[]}),
    salesAllowed ? pool.query("SELECT q.id,q.quote_number,c.name AS customer,q.title,q.description,q.quantity,q.unit,q.currency,q.subtotal,q.discount_amount,q.total_amount,q.status,q.valid_until,q.created_at FROM public.quotes q LEFT JOIN public.customers c ON c.id=q.customer_id ORDER BY q.created_at DESC") : Promise.resolve({rows:[]}),
    salesAllowed ? pool.query("SELECT id,delivery_number,order_id,delivery_method,recipient,phone,address,delivery_status,delivery_fee,currency,delivered_at FROM public.deliveries ORDER BY created_at DESC") : Promise.resolve({rows:[]}),
    stockAllowed ? pool.query("SELECT id,item_id,movement_type,quantity,reason,order_id,created_at FROM public.stock_movements ORDER BY created_at DESC LIMIT 500") : Promise.resolve({rows:[]}),
    (allAllowed || ["designer","operator"].includes(user.role)) ? pool.query("SELECT id,order_id,task_title,department,assigned_employee_id,status,estimated_minutes,actual_minutes,instructions,notes,started_at,completed_at FROM public.production_tasks ORDER BY sequence_no,created_at DESC") : Promise.resolve({rows:[]})
  ]);
  return {
    clients: results[0].rows.map(x => ({id:Number(x.id),name:x.name,phone:x.phone||"",email:x.email||"",type:x.customer_type||"Particulier"})),
    orders: results[1].rows.map(x => ({id:Number(x.id),orderNumber:x.order_number,client:x.client||"",work:x.title,description:x.description||"",qty:String(x.quantity)+" "+(x.unit||""),quantity:Number(x.quantity),unit:x.unit,total:Number(x.total_amount),paid:Number(x.paid),currency:x.currency.trim(),status:x.status,date:x.due_date?String(x.due_date).slice(0,10):"",priority:x.priority||"Normale",widthMm:x.width_mm?Number(x.width_mm):null,heightMm:x.height_mm?Number(x.height_mm):null,material:x.material||"",finishing:x.finishing||"",printSide:x.print_side||"",colorMode:x.color_mode||"",deliveryMethod:x.delivery_method||"",productionNotes:x.production_notes||""})),
    agents: results[2].rows.map(x => ({id:Number(x.id),name:x.full_name,phone:x.phone||"",role:x.role,active:x.is_active?"Actif":"Inactif"})),
    stock: results[3].rows.map(x => ({id:Number(x.id),name:x.name,category:x.category||"",qty:Number(x.quantity),unit:x.unit,min:Number(x.minimum_quantity),cost:Number(x.unit_cost||0),currency:(x.currency||"USD").trim(),sku:x.sku||"",location:x.location||""})),
    finance: results[4].rows.map(x => ({id:Number(x.id),type:x.transaction_type,label:x.label,amount:Number(x.amount),currency:x.currency.trim(),category:x.category||"",reference:x.reference||"",date:new Date(x.created_at).toISOString().slice(0,10)})),
    suppliers: results[5].rows.map(x => ({id:Number(x.id),name:x.name,phone:x.phone||"",email:x.email||"",address:x.address||"",due:0,currency:"USD"})),
    quotes: results[6].rows.map(x => ({id:Number(x.id),number:x.quote_number,customer:x.customer||"",title:x.title,description:x.description||"",quantity:Number(x.quantity),unit:x.unit,unitPrice:Number(x.subtotal)/Math.max(Number(x.quantity),1),subtotal:Number(x.subtotal),discount:Number(x.discount_amount),total:Number(x.total_amount),currency:x.currency.trim(),validUntil:x.valid_until?String(x.valid_until).slice(0,10):"",status:x.status,createdAt:x.created_at})),
    deliveries: results[7].rows.map(x => ({id:Number(x.id),number:x.delivery_number,orderId:Number(x.order_id),recipient:x.recipient,phone:x.phone||"",method:x.delivery_method,fee:Number(x.delivery_fee),currency:x.currency.trim(),address:x.address||"",status:x.delivery_status,deliveredAt:x.delivered_at||null})),
    stockMovements: results[8].rows.map(x => ({id:Number(x.id),itemId:Number(x.item_id),type:x.movement_type,quantity:Number(x.quantity),reason:x.reason||"",orderId:x.order_id?Number(x.order_id):null,date:x.created_at})),
    productionTasks: results[9].rows.map(x => ({id:Number(x.id),orderId:Number(x.order_id),title:x.task_title||x.department||"Opération",department:x.department||"",employeeId:x.assigned_employee_id?Number(x.assigned_employee_id):null,status:x.status,estimatedMinutes:x.estimated_minutes||null,actualMinutes:x.actual_minutes||null,instructions:x.instructions||"",notes:x.notes||"",startedAt:x.started_at||null,completedAt:x.completed_at||null}))
  };
}

async function syncData(user, person, data) {
  if (!data || typeof data !== "object") throw new Error("Snapshot invalide");
  const admin = hasRole(user, ["admin","manager"]);
  const sales = admin || user.role === "commercial";
  const cashier = admin || user.role === "cashier";
  const stock = admin || user.role === "stock_manager";
  const production = admin || ["designer","operator"].includes(user.role);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const customers = Array.isArray(data.clients) ? data.clients.slice(0,1000) : [];
    if (sales) for (const c of customers) {
      const id=num(c.id); if (!id || !c.name) continue;
      await client.query("INSERT INTO public.customers(id,name,phone,email,customer_type) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,phone=EXCLUDED.phone,email=EXCLUDED.email,customer_type=EXCLUDED.customer_type",
        [id,String(c.name).slice(0,200),String(c.phone||"").slice(0,80),String(c.email||"").slice(0,254),String(c.type||"Particulier").slice(0,50)]);
    }
    const orders = Array.isArray(data.orders) ? data.orders.slice(0,2000) : [];
    if (sales) for (const o of orders) {
      const id=num(o.id); if (!id || !o.work) continue;
      const customer = customers.find(c => c.name === o.client);
      let customerId = customer ? num(customer.id) : null;
      if (!customerId) { const found=await client.query("SELECT id FROM public.customers WHERE name=$1 ORDER BY id LIMIT 1",[String(o.client||"")]); customerId=found.rows[0]?.id||null; }
      await client.query("INSERT INTO public.orders(id,order_number,customer_id,title,description,quantity,unit,currency,total_amount,status,due_date,priority,width_mm,height_mm,material,finishing,print_side,color_mode,delivery_method,production_notes,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21) ON CONFLICT(id) DO UPDATE SET order_number=EXCLUDED.order_number,customer_id=EXCLUDED.customer_id,title=EXCLUDED.title,description=EXCLUDED.description,quantity=EXCLUDED.quantity,unit=EXCLUDED.unit,currency=EXCLUDED.currency,total_amount=EXCLUDED.total_amount,status=EXCLUDED.status,due_date=EXCLUDED.due_date,priority=EXCLUDED.priority,width_mm=EXCLUDED.width_mm,height_mm=EXCLUDED.height_mm,material=EXCLUDED.material,finishing=EXCLUDED.finishing,print_side=EXCLUDED.print_side,color_mode=EXCLUDED.color_mode,delivery_method=EXCLUDED.delivery_method,production_notes=EXCLUDED.production_notes,updated_at=now()",
        [id,String(o.orderNumber||o.id).slice(0,80),customerId,String(o.work).slice(0,200),String(o.description||"").slice(0,3000),quantity(o),unit(o),String(o.currency||"USD").slice(0,3),Math.max(0,num(o.total)),String(o.status||"En attente").slice(0,50),dateOnly(o.date),String(o.priority||"Normale").slice(0,30),o.widthMm==null?null:Math.max(0,num(o.widthMm)),o.heightMm==null?null:Math.max(0,num(o.heightMm)),String(o.material||"").slice(0,150),String(o.finishing||"").slice(0,300),String(o.printSide||"").slice(0,40),String(o.colorMode||"").slice(0,40),String(o.deliveryMethod||"").slice(0,100),String(o.productionNotes||"").slice(0,3000),person.id]);
      const paid=Math.max(0,num(o.paid));
      if(paid>0) await client.query("INSERT INTO public.order_payments(order_id,amount,currency,payment_method,reference) VALUES($1,$2,$3,'ODIM-SNAPSHOT','legacy-app-sync') ON CONFLICT(order_id) WHERE payment_method='ODIM-SNAPSHOT' DO UPDATE SET amount=EXCLUDED.amount,currency=EXCLUDED.currency,reference=EXCLUDED.reference",
        [id,Math.min(paid,Math.max(0,num(o.total))),String(o.currency||"USD").slice(0,3)]);
    }
    if (production && !sales) for (const o of orders) {
      const id=num(o.id); if (!id) continue;
      await client.query("UPDATE public.orders SET status=$2,production_notes=$3,updated_at=now() WHERE id=$1",[id,String(o.status||"En attente").slice(0,50),String(o.productionNotes||"").slice(0,3000)]);
    }
    if (admin) {
      const employees=Array.isArray(data.agents)?data.agents.slice(0,500):[];
      for(const e of employees){const id=num(e.id);if(!id||!e.name)continue;await client.query("INSERT INTO public.employees(id,full_name,phone,role,is_active) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET full_name=EXCLUDED.full_name,phone=EXCLUDED.phone,role=EXCLUDED.role,is_active=EXCLUDED.is_active",[id,String(e.name).slice(0,200),String(e.phone||"").slice(0,80),String(e.role||"Employé").slice(0,60),e.active!=="Inactif"]);}
    }
    if (cashier) {
      const finance=Array.isArray(data.finance)?data.finance.slice(0,2000):[];
      for(const f of finance){const id=num(f.id);if(!id||!f.label||num(f.amount)<=0)continue;await client.query("INSERT INTO public.finance_transactions(id,transaction_type,label,amount,currency,category,reference) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO UPDATE SET transaction_type=EXCLUDED.transaction_type,label=EXCLUDED.label,amount=EXCLUDED.amount,currency=EXCLUDED.currency,category=EXCLUDED.category,reference=EXCLUDED.reference",[id,f.type==="Dépense"?"Dépense":"Recette",String(f.label).slice(0,200),num(f.amount),String(f.currency||"USD").slice(0,3),String(f.category||"").slice(0,100),String(f.reference||"").slice(0,100)]);}
    }
    if (stock) {
      const items=Array.isArray(data.stock)?data.stock.slice(0,2000):[];
      for(const s of items){const id=num(s.id);if(!id||!s.name)continue;await client.query("INSERT INTO public.inventory_items(id,name,category,quantity,unit,minimum_quantity,unit_cost,currency,sku,location) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,category=EXCLUDED.category,quantity=EXCLUDED.quantity,unit=EXCLUDED.unit,minimum_quantity=EXCLUDED.minimum_quantity,unit_cost=EXCLUDED.unit_cost,currency=EXCLUDED.currency,sku=EXCLUDED.sku,location=EXCLUDED.location",[id,String(s.name).slice(0,200),String(s.category||"").slice(0,100),Math.max(0,num(s.qty)),String(s.unit||"pièce").slice(0,40),Math.max(0,num(s.min)),Math.max(0,num(s.cost)),String(s.currency||"USD").slice(0,3),String(s.sku||"").slice(0,80)||null,String(s.location||"").slice(0,120)||null]);}
      const suppliers=Array.isArray(data.suppliers)?data.suppliers.slice(0,500):[];
      for(const s of suppliers){const id=num(s.id);if(!id||!s.name)continue;await client.query("INSERT INTO public.suppliers(id,name,phone,email,address) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,phone=EXCLUDED.phone,email=EXCLUDED.email,address=EXCLUDED.address",[id,String(s.name).slice(0,200),String(s.phone||"").slice(0,80),String(s.email||"").slice(0,254),String(s.address||"").slice(0,500)]);}
    }
    if (stock) {
      const movements=Array.isArray(data.stockMovements)?data.stockMovements.slice(-2000):[];
      for(const m of movements){const id=num(m.id),itemId=num(m.itemId),qty=Math.abs(num(m.quantity));if(!id||!itemId||qty<=0)continue;const type=m.type==="Entrée"?"Entrée":m.type==="Ajustement"?"Ajustement":"Sortie";await client.query("INSERT INTO public.stock_movements(id,item_id,movement_type,quantity,reason,order_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING",[id,itemId,type,qty,String(m.reason||"Mouvement de stock").slice(0,500),m.orderId?num(m.orderId):null]);}
    }
    if (production || admin) {
      const tasks=Array.isArray(data.productionTasks)?data.productionTasks.slice(0,3000):[];
      for(const t of tasks){const id=num(t.id),orderId=num(t.orderId);if(!id||!orderId||!t.title)continue;await client.query("INSERT INTO public.production_tasks(id,order_id,task_title,department,assigned_employee_id,status,estimated_minutes,actual_minutes,instructions,notes,started_at,completed_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(id) DO UPDATE SET task_title=EXCLUDED.task_title,department=EXCLUDED.department,assigned_employee_id=EXCLUDED.assigned_employee_id,status=EXCLUDED.status,estimated_minutes=EXCLUDED.estimated_minutes,actual_minutes=EXCLUDED.actual_minutes,instructions=EXCLUDED.instructions,notes=EXCLUDED.notes,started_at=EXCLUDED.started_at,completed_at=EXCLUDED.completed_at",[id,orderId,String(t.title).slice(0,200),String(t.department||"").slice(0,100),t.employeeId?num(t.employeeId):null,String(t.status||"En attente").slice(0,50),t.estimatedMinutes?num(t.estimatedMinutes):null,t.actualMinutes?num(t.actualMinutes):null,String(t.instructions||"").slice(0,2000),String(t.notes||"").slice(0,2000),t.startedAt?new Date(t.startedAt):null,t.completedAt?new Date(t.completedAt):null]);}
    }
    if (sales) {
      const quotes=Array.isArray(data.quotes)?data.quotes.slice(0,1000):[];
      for(const q of quotes){const id=num(q.id);if(!id||!q.title)continue;let customerId=customers.find(c=>c.name===q.customer)?.id||null;if(!customerId){const r=await client.query("SELECT id FROM public.customers WHERE name=$1 ORDER BY id LIMIT 1",[String(q.customer||"")]);customerId=r.rows[0]?.id||null;}if(!customerId)continue;const qty=Math.max(.001,num(q.quantity,1)),subtotal=Math.max(0,num(q.subtotal,num(q.total))),discount=Math.max(0,num(q.discount)),total=Math.max(0,num(q.total));await client.query("INSERT INTO public.quotes(id,quote_number,customer_id,title,description,quantity,unit,currency,subtotal,discount_amount,total_amount,status,valid_until,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO UPDATE SET quote_number=EXCLUDED.quote_number,customer_id=EXCLUDED.customer_id,title=EXCLUDED.title,description=EXCLUDED.description,quantity=EXCLUDED.quantity,unit=EXCLUDED.unit,currency=EXCLUDED.currency,subtotal=EXCLUDED.subtotal,discount_amount=EXCLUDED.discount_amount,total_amount=EXCLUDED.total_amount,status=EXCLUDED.status,valid_until=EXCLUDED.valid_until,updated_at=now()",[id,String(q.number||("DEV-"+id)).slice(0,80),customerId,String(q.title).slice(0,200),String(q.description||"").slice(0,3000),qty,String(q.unit||"pièce").slice(0,40),String(q.currency||"USD").slice(0,3),subtotal,discount,total,String(q.status||"Brouillon").slice(0,30),dateOnly(q.validUntil),person.id]);await client.query("INSERT INTO public.quote_items(quote_id,description,quantity,unit,unit_price,line_total) VALUES($1,'Prestation principale',$2,$3,$4,$5) ON CONFLICT(quote_id,description) DO UPDATE SET quantity=EXCLUDED.quantity,unit=EXCLUDED.unit,unit_price=EXCLUDED.unit_price,line_total=EXCLUDED.line_total",[id,qty,String(q.unit||"pièce").slice(0,40),Math.max(0,num(q.unitPrice,total/qty)),total]);}
      const deliveries=Array.isArray(data.deliveries)?data.deliveries.slice(0,1000):[];
      for(const d of deliveries){const id=num(d.id),orderId=num(d.orderId);if(!id||!orderId||!d.recipient)continue;await client.query("INSERT INTO public.deliveries(id,delivery_number,order_id,delivery_method,recipient,phone,address,delivery_status,delivery_fee,currency,delivered_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(id) DO UPDATE SET delivery_number=EXCLUDED.delivery_number,order_id=EXCLUDED.order_id,delivery_method=EXCLUDED.delivery_method,recipient=EXCLUDED.recipient,phone=EXCLUDED.phone,address=EXCLUDED.address,delivery_status=EXCLUDED.delivery_status,delivery_fee=EXCLUDED.delivery_fee,currency=EXCLUDED.currency,delivered_at=EXCLUDED.delivered_at,updated_at=now()",[id,String(d.number||("LIV-"+id)).slice(0,80),orderId,String(d.method||"Retrait atelier").slice(0,100),String(d.recipient).slice(0,200),String(d.phone||"").slice(0,80),String(d.address||"").slice(0,1000),String(d.status||"À préparer").slice(0,40),Math.max(0,num(d.fee)),String(d.currency||"USD").slice(0,3),d.deliveredAt?new Date(d.deliveredAt):null,person.id]);}
    }
    await client.query("COMMIT");
  } catch(e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
}

export default async function handler(req,res) {
  const path=new URL(req.url,"https://odim.invalid").pathname.replace(/\/+$/,"");
  try {
    if(req.method==="GET"&&path==="/api/health"){await pool.query("SELECT 1");return send(res,200,{ok:true,service:"ODIM API",database:"connected"});}
    if(req.method==="GET"&&path==="/api/me"){
      const person=await identity(req);
      if(!person)return send(res,401,{error:"Connexion requise"});
      await bootstrapFirstAdmin(person);
    }
    const access=await getUser(req);
    if(access.status)return send(res,access.status,{error:access.error,needsSetup:access.status===403,email:access.person?.email});
    if(req.method==="GET"&&path==="/api/me")return send(res,200,{registered:true,user:access.user});
    if(req.method==="GET"&&path==="/api/bootstrap")return send(res,200,await loadSnapshot(access.user));
    if(req.method==="POST"&&path==="/api/snapshot"){await syncData(access.user,access.person,await body(req));return send(res,200,{ok:true,syncedAt:new Date().toISOString()});}
    if(req.method==="GET"&&path==="/api/staff"){
      if(!hasRole(access.user,["admin","manager"]))return send(res,403,{error:"Permission insuffisante"});
      const r=await pool.query("SELECT email,full_name,role,is_active,(auth_user_id LIKE 'pending:%') AS invitation_pending FROM public.app_users ORDER BY created_at");
      return send(res,200,{users:r.rows});
    }
    if(req.method==="POST"&&path==="/api/staff"){
      if(!hasRole(access.user,["admin","manager"]))return send(res,403,{error:"Permission insuffisante"});
      const input=await body(req),email=String(input.email||"").trim().toLowerCase(),name=String(input.fullName||"").trim(),role=String(input.role||"operator");
      if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!name||!["manager","commercial","designer","operator","cashier","stock_manager"].includes(role))return send(res,400,{error:"Nom, email ou rôle invalide"});
      const r=await pool.query("INSERT INTO public.app_users(auth_user_id,email,full_name,role,is_active) VALUES($1,$2,$3,$4,true) ON CONFLICT(email) DO UPDATE SET full_name=EXCLUDED.full_name,role=EXCLUDED.role,is_active=true RETURNING email,full_name,role,is_active",["pending:"+randomUUID(),email,name,role]);
      return send(res,201,{user:r.rows[0]});
    }
    return send(res,404,{error:"Route introuvable"});
  }catch(e){
    console.error("ODIM API:",e?.message||e);
    const status=e?.code==="ERR_JWT_EXPIRED"||String(e?.code||"").startsWith("ERR_JWS")?401:500;
    return send(res,status,{error:status===401?"Session expirée ou invalide":"Erreur serveur. Consultez les journaux Vercel."});
  }
}