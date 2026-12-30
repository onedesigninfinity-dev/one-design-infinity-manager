import { createAuthClient } from "@neon/auth";
import { BetterAuthVanillaAdapter } from "@neon/auth/vanilla/adapters";

const authClient = createAuthClient(import.meta.env.VITE_NEON_AUTH_URL, {
  adapter: BetterAuthVanillaAdapter({ fetchOptions: { credentials: "include" } })
});
const gate = document.getElementById("authGate");
let accessToken = null;
let syncEnabled = false;
let syncTimer = null;
let syncing = false;
let syncQueued = false;

const style = document.createElement("style");
style.textContent = [
  "#authGate{position:fixed;inset:0;z-index:9999;background:rgba(7,20,42,.96);display:flex;align-items:center;justify-content:center;padding:22px;font-family:Inter,system-ui,sans-serif}",
  ".odim-auth-card{width:min(100%,460px);background:#fff;border-radius:18px;padding:30px;box-shadow:0 22px 80px #0005;color:#17243a}",
  ".odim-auth-brand{font-weight:800;color:#102a56;letter-spacing:.5px;font-size:18px}.odim-auth-sub{color:#718096;line-height:1.55;margin:8px 0 22px}",
  ".odim-auth-card label{display:block;font-size:12px;font-weight:700;margin:13px 0 6px}.odim-auth-card input,.odim-auth-card select{width:100%;padding:12px;border:1px solid #dce4ef;border-radius:8px;font:inherit}",
  ".odim-auth-card button{border:0;border-radius:8px;padding:12px 15px;font-weight:700;cursor:pointer}.odim-auth-primary{width:100%;background:#173b73;color:#fff;margin-top:18px}.odim-auth-link{background:transparent;color:#2864c5;margin-top:12px}.odim-auth-error{color:#b42318;background:#fff0ee;padding:10px;border-radius:8px;margin-top:12px;font-size:13px}",
  "#odimSessionPill{position:fixed;right:18px;bottom:16px;z-index:80;background:#102a56;color:white;border-radius:30px;padding:8px 13px;font:12px system-ui;box-shadow:0 6px 18px #0002;display:flex;gap:10px;align-items:center}",
  "#odimSessionPill button{background:#ffffff20;color:#fff;border:0;border-radius:15px;padding:6px 9px;cursor:pointer}",
  "#odimSyncStatus{position:fixed;right:20px;bottom:64px;z-index:79;background:#fff;color:#173b73;padding:7px 12px;border-radius:9px;box-shadow:0 3px 15px #0002;font:12px system-ui;display:none}"
].join("");
document.head.appendChild(style);

function showGate(content) {
  gate.innerHTML = '<div class="odim-auth-card">' + content + '</div>';
  gate.style.display = "flex";
}
function hideGate() {
  gate.style.display = "none";
  gate.innerHTML = "";
}
function errorBox(message) {
  return '<div class="odim-auth-error">' + String(message || "Une erreur est survenue.").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])) + '</div>';
}
async function readJsonResponse(response, label = "Serveur") {
  const raw = await response.text();
  if (!raw.trim()) return {};
  try {
    return JSON.parse(raw);
  } catch {
    const contentType = response.headers.get("content-type") || "type inconnu";
    const snippet = raw
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]*>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 180);
    let responsePath = "";
    try { responsePath = response.url ? new URL(response.url).pathname : ""; } catch {}
    const redirectInfo = response.redirected ? " (redirection détectée" + (responsePath ? " vers " + responsePath : "") + ")" : "";
    throw new Error(label + " : réponse non JSON (HTTP " + response.status + ", " + contentType + ")" + redirectInfo + ". " + (snippet || "Réponse vide."));
  }
}
function authForm(mode, error) {
  const signup = mode === "signup";
  showGate(
    '<div class="odim-auth-brand">ONE DESIGN INFINITY MANAGER</div>' +
    '<p class="odim-auth-sub">' + (signup ? "Créez votre compte pour accéder à l’atelier." : "Connectez-vous à l’espace de gestion de l’imprimerie.") + '</p>' +
    '<form id="odimAuthForm">' +
    (signup ? '<label>Nom complet</label><input name="name" autocomplete="name" required>' : '') +
    '<label>Adresse e-mail</label><input name="email" type="email" autocomplete="username" required>' +
    '<label>Mot de passe</label><input name="password" type="password" minlength="8" autocomplete="' + (signup ? "new-password" : "current-password") + '" required>' +
    (error ? errorBox(error) : '') +
    '<button class="odim-auth-primary" type="submit">' + (signup ? "Créer mon compte" : "Se connecter") + '</button></form>' +
    '<button class="odim-auth-link" id="odimAuthSwitch">' + (signup ? "J’ai déjà un compte — Se connecter" : "Créer un compte utilisateur") + '</button>'
  );
  document.getElementById("odimAuthSwitch").onclick = () => authForm(signup ? "signin" : "signup");
  document.getElementById("odimAuthForm").onsubmit = async event => {
    event.preventDefault();
    const form = new FormData(event.target);
    const email = String(form.get("email")).trim().toLowerCase();
    const password = String(form.get("password"));
    const submit = event.target.querySelector("button[type=submit]");
    submit.disabled = true;
    submit.textContent = "Connexion...";
    try {
      const result = signup
        ? await authClient.signUp.email({ name: String(form.get("name")).trim(), email, password })
        : await authClient.signIn.email({ email, password });
      if (result?.error) throw new Error(result.error.message || "Authentification refusée");
      await checkSession();
    } catch (err) {
      authForm(mode, err?.message || "Impossible de se connecter.");
    }
  };
}
function setupForm(email, error) {
  showGate(
    '<div class="odim-auth-brand">Activer le premier administrateur</div>' +
    '<p class="odim-auth-sub">Le compte ' + String(email || "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])) + ' est connecté. Entrez le code de configuration initial pour créer le premier administrateur de l’imprimerie.</p>' +
    '<form id="odimSetupForm"><label>Nom complet</label><input name="fullName" required><label>Code d’activation</label><input name="setupCode" type="password" autocomplete="one-time-code" required>' +
    (error ? errorBox(error) : '') +
    '<button class="odim-auth-primary" type="submit">Activer l’administration</button></form>' +
    '<button class="odim-auth-link" id="odimLogoutSetup">Se déconnecter</button>'
  );
  document.getElementById("odimLogoutSetup").onclick = async () => { await authClient.signOut(); accessToken=null; authForm("signin"); };
  document.getElementById("odimSetupForm").onsubmit = async event => {
    event.preventDefault();
    const form = new FormData(event.target);
    try {
      const response = await fetch("/api/setup/admin", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Authorization": "Bearer " + accessToken },
        body: JSON.stringify({ fullName: form.get("fullName"), setupCode: form.get("setupCode") })
      });
      const data = await readJsonResponse(response, "Activation administrateur");
      if (!response.ok) throw new Error(data.error || "Activation impossible (HTTP " + response.status + ")");
      await startApplication();
    } catch (err) {
      setupForm(email, err.message);
    }
  };
}
async function getToken() {
  const result = await authClient.getSession();
  if (result?.error) throw result.error;
  return result?.data?.session?.token || null;
}
async function api(path, options = {}) {
  const token = await getToken();
  if (!token) throw new Error("Session expirée. Reconnectez-vous.");
  const response = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    method: options.method || "GET",
    headers: { "Authorization": "Bearer " + token, ...(options.body ? {"Content-Type":"application/json"} : {}) },
    body: options.body ? JSON.stringify(options.body) : undefined
  });
  const data = await readJsonResponse(response, "API");
  if (!response.ok) {
    const error = new Error(data.error || "Erreur API");
    error.status = response.status;
    throw error;
  }
  return data;
}
async function checkSession() {
  try {
    accessToken = await getToken();
    if (!accessToken) { authForm("signin"); return; }
    const response = await fetch("/api/me", { credentials: "same-origin", cache: "no-store", headers: { "Authorization": "Bearer " + accessToken } });
    const data = await readJsonResponse(response, "Vérification de session");
    if (response.status === 403 && data.needsSetup) { setupForm(data.email); return; }
    if (!response.ok) throw new Error(data.error || "Accès impossible");
    await startApplication(data.user);
  } catch (err) {
    if (err.status === 401) { await authClient.signOut(); accessToken=null; }
    authForm("signin", err.message);
  }
}
function addSessionControls(user) {
  let pill = document.getElementById("odimSessionPill");
  if (!pill) {
    pill = document.createElement("div");
    pill.id = "odimSessionPill";
    document.body.appendChild(pill);
  }
  const name = user?.full_name || user?.email || "Utilisateur";
  pill.innerHTML = '<span>' + String(name).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c])) + ' · ' + String(user?.role || "staff") + '</span>' + (["admin","manager"].includes(user?.role) ? '<button id="odimStaff">Accès équipe</button>' : '') + '<button id="odimLogout">Quitter</button>';
  const staffButton=document.getElementById("odimStaff");if(staffButton)staffButton.onclick=openStaffPanel;
  document.getElementById("odimLogout").onclick = async () => {
    await authClient.signOut();
    accessToken=null;syncEnabled=false;
    const p=document.getElementById("odimSessionPill");if(p)p.remove();
    const s=document.getElementById("odimSyncStatus");if(s)s.remove();
    authForm("signin");
  };
  let status=document.getElementById("odimSyncStatus");
  if(!status){status=document.createElement("div");status.id="odimSyncStatus";document.body.appendChild(status);}
}
function setSyncStatus(message, visible=true) {
  const node=document.getElementById("odimSyncStatus");
  if(!node)return;
  node.textContent=message;node.style.display=visible?"block":"none";
}
async function flushSync() {
  if (!syncEnabled || syncing || !window.ODIM) { syncQueued=true; return; }
  syncing=true;syncQueued=false;setSyncStatus("Synchronisation…");
  try {
    await api("/api/snapshot", {method:"POST",body:window.ODIM.getDb()});
    setSyncStatus("Données synchronisées",true);
    window.setTimeout(()=>setSyncStatus("",false),2200);
  } catch(err) {
    setSyncStatus(err.message || "Synchronisation impossible",true);
  } finally {
    syncing=false;
    if(syncQueued){syncQueued=false;flushSync();}
  }
}
function queueSync() {
  if(!syncEnabled)return;
  if(syncTimer)window.clearTimeout(syncTimer);
  syncTimer=window.setTimeout(()=>{syncTimer=null;flushSync();},700);
}

async function openStaffPanel(message) {
  let users=[];
  try { const result=await api("/api/staff");users=result.users||[]; }
  catch(err) { setSyncStatus(err.message,true);return; }
  const panel=document.createElement("div");
  panel.id="odimStaffPanel";
  panel.style.cssText="position:fixed;inset:0;z-index:10000;background:#07142abf;display:flex;align-items:center;justify-content:center;padding:18px;font-family:system-ui";
  const escape=value=>String(value??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
  const rows=users.map(u=>"<tr><td>"+escape(u.full_name)+"</td><td>"+escape(u.email)+"</td><td>"+escape(u.role)+"</td><td>"+(u.invitation_pending?"En attente de connexion":(u.is_active?"Actif":"Désactivé"))+"</td></tr>").join("");
  panel.innerHTML="<div style='background:#fff;color:#17243a;border-radius:16px;width:min(760px,100%);max-height:90vh;overflow:auto;padding:22px;box-shadow:0 20px 70px #0005'>"+
    "<div style='display:flex;justify-content:space-between;align-items:center;gap:12px'><h2 style='margin:0;font-size:18px'>Accès de l’équipe</h2><button id='odimStaffClose' style='border:0;background:#eef2f7;border-radius:8px;padding:8px 12px;cursor:pointer'>Fermer</button></div>"+
    "<p style='color:#718096;font-size:13px'>Créez les accès à attribuer aux collaborateurs. Ils devront ensuite s’inscrire avec l’adresse e-mail indiquée.</p>"+
    (message?"<p style='color:#176b48;background:#e8f7f0;padding:10px;border-radius:8px;font-size:13px'>"+escape(message)+"</p>":"")+
    "<form id='odimStaffForm' style='display:grid;grid-template-columns:1fr 1fr;gap:10px'>"+
    "<label style='font-size:12px'>Nom complet<input name='fullName' required style='display:block;width:100%;padding:10px;border:1px solid #dce4ef;border-radius:8px;margin-top:5px'></label>"+
    "<label style='font-size:12px'>E-mail professionnel<input name='email' type='email' required style='display:block;width:100%;padding:10px;border:1px solid #dce4ef;border-radius:8px;margin-top:5px'></label>"+
    "<label style='font-size:12px'>Rôle<select name='role' style='display:block;width:100%;padding:10px;border:1px solid #dce4ef;border-radius:8px;margin-top:5px'><option value='commercial'>Commercial</option><option value='designer'>Graphiste / Designer</option><option value='operator'>Opérateur / Imprimeur</option><option value='cashier'>Caissier</option><option value='stock_manager'>Magasinier</option><option value='manager'>Manager</option></select></label>"+
    "<button type='submit' style='align-self:end;background:#2864c5;color:#fff;border:0;border-radius:8px;padding:11px;font-weight:700;cursor:pointer'>Préparer l’accès</button></form>"+
    "<div id='odimStaffError' style='color:#b42318;font-size:13px;margin-top:8px'></div>"+
    "<h3 style='font-size:14px;margin:22px 0 8px'>Comptes enregistrés</h3><div style='overflow:auto'><table style='border-collapse:collapse;width:100%;font-size:12px'><thead><tr><th style='text-align:left;padding:9px;border-bottom:1px solid #e4eaf3'>Nom</th><th style='text-align:left;padding:9px;border-bottom:1px solid #e4eaf3'>E-mail</th><th style='text-align:left;padding:9px;border-bottom:1px solid #e4eaf3'>Rôle</th><th style='text-align:left;padding:9px;border-bottom:1px solid #e4eaf3'>État</th></tr></thead><tbody>"+(rows||"<tr><td colspan='4' style='padding:12px;color:#718096'>Aucun compte supplémentaire.</td></tr>")+"</tbody></table></div></div>";
  document.body.appendChild(panel);
  document.getElementById("odimStaffClose").onclick=()=>panel.remove();
  document.getElementById("odimStaffForm").onsubmit=async event=>{
    event.preventDefault();
    const form=new FormData(event.target);
    const error=document.getElementById("odimStaffError");
    const submit=event.target.querySelector("button[type=submit]");
    submit.disabled=true;submit.textContent="Enregistrement...";
    try {
      const result=await api("/api/staff",{method:"POST",body:{fullName:form.get("fullName"),email:form.get("email"),role:form.get("role")}});
      panel.remove();await openStaffPanel("Accès préparé pour "+result.user.email+". Le collaborateur peut maintenant s’inscrire avec cette adresse.");
    } catch(err) {
      error.textContent=err.message||"Impossible de préparer cet accès.";
      submit.disabled=false;submit.textContent="Préparer l’accès";
    }
  };
}

async function startApplication(user) {
  if(!user) {
    const me=await api("/api/me");
    user=me.user;
  }
  syncEnabled=false;
  const snapshot=await api("/api/bootstrap");
  if(window.ODIM)window.ODIM.setDb({
    clients:snapshot.clients||[],orders:snapshot.orders||[],agents:snapshot.agents||[],
    stock:snapshot.stock||[],finance:snapshot.finance||[],suppliers:snapshot.suppliers||[],
    quotes:snapshot.quotes||[],deliveries:snapshot.deliveries||[],stockMovements:snapshot.stockMovements||[],productionTasks:snapshot.productionTasks||[]
  });
  syncEnabled=true;
  hideGate();
  addSessionControls(user);
}
window.ODIM_API = { queueSync, flushSync };
(async function init() {
  showGate('<div class="odim-auth-brand">ONE DESIGN INFINITY MANAGER</div><p class="odim-auth-sub">Vérification de votre session sécurisée…</p>');
  await checkSession();
})();
