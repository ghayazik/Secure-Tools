import { useState, useEffect, useCallback, useRef } from "react";

// ============================================================
// SecureAudit Pro — Multi-Audit Cybersecurity Platform
// ============================================================

const AUDIT_TYPES = [
  { id: "code_security", label: "Sécurité Code", icon: "🛡️", color: "#ef4444", desc: "Vulnérabilités, injections, XSS, CSRF, auth flaws" },
  { id: "rgpd", label: "RGPD / GDPR", icon: "🔒", color: "#8b5cf6", desc: "Conformité données personnelles, consentement, PIA" },
  { id: "pentest", label: "Pentest Applicatif", icon: "⚔️", color: "#f59e0b", desc: "Test d'intrusion, fuzzing, escalade de privilèges" },
  { id: "code_quality", label: "Qualité de Code", icon: "✨", color: "#06b6d4", desc: "Clean code, complexité, dette technique, SOLID" },
  { id: "owasp", label: "OWASP Top 10", icon: "🏴", color: "#dc2626", desc: "Référentiel OWASP Top 10 2021" },
  { id: "api_security", label: "Sécurité API", icon: "🔌", color: "#10b981", desc: "Auth API, rate limiting, broken access control" },
  { id: "infra_code", label: "Infra as Code", icon: "☁️", color: "#3b82f6", desc: "Terraform, Docker, K8s — misconfigurations" },
  { id: "crypto", label: "Cryptographie", icon: "🔑", color: "#ec4899", desc: "Algorithmes, clés, TLS, hashing, chiffrement" },
];
const SEVERITY = {
  critical: { label: "Critique", color: "#dc2626", bg: "#fef2f2" }, high: { label: "Élevé", color: "#ea580c", bg: "#fff7ed" },
  medium: { label: "Moyen", color: "#d97706", bg: "#fffbeb" }, low: { label: "Faible", color: "#16a34a", bg: "#f0fdf4" },
  info: { label: "Info", color: "#2563eb", bg: "#eff6ff" },
};
const LANGUAGES = ["JavaScript","TypeScript","Python","Java","C#","PHP","Go","Rust","C/C++","Ruby","Swift","Kotlin","SQL","Shell/Bash","YAML","Terraform","Dockerfile","Autre"];
const DEFAULT_USERS = [
  { id:"admin", username:"admin", password:"1317", role:"admin", fullName:"Administrateur", email:"admin@secureaudit.ma", active:true },
  { id:"c1", username:"ghazi", password:"1317", role:"consultant", fullName:"Ghazi El Yousfi", email:"g.elyousfi@bank.ma", active:true },
];

function gid(){return Date.now().toString(36)+Math.random().toString(36).substr(2,9)}

function sanitizeJson(raw) {
  // Step 1: Strip markdown fences and find JSON
  let s = raw.replace(/```json\s*/gi, "").replace(/```\s*/gi, "").trim();
  const start = s.indexOf("{");
  const end = s.lastIndexOf("}");
  if (start === -1 || end === -1) throw new Error("Aucun JSON dans la reponse IA");
  s = s.substring(start, end + 1);

  // Step 2: Try direct parse first
  try { return JSON.parse(s); } catch(e1) {
    // Step 3: Character-by-character string fixer
    // The main issue: AI puts real newlines inside JSON string values
    // We need to walk through and escape them properly
    let out = "";
    let inString = false;
    let escaped = false;

    for (let i = 0; i < s.length; i++) {
      const ch = s[i];

      if (escaped) {
        out += ch;
        escaped = false;
        continue;
      }

      if (ch === "\\") {
        escaped = true;
        out += ch;
        continue;
      }

      if (ch === '"') {
        inString = !inString;
        out += ch;
        continue;
      }

      if (inString) {
        // Replace problematic characters inside strings
        if (ch === "\n") { out += "\\n"; continue; }
        if (ch === "\r") { out += "\\r"; continue; }
        if (ch === "\t") { out += "\\t"; continue; }
        // Control characters
        const code = ch.charCodeAt(0);
        if (code < 32) { continue; } // skip control chars
        out += ch;
      } else {
        out += ch;
      }
    }

    // Step 4: Fix trailing commas
    out = out.replace(/,\s*([}\]])/g, "$1");

    try { return JSON.parse(out); } catch(e2) {
      // Step 5: Last resort — try to extract individual fields manually
      // Sometimes the JSON is just too broken, try a more aggressive cleanup
      let aggressive = out;
      // Fix unescaped quotes inside string values (common with code_fix)
      // Strategy: find patterns like "key": "value with "quotes" inside"
      // and escape the inner quotes
      aggressive = aggressive.replace(/"code_fix"\s*:\s*"([\s\S]*?)(?:"\s*[,}\]])/g, (match) => {
        // Just null out code_fix if it's causing issues
        return '"code_fix": null,';
      });

      try { return JSON.parse(aggressive); } catch(e3) {
        // Step 6: Nuclear option — null out all code_fix fields and retry
        let nuclear = out.replace(/"code_fix"\s*:\s*"[^"]*(?:\\.[^"]*)*"/g, '"code_fix": null');
        nuclear = nuclear.replace(/,\s*([}\]])/g, "$1");
        try { return JSON.parse(nuclear); } catch(e4) {
          throw new Error("Parse JSON IA echoue (position ~" +
            e2.message.match(/position (\d+)/)?.[1] + "): " + e2.message);
        }
      }
    }
  }
}

function getSystemPrompt(auditType,language){
  const base=`Expert senior cybersecurite, audit code, 20+ ans secteur bancaire.
LANGUE: Francais. LANGAGE: ${language}

REGLES JSON ABSOLUES:
1. Reponds UNIQUEMENT avec du JSON valide brut. RIEN d'autre.
2. JAMAIS de markdown ni backticks.
3. TOUTES les valeurs string doivent etre sur UNE SEULE LIGNE sans retour a la ligne.
4. Le champ "code_fix" doit etre soit null soit un COURT extrait de code sur UNE SEULE LIGNE (max 100 caracteres). Ne mets JAMAIS de code multi-lignes dans code_fix.
5. Pas de virgule apres le dernier element d'un objet ou tableau.
6. Utilise uniquement des guillemets doubles.

Format exact:
{"summary":"Resume","risk_score":65,"findings":[{"id":"VULN-001","title":"Titre","severity":"critical","category":"Cat","description":"Desc","impact":"Impact","location":"Ligne X","recommendation":"Reco","code_fix":null,"references":["CWE-79"]}],"statistics":{"total_issues":3,"critical":1,"high":1,"medium":1,"low":0,"info":0},"compliance_notes":"Notes","positive_aspects":["Point"]}

severity: "critical" ou "high" ou "medium" ou "low" ou "info"`;
  const sp={code_security:`\nFOCUS: Injection SQL/NoSQL, XSS, CSRF, SSRF, XXE, Path Traversal, Command Injection, Broken Auth, Broken Access Control, Security Misconfiguration, Sensitive Data Exposure.`,rgpd:`\nFOCUS: RGPD — donnees personnelles, consentement, droit oubli, portabilite, minimisation, privacy by design, PIA, cookies, duree conservation.`,pentest:`\nFOCUS: Pentest — surface attaque, fuzzing, bypass auth, escalade privileges, exfiltration. Score CVSS.`,code_quality:`\nFOCUS: Qualite — complexite cyclomatique, dette technique, SOLID, DRY, code smells, tests, maintenabilite.`,owasp:`\nFOCUS: OWASP Top 10 2021 — A01-A10. Mappage explicite.`,api_security:`\nFOCUS: API Security Top 10, OAuth2, JWT, rate limiting, BOLA/BFLA.`,infra_code:`\nFOCUS: IaC — secrets, ports, privileges, images, CIS Benchmarks, K8s RBAC, Docker.`,crypto:`\nFOCUS: Crypto — algo obsoletes, cles, mode chiffrement, IV, derivation, TLS, HSTS.`};
  return base+(sp[auditType]||sp.code_security);
}

const SK={users:"sa_users",projects:"sa_projects",session:"sa_session"};
function ld(k,fb){try{const r=localStorage.getItem(k);return r?JSON.parse(r):fb}catch{return fb}}
function sv(k,d){try{localStorage.setItem(k,JSON.stringify(d))}catch{} try{window.storage&&window.storage.set(k,JSON.stringify(d)).catch(()=>{})}catch{}}

const fonts=`@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&display=swap');`;
const t={bg:"#0a0e1a",surface:"#111827",surfaceLight:"#1e293b",border:"#1e3a5f",text:"#e2e8f0",textMuted:"#94a3b8",textDim:"#64748b",accent:"#00d4ff",accentDark:"#0099cc",danger:"#ef4444",warning:"#f59e0b",success:"#10b981",purple:"#8b5cf6",glow:"0 0 20px rgba(0,212,255,0.15)"};

function Btn({children,onClick,variant="primary",size="md",disabled,style:s,icon}){
  const v={primary:{background:`linear-gradient(135deg,${t.accent},${t.accentDark})`,color:"#000",fontWeight:700},secondary:{background:t.surfaceLight,color:t.text,border:`1px solid ${t.border}`},danger:{background:`linear-gradient(135deg,${t.danger},#b91c1c)`,color:"#fff",fontWeight:700},ghost:{background:"transparent",color:t.textMuted},success:{background:`linear-gradient(135deg,${t.success},#059669)`,color:"#fff",fontWeight:700}};
  const sz={sm:{padding:"6px 14px",fontSize:12},md:{padding:"10px 22px",fontSize:13},lg:{padding:"14px 32px",fontSize:15}};
  return <button onClick={onClick} disabled={disabled} style={{...v[variant],...sz[size],border:"none",borderRadius:8,cursor:disabled?"not-allowed":"pointer",opacity:disabled?0.5:1,display:"inline-flex",alignItems:"center",gap:8,transition:"all 0.2s",fontFamily:"'Plus Jakarta Sans'",letterSpacing:"0.02em",...(v[variant]?.border?{border:v[variant].border}:{}),...s}}>{icon&&<span style={{fontSize:size==="sm"?13:16}}>{icon}</span>}{children}</button>;
}
function Card({children,style:s,glow}){return <div style={{background:t.surface,border:`1px solid ${t.border}`,borderRadius:16,padding:24,boxShadow:glow?t.glow:"0 4px 24px rgba(0,0,0,0.3)",...s}}>{children}</div>}
function Badge({label,color,bg}){return <span style={{display:"inline-flex",alignItems:"center",padding:"3px 10px",borderRadius:6,fontSize:11,fontWeight:700,color,background:bg||`${color}22`,border:`1px solid ${color}33`}}>{label}</span>}
function Modal({show,onClose,title,children,width=600}){if(!show)return null;return <div style={{position:"fixed",inset:0,zIndex:9999,display:"flex",alignItems:"center",justifyContent:"center",background:"rgba(0,0,0,0.7)",backdropFilter:"blur(8px)"}} onClick={onClose}><div style={{background:t.surface,border:`1px solid ${t.border}`,borderRadius:20,width:"90%",maxWidth:width,maxHeight:"85vh",overflow:"auto",padding:32}} onClick={e=>e.stopPropagation()}><div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:24}}><h2 style={{margin:0,color:t.text,fontSize:20,fontWeight:700}}>{title}</h2><button onClick={onClose} style={{background:"none",border:"none",color:t.textMuted,fontSize:24,cursor:"pointer"}}>✕</button></div>{children}</div></div>}
function Input({label,value,onChange,type="text",placeholder,textarea,rows=4,disabled}){
  const sh={width:"100%",boxSizing:"border-box",background:t.surfaceLight,border:`1px solid ${t.border}`,borderRadius:10,padding:"10px 14px",color:t.text,fontSize:14,fontFamily:textarea?"'JetBrains Mono',monospace":"'Plus Jakarta Sans'",outline:"none"};
  return <div style={{marginBottom:16}}>{label&&<label style={{display:"block",marginBottom:6,color:t.textMuted,fontSize:12,fontWeight:600,textTransform:"uppercase",letterSpacing:"0.05em"}}>{label}</label>}{textarea?<textarea value={value} onChange={e=>onChange(e.target.value)} placeholder={placeholder} rows={rows} style={sh} disabled={disabled}/>:<input type={type} value={value} onChange={e=>onChange(e.target.value)} placeholder={placeholder} style={sh} disabled={disabled}/>}</div>;
}
function Select({label,value,onChange,options}){return <div style={{marginBottom:16}}>{label&&<label style={{display:"block",marginBottom:6,color:t.textMuted,fontSize:12,fontWeight:600,textTransform:"uppercase",letterSpacing:"0.05em"}}>{label}</label>}<select value={value} onChange={e=>onChange(e.target.value)} style={{width:"100%",boxSizing:"border-box",background:t.surfaceLight,border:`1px solid ${t.border}`,borderRadius:10,padding:"10px 14px",color:t.text,fontSize:14,fontFamily:"'Plus Jakarta Sans'",outline:"none",cursor:"pointer"}}>{options.map(o=><option key={o.value} value={o.value}>{o.label}</option>)}</select></div>}
function ScoreGauge({score,size=140}){const r=(size-16)/2,c=2*Math.PI*r,off=c-(score/100)*c,col=score>=70?t.danger:score>=40?t.warning:t.success;return <div style={{position:"relative",width:size,height:size}}><svg width={size} height={size} style={{transform:"rotate(-90deg)"}}><circle cx={size/2} cy={size/2} r={r} fill="none" stroke={t.surfaceLight} strokeWidth={8}/><circle cx={size/2} cy={size/2} r={r} fill="none" stroke={col} strokeWidth={8} strokeDasharray={c} strokeDashoffset={off} strokeLinecap="round" style={{transition:"stroke-dashoffset 1s ease"}}/></svg><div style={{position:"absolute",inset:0,display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center"}}><span style={{fontSize:size*0.28,fontWeight:800,color:col}}>{score}</span><span style={{fontSize:10,color:t.textMuted,fontWeight:600}}>RISQUE</span></div></div>}

function getCombinedStats(p){const ar=p.auditResults||{};let tot=0,cr=0,hi=0,md=0,lo=0,inf=0,rs=0,rc=0;Object.values(ar).forEach(r=>{if(!r)return;const s=r.statistics||{};tot+=s.total_issues||0;cr+=s.critical||0;hi+=s.high||0;md+=s.medium||0;lo+=s.low||0;inf+=s.info||0;if(r.risk_score!=null){rs+=r.risk_score;rc++}});return{total:tot,critical:cr,high:hi,medium:md,low:lo,info:inf,avgRisk:rc>0?Math.round(rs/rc):null}}
function doneTypes(p){return(p.auditTypes||[]).filter(x=>p.auditResults?.[x])}
function pendTypes(p){return(p.auditTypes||[]).filter(x=>!p.auditResults?.[x])}

// ── LOGIN ──
function LoginPage({onLogin,users}){const[u,setU]=useState("");const[p,setP]=useState("");const[err,setErr]=useState("");
  return <div style={{minHeight:"100vh",display:"flex",alignItems:"center",justifyContent:"center",background:`radial-gradient(ellipse at 30% 20%,#0c1929 0%,${t.bg} 60%)`,fontFamily:"'Plus Jakarta Sans'"}}><div style={{width:420,padding:20}}>
    <div style={{textAlign:"center",marginBottom:40}}><div style={{width:80,height:80,borderRadius:20,margin:"0 auto 20px",background:`linear-gradient(135deg,${t.accent}22,${t.purple}22)`,border:`1px solid ${t.accent}33`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:36,boxShadow:t.glow}}>🛡️</div><h1 style={{margin:0,fontSize:28,fontWeight:800,color:t.text}}>Secure<span style={{color:t.accent}}>Audit</span> Pro</h1><p style={{color:t.textMuted,fontSize:14,marginTop:8}}>Plateforme Multi-Audit de Sécurité</p></div>
    <Card glow><Input label="Identifiant" value={u} onChange={setU} placeholder="Votre identifiant"/><Input label="Mot de passe" value={p} onChange={setP} type="password" placeholder="••••••••"/>{err&&<p style={{color:t.danger,fontSize:13,margin:"0 0 16px"}}>{err}</p>}<Btn onClick={()=>{const f=users.find(x=>x.username===u&&x.password===p&&x.active);if(f){onLogin(f);setErr("")}else setErr("Identifiants invalides")}} size="lg" style={{width:"100%",justifyContent:"center",marginTop:8}} icon="🔐">Se connecter</Btn></Card>
  </div></div>;
}

// ── SIDEBAR ──
function Sidebar({user,view,onNav,onLogout,projects}){
  const items=[{id:"dashboard",icon:"📊",label:"Dashboard"},{id:"new_audit",icon:"➕",label:"Nouvel Audit"},{id:"projects",icon:"📁",label:"Mes Projets"}];
  if(user.role==="admin"){items.push({id:"admin_users",icon:"👥",label:"Gestion Users"});items.push({id:"admin_stats",icon:"📈",label:"Statistiques"})}
  return <div style={{width:250,minHeight:"100vh",background:t.surface,borderRight:`1px solid ${t.border}`,display:"flex",flexDirection:"column",flexShrink:0}}>
    <div style={{padding:"24px 20px",borderBottom:`1px solid ${t.border}`}}><div style={{display:"flex",alignItems:"center",gap:12}}><div style={{width:40,height:40,borderRadius:12,background:`linear-gradient(135deg,${t.accent}33,${t.purple}33)`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:20}}>🛡️</div><div><div style={{fontSize:15,fontWeight:800,color:t.text}}>Secure<span style={{color:t.accent}}>Audit</span></div><div style={{fontSize:10,color:t.textDim,fontWeight:600,letterSpacing:"0.1em",textTransform:"uppercase"}}>Multi-Audit Pro</div></div></div></div>
    <nav style={{flex:1,padding:"16px 12px"}}>{items.map(i=><button key={i.id} onClick={()=>onNav(i.id)} style={{display:"flex",alignItems:"center",gap:12,width:"100%",padding:"12px 16px",borderRadius:10,border:"none",cursor:"pointer",marginBottom:4,background:view===i.id?`${t.accent}15`:"transparent",color:view===i.id?t.accent:t.textMuted,fontWeight:view===i.id?700:500,fontSize:14,fontFamily:"'Plus Jakarta Sans'",transition:"all 0.15s",textAlign:"left"}}><span style={{fontSize:18}}>{i.icon}</span>{i.label}{i.id==="projects"&&projects.length>0&&<span style={{marginLeft:"auto",background:t.accent,color:"#000",fontSize:10,fontWeight:800,padding:"2px 7px",borderRadius:6}}>{projects.length}</span>}</button>)}</nav>
    <div style={{padding:"16px 12px",borderTop:`1px solid ${t.border}`}}><div style={{display:"flex",alignItems:"center",gap:12,padding:"12px 16px",background:t.surfaceLight,borderRadius:12,marginBottom:8}}><div style={{width:36,height:36,borderRadius:10,background:`linear-gradient(135deg,${t.accent},${t.purple})`,display:"flex",alignItems:"center",justifyContent:"center",color:"#fff",fontWeight:800,fontSize:14}}>{user.fullName?.charAt(0)}</div><div style={{flex:1,minWidth:0}}><div style={{fontSize:13,fontWeight:700,color:t.text,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{user.fullName}</div><div style={{fontSize:11,color:t.textDim}}>{user.role==="admin"?"Admin":"Consultant"}</div></div></div><Btn onClick={onLogout} variant="ghost" size="sm" style={{width:"100%",justifyContent:"center"}} icon="🚪">Déconnexion</Btn></div>
  </div>;
}

// ── DASHBOARD ──
function DashboardView({projects,user,onNav}){
  const my=projects.filter(p=>p.userId===user.id);
  const as=my.reduce((a,p)=>{const s=getCombinedStats(p);a.cr+=s.critical;a.hi+=s.high;return a},{cr:0,hi:0});
  const done=my.filter(p=>pendTypes(p).length===0&&doneTypes(p).length>0).length;
  const recent=[...my].sort((a,b)=>new Date(b.updatedAt)-new Date(a.updatedAt)).slice(0,5);
  return <div>
    <h1 style={{margin:"0 0 4px",fontSize:26,fontWeight:800,color:t.text}}>Tableau de bord</h1><p style={{color:t.textMuted,fontSize:14,marginBottom:28}}>Vue d'ensemble de vos audits</p>
    <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fit,minmax(200px,1fr))",gap:16,marginBottom:28}}>
      {[{l:"Projets",v:my.length,i:"📋",c:t.accent},{l:"Complétés",v:done,i:"✅",c:t.success},{l:"Critiques",v:as.cr,i:"🚨",c:t.danger},{l:"Élevées",v:as.hi,i:"⚠️",c:t.warning}].map((s,i)=>
        <Card key={i} style={{display:"flex",alignItems:"center",gap:16}}><div style={{width:48,height:48,borderRadius:12,background:`${s.c}15`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:22}}>{s.i}</div><div><div style={{fontSize:28,fontWeight:800,color:s.c}}>{s.v}</div><div style={{fontSize:12,color:t.textMuted,fontWeight:600}}>{s.l}</div></div></Card>
      )}
    </div>
    <Card><h3 style={{margin:"0 0 16px",color:t.text,fontSize:16,fontWeight:700}}>Projets Récents</h3>
      {recent.length===0?<div style={{textAlign:"center",padding:40,color:t.textDim}}><div style={{fontSize:40,marginBottom:12}}>📋</div><p>Aucun audit</p><Btn onClick={()=>onNav("new_audit")} size="sm" style={{marginTop:16}} icon="➕">Créer un audit</Btn></div>
      :recent.map(p=>{const d=doneTypes(p).length,tot=(p.auditTypes||[]).length,cs=getCombinedStats(p);return <div key={p.id} style={{display:"flex",alignItems:"center",gap:12,padding:"12px 16px",background:t.surfaceLight,borderRadius:10,border:`1px solid ${t.border}`,marginBottom:6}}>
        <div style={{display:"flex",gap:2}}>{(p.auditTypes||[]).slice(0,3).map(x=>{const at=AUDIT_TYPES.find(a=>a.id===x);return <span key={x} style={{fontSize:16}}>{at?.icon}</span>})}{tot>3&&<span style={{fontSize:11,color:t.textDim}}>+{tot-3}</span>}</div>
        <div style={{flex:1,minWidth:0}}><div style={{fontSize:14,fontWeight:600,color:t.text,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{p.name}</div><div style={{fontSize:11,color:t.textDim}}>{tot} audit(s) • {new Date(p.updatedAt).toLocaleDateString("fr-FR")}</div></div>
        {cs.avgRisk!=null&&<Badge label={`${cs.avgRisk}/100`} color={cs.avgRisk>=70?t.danger:cs.avgRisk>=40?t.warning:t.success}/>}
        <Badge label={d===tot&&d>0?"Terminé":`${d}/${tot}`} color={d===tot&&d>0?t.success:t.warning}/>
        <Btn onClick={()=>onNav("view_project",p.id)} size="sm" icon="📂">Ouvrir</Btn>
      </div>})}
    </Card>
  </div>;
}

// ── NEW AUDIT — Multi-type ──
function NewAuditView({user,onCreate,onNav}){
  const[step,setStep]=useState(1);const[name,setName]=useState("");const[desc,setDesc]=useState("");
  const[sel,setSel]=useState([]);const[lang,setLang]=useState("JavaScript");const[code,setCode]=useState("");
  const[method,setMethod]=useState("paste");const[fname,setFname]=useState("");const fileRef=useRef();
  function tog(id){setSel(p=>p.includes(id)?p.filter(x=>x!==id):[...p,id])}
  function create(){if(!name.trim()||sel.length===0||!code.trim())return;const p={id:gid(),userId:user.id,name:name.trim(),description:desc.trim(),auditTypes:sel,language:lang,code,fileName:fname||null,auditResults:{},createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()};onCreate(p);onNav("view_project",p.id)}
  return <div>
    <h1 style={{margin:"0 0 4px",fontSize:26,fontWeight:800,color:t.text}}>Nouvel Audit Multi-Types</h1><p style={{color:t.textMuted,fontSize:14,marginBottom:28}}>Sélectionnez plusieurs types d'audit sur le même code</p>
    <div style={{display:"flex",gap:8,marginBottom:32}}>{["Types d'audit","Détails","Code source"].map((s,i)=><div key={i} style={{flex:1}}><div style={{height:4,borderRadius:2,marginBottom:8,background:step>i?t.accent:step===i+1?`${t.accent}66`:t.surfaceLight}}/><span style={{fontSize:11,color:step>=i+1?t.accent:t.textDim,fontWeight:600}}>Étape {i+1}: {s}</span></div>)}</div>

    {step===1&&<div>
      <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:16}}>
        <h3 style={{color:t.text,fontSize:16,fontWeight:700,margin:0}}>Choisissez un ou plusieurs types</h3>
        <div style={{display:"flex",gap:8}}><Btn onClick={()=>setSel(AUDIT_TYPES.map(a=>a.id))} variant="ghost" size="sm">Tout</Btn><Btn onClick={()=>setSel([])} variant="ghost" size="sm">Aucun</Btn></div>
      </div>
      {sel.length>0&&<div style={{padding:"10px 16px",background:`${t.accent}10`,border:`1px solid ${t.accent}33`,borderRadius:10,marginBottom:16,display:"flex",alignItems:"center",gap:8,flexWrap:"wrap"}}>
        <span style={{fontSize:13,color:t.accent,fontWeight:700}}>{sel.length} sélectionné(s) :</span>
        {sel.map(x=>{const at=AUDIT_TYPES.find(a=>a.id===x);return <Badge key={x} label={`${at?.icon} ${at?.label}`} color={at?.color}/>})}
      </div>}
      <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fill,minmax(280px,1fr))",gap:12}}>
        {AUDIT_TYPES.map(at=>{const on=sel.includes(at.id);return <div key={at.id} onClick={()=>tog(at.id)} style={{display:"flex",alignItems:"flex-start",gap:14,padding:20,background:on?`${at.color}15`:t.surfaceLight,border:`2px solid ${on?at.color:t.border}`,borderRadius:14,cursor:"pointer",transition:"all 0.2s"}}>
          <div style={{width:24,height:24,borderRadius:6,border:`2px solid ${on?at.color:t.border}`,background:on?at.color:"transparent",display:"flex",alignItems:"center",justifyContent:"center",flexShrink:0,marginTop:2}}>{on&&<span style={{color:"#fff",fontSize:14,fontWeight:800}}>✓</span>}</div>
          <div><div style={{display:"flex",alignItems:"center",gap:8,marginBottom:4}}><span style={{fontSize:22}}>{at.icon}</span><span style={{fontSize:15,fontWeight:700,color:t.text}}>{at.label}</span></div><div style={{fontSize:12,color:t.textMuted,lineHeight:1.5}}>{at.desc}</div></div>
        </div>})}
      </div>
      <div style={{display:"flex",justifyContent:"flex-end",marginTop:20}}><Btn onClick={()=>sel.length>0&&setStep(2)} disabled={sel.length===0} icon="→" size="lg">Suivant ({sel.length} audit{sel.length>1?"s":""})</Btn></div>
    </div>}

    {step===2&&<Card>
      <h3 style={{color:t.text,fontSize:16,fontWeight:700,margin:"0 0 20px"}}>Détails du projet</h3>
      <Input label="Nom du projet *" value={name} onChange={setName} placeholder="Ex: Audit API Paiement v2.3"/>
      <Input label="Description" value={desc} onChange={setDesc} textarea placeholder="Contexte, périmètre..."/>
      <Select label="Langage principal" value={lang} onChange={setLang} options={LANGUAGES.map(l=>({value:l,label:l}))}/>
      <div style={{display:"flex",gap:12,justifyContent:"flex-end",marginTop:8}}><Btn onClick={()=>setStep(1)} variant="secondary" icon="←">Retour</Btn><Btn onClick={()=>name.trim()&&setStep(3)} disabled={!name.trim()} icon="→">Suivant</Btn></div>
    </Card>}

    {step===3&&<Card>
      <h3 style={{color:t.text,fontSize:16,fontWeight:700,margin:"0 0 20px"}}>Code source à analyser</h3>
      <div style={{display:"flex",gap:4,background:t.surfaceLight,borderRadius:12,padding:4,marginBottom:16}}>
        {[{id:"paste",l:"📝 Coller"},{id:"upload",l:"📂 Importer"}].map(m=><button key={m.id} onClick={()=>setMethod(m.id)} style={{flex:1,padding:"10px 16px",borderRadius:8,border:"none",cursor:"pointer",background:method===m.id?t.accent:"transparent",color:method===m.id?"#000":t.textMuted,fontWeight:method===m.id?700:500,fontSize:13,fontFamily:"'Plus Jakarta Sans'",transition:"all 0.2s"}}>{m.l}</button>)}
      </div>
      {method==="paste"?<div><textarea value={code} onChange={e=>setCode(e.target.value)} placeholder="Collez votre code source ici..." style={{width:"100%",boxSizing:"border-box",minHeight:300,background:"#0d1117",border:`1px solid ${t.border}`,borderRadius:10,padding:16,color:"#e6edf3",fontSize:13,fontFamily:"'JetBrains Mono',monospace",lineHeight:1.6,outline:"none",resize:"vertical"}}/>{code&&<div style={{fontSize:12,color:t.textDim,marginTop:6}}>{code.split("\n").length} lignes</div>}</div>
      :<div style={{border:`2px dashed ${t.border}`,borderRadius:14,padding:48,textAlign:"center",cursor:"pointer"}} onClick={()=>fileRef.current?.click()}><input ref={fileRef} type="file" style={{display:"none"}} accept=".js,.ts,.jsx,.tsx,.py,.java,.cs,.php,.go,.rs,.c,.cpp,.h,.rb,.swift,.kt,.sql,.sh,.yml,.yaml,.tf,.dockerfile,.json,.xml,.html,.css" onChange={e=>{const f=e.target.files?.[0];if(!f)return;setFname(f.name);const r=new FileReader();r.onload=ev=>setCode(ev.target.result);r.readAsText(f)}}/><div style={{fontSize:40,marginBottom:12}}>📂</div>{fname?<><div style={{color:t.accent,fontWeight:700}}>{fname}</div><div style={{color:t.textDim,fontSize:12,marginTop:4}}>{code.split("\n").length} lignes</div></>:<><div style={{color:t.text,fontWeight:600}}>Cliquez pour importer</div><div style={{color:t.textDim,fontSize:12,marginTop:4}}>.js, .py, .java, .php, etc.</div></>}</div>}
      <div style={{display:"flex",gap:12,justifyContent:"flex-end",marginTop:20}}><Btn onClick={()=>setStep(2)} variant="secondary" icon="←">Retour</Btn><Btn onClick={create} disabled={!code.trim()} icon="🚀" size="lg">Créer ({sel.length} audit{sel.length>1?"s":""})</Btn></div>
    </Card>}
  </div>;
}

// ── PROJECT VIEW — Multi-audit tabs ──
function ProjectView({project:p,onUpdate,onDelete,onNav}){
  const types=p.auditTypes||[];
  const[aType,setAType]=useState(null);const[prog,setProg]=useState(0);const[err,setErr]=useState("");
  const[activeAudit,setActiveAudit]=useState(types[0]||"");const[showCode,setShowCode]=useState(false);
  const[runAll,setRunAll]=useState(false);const cancelRef=useRef(false);
  const done=doneTypes(p);const pend=pendTypes(p);
  const cr=(activeAudit&&p.auditResults?.[activeAudit])||null;
  const at=AUDIT_TYPES.find(a=>a.id===activeAudit);const cs=getCombinedStats(p);

  // If no types at all, show a message
  if(types.length===0) return <div>
    <button onClick={()=>onNav("projects")} style={{background:"none",border:"none",color:t.textMuted,cursor:"pointer",fontSize:14,fontFamily:"'Plus Jakarta Sans'",marginBottom:8}}>← Projets</button>
    <Card style={{textAlign:"center",padding:50}}>
      <div style={{fontSize:50,marginBottom:16}}>⚠️</div>
      <h3 style={{color:t.text}}>Projet sans type d'audit</h3>
      <p style={{color:t.textMuted}}>Ce projet n'a aucun type d'audit configuré. Créez un nouveau projet.</p>
      <Btn onClick={()=>{if(confirm("Supprimer ce projet ?")){onDelete(p.id);onNav("projects")}}} variant="danger" icon="🗑️" style={{marginTop:16}}>Supprimer</Btn>
    </Card>
  </div>;

  async function runOne(tid){
    const at2=AUDIT_TYPES.find(a=>a.id===tid);setAType(tid);setErr("");setProg(10);
    try{
      const snip=p.code.length>12000?p.code.substring(0,12000)+"\n// [tronque]":p.code;setProg(30);
      const res=await fetch("https://api.anthropic.com/v1/messages",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({model:"claude-sonnet-4-20250514",max_tokens:4096,messages:[{role:"user",content:`${getSystemPrompt(tid,p.language)}\n\nCode:\n\`\`\`${p.language}\n${snip}\n\`\`\`\n\nAudit ${at2?.label} complet. JSON uniquement.`}]})});
      setProg(70);if(!res.ok){const e=await res.json().catch(()=>({}));throw new Error(e.error?.message||`Erreur ${res.status}`)}
      const data=await res.json();setProg(90);const txt=data.content?.map(i=>i.text||"").join("")||"";const parsed=sanitizeJson(txt);
      onUpdate({...p,auditResults:{...p.auditResults,[tid]:parsed},updatedAt:new Date().toISOString()});setProg(100);return true;
    }catch(e){setErr(e.message);return false}finally{setAType(null)}
  }
  async function runAllAudits(){setRunAll(true);cancelRef.current=false;setErr("");for(const tid of pend){if(cancelRef.current)break;setActiveAudit(tid);const ok=await runOne(tid);if(!ok)break;await new Promise(r=>setTimeout(r,500))}setRunAll(false)}

  function exportPdf(){
    const sections=types.map(tid=>{const at2=AUDIT_TYPES.find(a=>a.id===tid);const r=p.auditResults?.[tid];if(!r)return`<h2>${at2?.icon} ${at2?.label} — Non analysé</h2>`;const f=r.findings||[];const s=r.statistics||{};
      return`<div style="page-break-before:always"></div><h2 style="color:${at2?.color};border-bottom:3px solid ${at2?.color}">${at2?.icon} ${at2?.label} — Score: ${r.risk_score}/100</h2><p>${r.summary}</p><div style="margin:12px 0">${["critical","high","medium","low","info"].map(k=>`<span style="display:inline-block;padding:4px 12px;border-radius:6px;font-weight:bold;font-size:12px;margin:2px;background:${SEVERITY[k]?.bg};color:${SEVERITY[k]?.color}">${SEVERITY[k]?.label}: ${s[k]||0}</span>`).join("")}</div>${f.map((v,i)=>`<div style="page-break-inside:avoid;margin-bottom:14px;border:1px solid #ddd;border-radius:8px;padding:14px;border-left:4px solid ${SEVERITY[v.severity]?.color||"#999"}"><h4 style="margin:0 0 4px;color:${SEVERITY[v.severity]?.color}">${v.id||"F-"+(i+1)} — ${v.title}</h4><p style="margin:4px 0">${v.description}</p>${v.impact?`<p style="margin:4px 0"><b>Impact:</b> ${v.impact}</p>`:""}<p style="margin:4px 0;color:#059669"><b>Recommandation:</b> ${v.recommendation}</p>${v.code_fix?`<pre style="background:#f5f5f5;padding:8px;border-radius:4px;font-size:11px;white-space:pre-wrap">${v.code_fix}</pre>`:""}</div>`).join("")}${r.compliance_notes?`<p><b>Conformité:</b> ${r.compliance_notes}</p>`:""}${r.positive_aspects?.length?`<p><b>Points positifs:</b> ${r.positive_aspects.join("; ")}</p>`:""}`}).join("");
    const html=`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Multi-Audit - ${p.name}</title><style>body{font-family:Helvetica,Arial,sans-serif;font-size:13px;color:#333;margin:40px;line-height:1.6}h1{color:#0a0e1a;border-bottom:3px solid #00d4ff;padding-bottom:8px}@media print{body{margin:20px}}</style></head><body><div style="text-align:center;margin-bottom:30px"><h1 style="border:none;font-size:28px">🛡️ RAPPORT MULTI-AUDIT</h1><p style="font-size:16px;color:#666">${p.name}</p><p style="font-size:12px;color:#999">Généré le ${new Date().toLocaleDateString("fr-FR",{year:"numeric",month:"long",day:"numeric"})} • ${types.length} audit(s) • ${p.language} • Risque moyen: ${cs.avgRisk??'—'}/100</p></div>${sections}<div style="margin-top:40px;padding-top:20px;border-top:2px solid #0a0e1a;text-align:center;font-size:11px;color:#999">🛡️ SecureAudit Pro — Confidentiel</div></body></html>`;
    const blob=new Blob([html],{type:"text/html"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=`multiaudit-${p.name.replace(/\s+/g,"-").toLowerCase()}-${new Date().toISOString().split("T")[0]}.html`;a.click()
  }

  return <div>
    <button onClick={()=>onNav("projects")} style={{background:"none",border:"none",color:t.textMuted,cursor:"pointer",fontSize:14,fontFamily:"'Plus Jakarta Sans'",marginBottom:8}}>← Projets</button>
    <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:20,flexWrap:"wrap",gap:12}}>
      <div><h1 style={{margin:"0 0 8px",fontSize:24,fontWeight:800,color:t.text}}>{p.name}</h1>
        <div style={{display:"flex",gap:6,flexWrap:"wrap"}}>{types.map(x=>{const a2=AUDIT_TYPES.find(a=>a.id===x);const d2=!!p.auditResults?.[x];return <Badge key={x} label={`${a2?.icon} ${a2?.label}`} color={d2?t.success:t.textDim}/>})}<Badge label={p.language} color={t.accent}/><Badge label={`${done.length}/${types.length}`} color={done.length===types.length?t.success:t.warning}/></div>
      </div>
      <div style={{display:"flex",gap:8,flexWrap:"wrap"}}>
        {pend.length>0&&!runAll&&<Btn onClick={runAllAudits} icon="🤖" size="lg" disabled={!!aType}>{pend.length===types.length?`Lancer les ${types.length} audits`:`${pend.length} restant(s)`}</Btn>}
        {runAll&&<Btn onClick={()=>{cancelRef.current=true}} variant="danger" icon="⏹️">Arrêter</Btn>}
        {done.length>0&&<Btn onClick={exportPdf} variant="success" icon="📄">Export Rapport Complet</Btn>}
        <Btn onClick={()=>{if(confirm("Supprimer ?")){onDelete(p.id);onNav("projects")}}} variant="danger" icon="🗑️" size="sm">Suppr.</Btn>
      </div>
    </div>

    {done.length>1&&<Card style={{marginBottom:16,padding:16}}><div style={{display:"flex",alignItems:"center",gap:20,flexWrap:"wrap"}}>
      <div style={{display:"flex",alignItems:"center",gap:12}}><ScoreGauge score={cs.avgRisk||0} size={60}/><div style={{fontSize:12,color:t.textMuted}}>Score Moyen</div></div>
      <div style={{height:36,width:1,background:t.border}}/>
      <div style={{display:"flex",gap:6,flexWrap:"wrap"}}>{["critical","high","medium","low","info"].map(k=><div key={k} style={{padding:"3px 10px",borderRadius:6,background:SEVERITY[k]?.bg,color:SEVERITY[k]?.color,fontSize:11,fontWeight:700}}>{SEVERITY[k]?.label}: {cs[k]}</div>)}</div>
      <div style={{marginLeft:"auto",fontSize:13,color:t.textMuted}}><strong style={{color:t.text}}>{cs.total}</strong> issues total</div>
    </div></Card>}

    {/* Audit tabs */}
    <div style={{display:"flex",gap:4,background:t.surfaceLight,borderRadius:12,padding:4,marginBottom:20,overflowX:"auto"}}>
      {types.map(x=>{const a2=AUDIT_TYPES.find(a=>a.id===x);const d2=!!p.auditResults?.[x];const ac=activeAudit===x;const an=aType===x;
        return <button key={x} onClick={()=>setActiveAudit(x)} style={{padding:"9px 14px",borderRadius:8,border:"none",cursor:"pointer",whiteSpace:"nowrap",background:ac?(d2?t.accent:t.warning):"transparent",color:ac?"#000":d2?t.success:t.textDim,fontWeight:ac?700:500,fontSize:12,fontFamily:"'Plus Jakarta Sans'",transition:"all 0.2s",display:"flex",alignItems:"center",gap:5}}>
          {an?"⏳":d2?"✅":"⏸️"} {a2?.icon} {a2?.label}
        </button>
      })}
    </div>

    {aType&&<Card glow style={{marginBottom:16,textAlign:"center",padding:28}}>
      <div style={{fontSize:36,marginBottom:10}}>{AUDIT_TYPES.find(a=>a.id===aType)?.icon}</div>
      <h3 style={{color:t.accent,margin:"0 0 6px",fontSize:15}}>Analyse {AUDIT_TYPES.find(a=>a.id===aType)?.label}...</h3>
      {runAll&&<p style={{color:t.textMuted,fontSize:12,margin:"0 0 10px"}}>Audit {done.length+1}/{types.length}</p>}
      <div style={{height:5,background:t.surfaceLight,borderRadius:3,overflow:"hidden",maxWidth:300,margin:"0 auto"}}><div style={{width:`${prog}%`,height:"100%",borderRadius:3,background:`linear-gradient(90deg,${t.accent},${t.purple})`,transition:"width 0.5s"}}/></div>
    </Card>}
    {err&&<Card style={{marginBottom:16,borderColor:t.danger,padding:16}}><span style={{color:t.danger}}>❌ {err}</span></Card>}

    {cr?<div>
      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginBottom:16}}>
        <Card><h3 style={{margin:"0 0 10px",color:at?.color,fontSize:15,fontWeight:700}}>{at?.icon} {at?.label}</h3><p style={{color:t.textMuted,fontSize:14,lineHeight:1.7}}>{cr.summary}</p>{cr.compliance_notes&&<p style={{color:t.textDim,fontSize:12,marginTop:10,padding:10,background:t.surfaceLight,borderRadius:8}}>📜 {cr.compliance_notes}</p>}</Card>
        <Card style={{display:"flex",flexDirection:"column",alignItems:"center",justifyContent:"center"}}><ScoreGauge score={cr.risk_score||0} size={120}/>
          <div style={{display:"flex",gap:6,marginTop:12,flexWrap:"wrap",justifyContent:"center"}}>{Object.entries(cr.statistics||{}).filter(([k])=>k!=="total_issues").map(([k,v])=><div key={k} style={{padding:"3px 10px",borderRadius:6,background:SEVERITY[k]?.bg||t.surfaceLight,color:SEVERITY[k]?.color,fontSize:11,fontWeight:700}}>{SEVERITY[k]?.label||k}: {v}</div>)}</div>
          <Btn onClick={()=>runOne(activeAudit)} variant="ghost" size="sm" icon="🔄" style={{marginTop:10}} disabled={!!aType}>Relancer</Btn>
        </Card>
      </div>
      <h3 style={{color:t.text,fontSize:15,fontWeight:700,marginBottom:12}}>🔍 Findings ({(cr.findings||[]).length})</h3>
      {(cr.findings||[]).length===0?<Card style={{textAlign:"center",padding:30}}><span style={{fontSize:36}}>✅</span><p style={{color:t.success,fontWeight:700,marginTop:8}}>Aucune vulnérabilité</p></Card>
      :(cr.findings||[]).map((f,i)=><Card key={i} style={{borderLeft:`4px solid ${SEVERITY[f.severity]?.color||t.textDim}`,borderRadius:"4px 16px 16px 4px",marginBottom:10,padding:18}}>
        <div style={{display:"flex",justifyContent:"space-between",alignItems:"flex-start",marginBottom:8}}>
          <div><div style={{display:"flex",gap:6,marginBottom:4}}><Badge label={f.severity?.toUpperCase()} color={SEVERITY[f.severity]?.color} bg={SEVERITY[f.severity]?.bg}/>{f.category&&<Badge label={f.category} color={t.purple}/>}</div><h4 style={{margin:0,fontSize:15,fontWeight:700,color:t.text}}>{f.id&&<span style={{color:t.textDim,marginRight:6}}>{f.id}</span>}{f.title}</h4></div>
          {f.location&&<span style={{fontSize:11,color:t.textDim,background:t.surfaceLight,padding:"3px 8px",borderRadius:6}}>📍 {f.location}</span>}
        </div>
        <p style={{color:t.textMuted,fontSize:13,lineHeight:1.6,margin:"0 0 8px"}}>{f.description}</p>
        {f.impact&&<div style={{padding:"8px 12px",background:"#fef2f210",borderRadius:8,marginBottom:8,border:`1px solid ${t.danger}22`}}><span style={{fontSize:12,fontWeight:700,color:t.danger}}>💥 Impact: </span><span style={{fontSize:13,color:t.textMuted}}>{f.impact}</span></div>}
        <div style={{padding:"8px 12px",background:`${t.success}08`,borderRadius:8,marginBottom:8,border:`1px solid ${t.success}22`}}><span style={{fontSize:12,fontWeight:700,color:t.success}}>💡 Reco: </span><span style={{fontSize:13,color:t.textMuted}}>{f.recommendation}</span></div>
        {f.code_fix&&<details style={{marginTop:6}}><summary style={{cursor:"pointer",color:t.accent,fontSize:13,fontWeight:600}}>🔧 Correction</summary><pre style={{background:"#0d1117",color:"#e6edf3",padding:12,borderRadius:8,marginTop:6,fontSize:12,fontFamily:"'JetBrains Mono',monospace",overflow:"auto",lineHeight:1.5}}>{f.code_fix}</pre></details>}
        {f.references?.length>0&&<div style={{marginTop:8,display:"flex",gap:4,flexWrap:"wrap"}}>{f.references.map((r,j)=><span key={j} style={{fontSize:10,padding:"2px 7px",borderRadius:4,background:t.surfaceLight,color:t.textDim,border:`1px solid ${t.border}`}}>{r}</span>)}</div>}
      </Card>)}
      {cr.positive_aspects?.length>0&&<Card style={{marginTop:12}}><h3 style={{margin:"0 0 10px",color:t.text,fontSize:14,fontWeight:700}}>✅ Points Positifs</h3><div style={{display:"flex",flexWrap:"wrap",gap:6}}>{cr.positive_aspects.map((x,i)=><span key={i} style={{padding:"5px 12px",borderRadius:8,fontSize:13,background:`${t.success}15`,color:t.success,border:`1px solid ${t.success}33`}}>{x}</span>)}</div></Card>}
    </div>:!aType&&<Card style={{textAlign:"center",padding:50}}>
      <div style={{fontSize:50,marginBottom:16}}>{at?.icon||"🤖"}</div><h3 style={{color:t.text,margin:"0 0 8px"}}>Audit {at?.label} — En attente</h3>
      <p style={{color:t.textMuted,maxWidth:400,margin:"0 auto 20px",fontSize:13}}>Lancez cet audit individuellement ou tous les audits d'un coup.</p>
      <div style={{display:"flex",gap:12,justifyContent:"center"}}><Btn onClick={()=>runOne(activeAudit)} icon="🤖">Lancer cet audit</Btn>{pend.length>1&&<Btn onClick={runAllAudits} variant="secondary" icon="🚀">Tous les restants ({pend.length})</Btn>}</div>
    </Card>}

    <div style={{marginTop:16}}><Btn onClick={()=>setShowCode(!showCode)} variant="ghost" icon={showCode?"🔼":"🔽"} size="sm">{showCode?"Masquer":"Voir"} le code ({p.code.split("\n").length} lignes)</Btn>
      {showCode&&<pre style={{background:"#0d1117",color:"#e6edf3",padding:16,borderRadius:10,marginTop:10,fontSize:12,fontFamily:"'JetBrains Mono',monospace",overflow:"auto",maxHeight:400,lineHeight:1.5}}>{p.code}</pre>}
    </div>
  </div>;
}

// ── PROJECTS LIST ──
function ProjectsView({projects,user,onNav,onDelete}){
  const[search,setSearch]=useState("");const[ft,setFt]=useState("all");
  const my=projects.filter(p=>p.userId===user.id);
  const list=my.filter(p=>{const ms=!search||p.name.toLowerCase().includes(search.toLowerCase());const mt=ft==="all"||(p.auditTypes||[]).includes(ft);return ms&&mt}).sort((a,b)=>new Date(b.updatedAt)-new Date(a.updatedAt));
  return <div>
    <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:24,flexWrap:"wrap",gap:12}}><div><h1 style={{margin:0,fontSize:26,fontWeight:800,color:t.text}}>Mes Projets</h1><p style={{color:t.textMuted,fontSize:14,marginTop:4}}>{my.length} projet(s)</p></div><Btn onClick={()=>onNav("new_audit")} icon="➕">Nouvel Audit</Btn></div>
    <Card style={{marginBottom:16,padding:14}}><div style={{display:"flex",gap:12,flexWrap:"wrap"}}>
      <input value={search} onChange={e=>setSearch(e.target.value)} placeholder="🔍 Rechercher..." style={{flex:1,minWidth:200,background:t.surfaceLight,border:`1px solid ${t.border}`,borderRadius:8,padding:"8px 14px",color:t.text,fontSize:14,fontFamily:"'Plus Jakarta Sans'",outline:"none"}}/>
      <select value={ft} onChange={e=>setFt(e.target.value)} style={{background:t.surfaceLight,border:`1px solid ${t.border}`,borderRadius:8,padding:"8px 14px",color:t.text,fontSize:13,fontFamily:"'Plus Jakarta Sans'",outline:"none"}}><option value="all">Tous</option>{AUDIT_TYPES.map(a=><option key={a.id} value={a.id}>{a.icon} {a.label}</option>)}</select>
    </div></Card>
    {list.length===0?<Card style={{textAlign:"center",padding:60}}><div style={{fontSize:48,marginBottom:12}}>📁</div><p style={{color:t.textDim}}>Aucun projet</p>{my.length===0&&<Btn onClick={()=>onNav("new_audit")} style={{marginTop:16}} icon="➕">Créer</Btn>}</Card>
    :list.map(p=>{const d=doneTypes(p).length,tot=(p.auditTypes||[]).length,cs=getCombinedStats(p);return <Card key={p.id} style={{padding:16,marginBottom:8}}>
      <div style={{display:"flex",alignItems:"center",gap:14}}>
        <div style={{display:"flex",flexDirection:"column",gap:2,alignItems:"center",width:48}}>{(p.auditTypes||[]).slice(0,2).map(x=><span key={x} style={{fontSize:18}}>{AUDIT_TYPES.find(a=>a.id===x)?.icon}</span>)}{tot>2&&<span style={{fontSize:10,color:t.textDim}}>+{tot-2}</span>}</div>
        <div style={{flex:1,minWidth:0}}>
          <div style={{fontSize:15,fontWeight:700,color:t.text,marginBottom:4}}>{p.name}</div>
          <div style={{display:"flex",gap:4,flexWrap:"wrap"}}>{(p.auditTypes||[]).map(x=>{const a2=AUDIT_TYPES.find(a=>a.id===x);return <Badge key={x} label={a2?.label} color={p.auditResults?.[x]?t.success:t.textDim}/>})}<Badge label={p.language} color={t.accent}/><span style={{fontSize:11,color:t.textDim,alignSelf:"center"}}>{new Date(p.updatedAt).toLocaleDateString("fr-FR")}</span></div>
        </div>
        <div style={{display:"flex",alignItems:"center",gap:8}}>
          {cs.avgRisk!=null&&<ScoreGauge score={cs.avgRisk} size={50}/>}
          <Badge label={d===tot&&d>0?"✅ Complet":`${d}/${tot}`} color={d===tot&&d>0?t.success:t.warning}/>
          <Btn onClick={()=>onNav("view_project",p.id)} size="sm" icon="📂">Ouvrir</Btn>
          <Btn onClick={(e)=>{e.stopPropagation();if(confirm("Supprimer le projet '"+p.name+"' ?"))onDelete(p.id)}} variant="danger" size="sm" icon="🗑️"/>
        </div>
      </div>
    </Card>})}
  </div>;
}

// ── ADMIN USERS ──
function AdminUsersView({users,onSet}){
  const[show,setShow]=useState(false);const[edit,setEdit]=useState(null);const[f,setF]=useState({username:"",password:"",fullName:"",email:"",role:"consultant"});
  function openN(){setEdit(null);setF({username:"",password:"",fullName:"",email:"",role:"consultant"});setShow(true)}
  function openE(u){setEdit(u);setF({username:u.username,password:u.password,fullName:u.fullName,email:u.email,role:u.role});setShow(true)}
  function save(){if(!f.username||!f.password||!f.fullName)return;if(edit)onSet(users.map(u=>u.id===edit.id?{...u,...f}:u));else onSet([...users,{id:gid(),...f,active:true}]);setShow(false)}
  return <div>
    <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:24}}><h1 style={{margin:0,fontSize:26,fontWeight:800,color:t.text}}>👥 Utilisateurs</h1><Btn onClick={openN} icon="➕">Nouveau</Btn></div>
    {users.map(u=><Card key={u.id} style={{padding:16,marginBottom:8}}><div style={{display:"flex",alignItems:"center",gap:14}}>
      <div style={{width:44,height:44,borderRadius:12,background:u.role==="admin"?`linear-gradient(135deg,${t.danger},${t.warning})`:`linear-gradient(135deg,${t.accent},${t.purple})`,display:"flex",alignItems:"center",justifyContent:"center",color:"#fff",fontWeight:800,fontSize:16}}>{u.fullName?.charAt(0)}</div>
      <div style={{flex:1}}><div style={{fontSize:15,fontWeight:700,color:t.text}}>{u.fullName}</div><div style={{display:"flex",gap:6,marginTop:4}}><Badge label={u.role==="admin"?"Admin":"Consultant"} color={u.role==="admin"?t.warning:t.accent}/><Badge label={u.active?"Actif":"Off"} color={u.active?t.success:t.danger}/><span style={{fontSize:11,color:t.textDim}}>@{u.username}</span></div></div>
      <div style={{display:"flex",gap:6}}><Btn onClick={()=>openE(u)} variant="secondary" size="sm" icon="✏️">Modifier</Btn><Btn onClick={()=>onSet(users.map(x=>x.id===u.id?{...x,active:!x.active}:x))} variant="ghost" size="sm">{u.active?"Désact.":"Activer"}</Btn>{u.id!=="admin"&&<Btn onClick={()=>{if(confirm("Supprimer ?"))onSet(users.filter(x=>x.id!==u.id))}} variant="danger" size="sm" icon="🗑️"/>}</div>
    </div></Card>)}
    <Modal show={show} onClose={()=>setShow(false)} title={edit?"Modifier":"Nouveau"}><Input label="Nom *" value={f.fullName} onChange={v=>setF({...f,fullName:v})}/><Input label="Identifiant *" value={f.username} onChange={v=>setF({...f,username:v})} disabled={!!edit}/><Input label="Mot de passe *" value={f.password} onChange={v=>setF({...f,password:v})} type="password"/><Input label="Email" value={f.email} onChange={v=>setF({...f,email:v})}/><Select label="Rôle" value={f.role} onChange={v=>setF({...f,role:v})} options={[{value:"consultant",label:"Consultant"},{value:"admin",label:"Admin"}]}/><div style={{display:"flex",gap:12,justifyContent:"flex-end",marginTop:16}}><Btn onClick={()=>setShow(false)} variant="secondary">Annuler</Btn><Btn onClick={save} disabled={!f.username||!f.password||!f.fullName}>{edit?"Sauver":"Créer"}</Btn></div></Modal>
  </div>;
}

// ── ADMIN STATS ──
function AdminStatsView({projects,users}){
  const byType=AUDIT_TYPES.map(a=>({...a,count:projects.filter(p=>(p.auditTypes||[]).includes(a.id)).length})).filter(a=>a.count>0).sort((a,b)=>b.count-a.count);
  const tf=projects.reduce((a,p)=>a+getCombinedStats(p).total,0);const mx=Math.max(...byType.map(x=>x.count),1);
  return <div><h1 style={{margin:"0 0 8px",fontSize:26,fontWeight:800,color:t.text}}>📈 Statistiques</h1><p style={{color:t.textMuted,fontSize:14,marginBottom:32}}>Vue globale</p>
    <div style={{display:"grid",gridTemplateColumns:"repeat(auto-fit,minmax(180px,1fr))",gap:16,marginBottom:32}}>
      {[{l:"Users",v:users.length,i:"👥",c:t.accent},{l:"Projets",v:projects.length,i:"📁",c:t.purple},{l:"Vulnérabilités",v:tf,i:"🔍",c:t.danger}].map((s,i)=><Card key={i} style={{textAlign:"center"}}><div style={{fontSize:28,marginBottom:8}}>{s.i}</div><div style={{fontSize:30,fontWeight:800,color:s.c}}>{s.v}</div><div style={{fontSize:12,color:t.textMuted}}>{s.l}</div></Card>)}
    </div>
    {byType.length>0&&<Card><h3 style={{margin:"0 0 20px",color:t.text,fontSize:16,fontWeight:700}}>Par type d'audit</h3>{byType.map(a=><div key={a.id} style={{display:"flex",alignItems:"center",gap:12,marginBottom:12}}><span style={{fontSize:20,width:28}}>{a.icon}</span><div style={{width:130,fontSize:13,color:t.text,fontWeight:600}}>{a.label}</div><div style={{flex:1,height:24,background:t.surfaceLight,borderRadius:6,overflow:"hidden"}}><div style={{width:`${(a.count/mx)*100}%`,height:"100%",borderRadius:6,background:`linear-gradient(90deg,${a.color},${a.color}99)`,display:"flex",alignItems:"center",justifyContent:"flex-end",paddingRight:8,fontSize:11,fontWeight:800,color:"#fff",minWidth:30}}>{a.count}</div></div></div>)}</Card>}
  </div>;
}

// ── MAIN ──
function migrateProjects(projects) {
  return (projects || []).map(p => {
    // Old format: auditType (string) + results → new: auditTypes (array) + auditResults (map)
    if (p.auditType && !p.auditTypes) {
      const nr = { ...p, auditTypes: [p.auditType], auditResults: {} };
      if (p.results) nr.auditResults = { [p.auditType]: p.results };
      delete nr.auditType; delete nr.results; delete nr.status;
      return nr;
    }
    // Ensure required fields always exist
    return {
      ...p,
      auditTypes: p.auditTypes || [],
      auditResults: p.auditResults || {},
      code: p.code || "",
      name: p.name || "Sans nom",
    };
  });
}

export default function App(){
  const[users,setUsers]=useState(()=>migrateUsers(ld(SK.users,DEFAULT_USERS)));
  const[projects,setProjects]=useState(()=>migrateProjects(ld(SK.projects,[])));
  const[session,setSession]=useState(()=>ld(SK.session,null));
  const[view,setView]=useState("dashboard");
  const[pid,setPid]=useState(null);

  useEffect(()=>{sv(SK.users,users)},[users]);
  useEffect(()=>{sv(SK.projects,projects)},[projects]);
  useEffect(()=>{sv(SK.session,session)},[session]);

  function nav(v,id){setView(v);setPid(id!==undefined&&id!==null?String(id):null)}

  if(!session) return <><style>{fonts}</style><LoginPage onLogin={u=>{setSession(u);setView("dashboard");setPid(null)}} users={users}/></>;

  let cp=null;
  if(view==="view_project"&&pid){cp=projects.find(p=>p&&p.id===pid)||null}

  return <><style>{fonts}</style><div style={{display:"flex",minHeight:"100vh",background:t.bg,fontFamily:"'Plus Jakarta Sans',sans-serif",color:t.text}}>
    <Sidebar user={session} view={view} onNav={nav} onLogout={()=>{setSession(null);setView("dashboard");setPid(null)}} projects={projects.filter(p=>p.userId===session.id)}/>
    <main style={{flex:1,padding:"32px 40px",overflow:"auto",maxHeight:"100vh"}}>
      {view==="dashboard"&&<DashboardView projects={projects} user={session} onNav={nav}/>}
      {view==="new_audit"&&<NewAuditView user={session} onCreate={p=>setProjects(x=>[...x,p])} onNav={nav}/>}
      {view==="projects"&&<ProjectsView projects={projects} user={session} onNav={nav} onDelete={id=>setProjects(x=>x.filter(p=>p.id!==id))}/>}
      {view==="view_project"&&cp&&<ProjectView project={cp} onUpdate={u=>setProjects(x=>x.map(p=>p.id===u.id?u:p))} onDelete={id=>{setProjects(x=>x.filter(p=>p.id!==id));setView("projects");setPid(null)}} onNav={nav}/>}
      {view==="view_project"&&!cp&&<Card style={{textAlign:"center",padding:50}}>
        <div style={{fontSize:48,marginBottom:12}}>❓</div>
        <p style={{color:t.textMuted}}>Projet introuvable</p>
        <Btn onClick={()=>{setView("projects");setPid(null)}} style={{marginTop:16}} icon="←">Retour aux projets</Btn>
      </Card>}
      {view==="admin_users"&&session.role==="admin"&&<AdminUsersView users={users} onSet={setUsers}/>}
      {view==="admin_stats"&&session.role==="admin"&&<AdminStatsView projects={projects} users={users}/>}
    </main>
  </div></>;
}

function migrateUsers(arr){if(!Array.isArray(arr))return DEFAULT_USERS;return arr}
