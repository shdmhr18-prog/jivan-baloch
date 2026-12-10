(()=>{
"use strict";
const apiPath="/api/owner/servers";
const nav=document.querySelector(".nav");
const content=document.querySelector(".content");
if(!nav||!content||typeof api!=="function")return;
const button=document.createElement("button");
button.dataset.tab="servers";
button.innerHTML='<span class="nav-icon">⌁</span>مدیریت سرورها';
nav.insertBefore(button,nav.querySelector('[data-tab="discounts"]'));
const section=document.createElement("section");
section.id="tab-servers";section.className="tab";
section.innerHTML=`
 <div class="heading"><div class="eyebrow">NETWORK INFRASTRUCTURE</div><h1>اتاق کنترل <span>سرورها</span></h1><p>ثبت و مدیریت مقصدهای سرویس، منطقه، ظرفیت اشتراک فعال و وضعیت دستی. سقف ظرفیت در کنترل مالک بررسی می‌شود؛ وضعیت آنلاین به‌معنی تست زنده اتصال فروشنده نیست.</p></div>
 <div class="panel"><div class="panel-head"><h2>افزودن سرور یا نود جدید</h2><span class="pill">اطلاعات غیرمحرمانه</span></div>
 <form id="serverCreateForm" class="grid">
  <label class="field span-6">نام نمایشی<input name="label" maxlength="100" required placeholder="مثلاً Istanbul Gaming 01"></label>
  <label class="field span-3">منطقه<input name="region" maxlength="32" required placeholder="TR-IST"></label>
  <label class="field span-3">سقف اشتراک فعال<input name="capacity_limit" type="number" min="0" max="10000000" value="0" required><small>عدد صفر یعنی سقف تعریف نشده است.</small></label>
  <label class="field span-6">شناسه سرور در پنل فروشنده (بدون رمز/API Key)<input name="provider_ref" maxlength="128" placeholder="اختیاری"></label>
  <fieldset class="field span-6" style="border:0;margin:0;padding:0"><legend>پروتکل‌های پشتیبانی‌شده</legend><div style="display:flex;gap:16px;flex-wrap:wrap;padding:10px 0"><label style="display:flex;align-items:center;gap:8px"><input type="checkbox" name="supported_protocols" value="V2RAY"> V2Ray / Xray</label><label style="display:flex;align-items:center;gap:8px"><input type="checkbox" name="supported_protocols" value="WIREGUARD"> WireGuard</label></div><small>فقط پروتکل‌هایی را انتخاب کن که پشتیبانی آن‌ها از فروشنده تأیید شده است.</small></fieldset>
  <label class="field span-3">وضعیت<select name="status"><option value="unconfigured">پیکربندی‌نشده</option><option value="offline">خاموش</option><option value="maintenance">تعمیرات</option></select></label>
  <div class="span-3" style="display:flex;align-items:end"><button class="btn primary" type="submit">＋ ثبت سرور</button></div>
 </form><div id="serverMessage" class="notice-line" aria-live="polite"></div></div>
 <div class="panel"><div class="panel-head"><h2>فهرست زیرساخت</h2><button class="btn secondary" id="reloadServers" type="button">↻ تازه‌سازی</button></div><div id="serverList" class="table-wrap"><div class="empty">برای دریافت فهرست، تازه‌سازی را بزن.</div></div></div>
 <div class="panel" id="serverEditPanel" hidden>
  <div class="panel-head"><h2>ویرایش اطلاعات سرور</h2><button class="btn secondary" id="cancelServerEdit" type="button">بستن</button></div>
  <form id="serverEditForm" class="grid">
   <input type="hidden" name="id">
   <label class="field span-6">نام نمایشی<input name="label" maxlength="100" required></label>
   <label class="field span-3">منطقه<input name="region" maxlength="32" required></label>
   <label class="field span-3">سقف اشتراک فعال<input name="capacity_limit" type="number" min="0" max="10000000" required><small>صفر یعنی بدون سقف تعریف‌شده.</small></label>
   <label class="field span-6">شناسه سرور فروشنده (بدون رمز/API Key)<input name="provider_ref" maxlength="128"></label>
   <fieldset class="field span-6" style="border:0;margin:0;padding:0"><legend>پروتکل‌های پشتیبانی‌شده</legend><div style="display:flex;gap:16px;flex-wrap:wrap;padding:10px 0"><label style="display:flex;align-items:center;gap:8px"><input type="checkbox" name="supported_protocols" value="V2RAY"> V2Ray / Xray</label><label style="display:flex;align-items:center;gap:8px"><input type="checkbox" name="supported_protocols" value="WIREGUARD"> WireGuard</label></div></fieldset>
   <label class="field span-3">وضعیت<select name="status"><option value="unconfigured">پیکربندی‌نشده</option><option value="online">آنلاین (ثبت دستی)</option><option value="offline">خاموش</option><option value="maintenance">تعمیرات</option></select></label>
   <div class="span-3" style="display:flex;align-items:end;gap:8px"><button class="btn primary" type="submit">ذخیره تغییرات</button></div>
  </form><div id="serverEditMessage" class="notice-line" aria-live="polite"></div>
 </div>
 <div class="panel"><p class="muted">نکته امنیتی: کلید API و رمز پنل فروشنده را اینجا وارد نکن. اتصال واقعی، صدور کانفیگ و همگام‌سازی مصرف پس از دریافت مستندات رسمی فروشنده و ذخیره امن Secretها پیاده‌سازی می‌شود.</p></div>`;
content.appendChild(section);
const titles=document.getElementById("pageTitle");
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function statusLabel(s){return ({unconfigured:"پیکربندی‌نشده",online:"آنلاین (ثبت دستی)",offline:"خاموش",maintenance:"تعمیرات"})[s]||s;}
async function loadServers(){
 const box=document.getElementById("serverList");box.innerHTML='<div class="empty">در حال دریافت اطلاعات...</div>';
 try{
  const data=await api("/owner/servers");const rows=data.servers||[];
  if(!rows.length){box.innerHTML='<div class="empty">هنوز سروری ثبت نشده است.</div>';return;}
  box.innerHTML='<table><thead><tr><th>نام</th><th>منطقه</th><th>شناسه فروشنده</th><th>اشتراک فعال / سقف</th><th>پروتکل‌ها</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody>'+rows.map(x=>'<tr data-server="'+esc(x.id)+'"><td><b>'+esc(x.label)+'</b></td><td>'+esc(x.region)+'</td><td>'+esc(x.provider_ref||"—")+'</td><td>'+Number(x.active_subscriptions||0)+' / '+(Number(x.capacity_limit||0)>0?Number(x.capacity_limit):'بدون سقف')+'</td><td>'+esc((x.supported_protocols||'').split(',').filter(Boolean).join(' / ')||'ثبت‌نشده')+'</td><td>'+esc(statusLabel(x.status))+'</td><td><button class="btn secondary server-edit" type="button">ویرایش</button> <button class="btn danger server-off" type="button">خاموش‌کردن</button></td></tr>').join("")+'</tbody></table>';
  box.querySelectorAll(".server-edit").forEach(b=>b.addEventListener("click",()=>editServer(rows.find(x=>x.id===b.closest("tr").dataset.server))));
  box.querySelectorAll(".server-off").forEach(b=>b.addEventListener("click",async()=>{const x=rows.find(y=>y.id===b.closest("tr").dataset.server);if(!x)return;if(!confirm("وضعیت این سرور به خاموش تغییر کند؟"))return;try{await api("/owner/servers/"+encodeURIComponent(x.id),{method:"PATCH",body:JSON.stringify({status:"offline"})});await loadServers();await loadPlanBindings();}catch(e){alert(e.message);}}));
 }catch(e){box.innerHTML='<div class="empty">'+esc(e.message)+'</div>';}
}
async function editServer(x){
 if(!x)return;
 const panel=document.getElementById("serverEditPanel"),form=document.getElementById("serverEditForm");
 form.elements.id.value=x.id;
 form.elements.label.value=x.label||"";
 form.elements.region.value=x.region||"";
 form.elements.capacity_limit.value=String(x.capacity_limit??0);
 form.elements.provider_ref.value=x.provider_ref||"";
 form.elements.status.value=x.status||"unconfigured";
 const supported=String(x.supported_protocols||"").split(",").map(v=>v.trim().toUpperCase());
 form.querySelectorAll('input[name="supported_protocols"]').forEach(el=>{el.checked=supported.includes(el.value);});
 document.getElementById("serverEditMessage").textContent="";
 panel.hidden=false;
 panel.scrollIntoView({behavior:"smooth",block:"start"});
 form.elements.label.focus({preventScroll:true});
}
document.getElementById("serverCreateForm").addEventListener("submit",async e=>{
 e.preventDefault();const f=e.currentTarget;const b=f.querySelector('button[type="submit"]');b.disabled=true;
 const fd=new FormData(f);const body=Object.fromEntries(fd.entries());body.supported_protocols=fd.getAll("supported_protocols");body.capacity_limit=Number(body.capacity_limit);
 try{await api("/owner/servers",{method:"POST",body:JSON.stringify(body)});f.reset();f.elements.capacity_limit.value="0";document.getElementById("serverMessage").textContent="سرور ثبت شد.";await loadServers();await loadPlanBindings();}
 catch(err){document.getElementById("serverMessage").textContent=err.message;}
 finally{b.disabled=false;}
});
document.getElementById("reloadServers").addEventListener("click",loadServers);
document.getElementById("cancelServerEdit").addEventListener("click",()=>{document.getElementById("serverEditPanel").hidden=true;});
document.getElementById("serverEditForm").addEventListener("submit",async e=>{
 e.preventDefault();const form=e.currentTarget,submit=form.querySelector('button[type="submit"]'),message=document.getElementById("serverEditMessage");
 const fd=new FormData(form),id=String(fd.get("id")||"");
 const body={label:String(fd.get("label")||"").trim(),region:String(fd.get("region")||"").trim(),capacity_limit:Number(fd.get("capacity_limit")),provider_ref:String(fd.get("provider_ref")||"").trim(),status:String(fd.get("status")||"unconfigured"),supported_protocols:fd.getAll("supported_protocols")};
 if(!id||!body.label||!body.region||!Number.isSafeInteger(body.capacity_limit)||body.capacity_limit<0){message.textContent="اطلاعات واردشده معتبر نیست.";return;}
 submit.disabled=true;message.textContent="در حال ذخیره...";
 try{await api("/owner/servers/"+encodeURIComponent(id),{method:"PATCH",body:JSON.stringify(body)});message.textContent="تغییرات سرور ذخیره شد.";await loadServers();await loadPlanBindings();document.getElementById("serverEditPanel").hidden=true;}
 catch(err){message.textContent=err.message||"ذخیره تغییرات انجام نشد.";}
 finally{submit.disabled=false;}
});
button.addEventListener("click",()=>{document.querySelectorAll("[data-tab]").forEach(b=>b.classList.remove("active"));document.querySelectorAll(".tab").forEach(t=>t.classList.remove("active"));button.classList.add("active");section.classList.add("active");titles.textContent="مدیریت سرورها";loadServers();loadPlanBindings();});

const assignment=document.createElement("div");
assignment.className="panel";
assignment.innerHTML='<div class="panel-head"><h2>اتصال پلن به سرور</h2></div><div class="grid"><label class="field span-6">پلن<select id="serverPlanSelect"></select></label><label class="field span-6">سرور مقصد<select id="serverAssignSelect"></select></label><div class="span-12"><button class="btn primary" id="savePlanServer" type="button">ذخیره تخصیص سرور</button><div id="serverAssignMessage" class="notice-line" aria-live="polite"></div></div></div><p class="muted">این کار فقط پلن را به رکورد سرور وصل می‌کند؛ تا زمان اتصال API فروشنده، صدور VPN و سنجش آنلاین فعال نمی‌شود.</p>';
section.appendChild(assignment);
async function loadPlanBindings(){
 const planSelect=document.getElementById("serverPlanSelect");
 const serverSelect=document.getElementById("serverAssignSelect");
 try{
  const [pd,sd]=await Promise.all([api("/owner/plans"),api("/owner/servers")]);
  const plans=pd.plans||[],servers=sd.servers||[];
  planSelect.innerHTML=plans.map(p=>'<option value="'+esc(p.id)+'">'+esc(p.title)+' · '+esc(p.protocol||"V2RAY")+'</option>').join("");
  serverSelect.innerHTML='<option value="">بدون تخصیص</option>'+servers.map(x=>'<option value="'+esc(x.id)+'">'+esc(x.label)+' · '+esc(x.region)+'</option>').join("");
  const sync=()=>{const p=plans.find(x=>x.id===planSelect.value);serverSelect.value=p?.server_id||"";};
  planSelect.onchange=sync;sync();
 }catch(e){planSelect.innerHTML='<option value="">'+esc(e.message)+'</option>';}
}
document.getElementById("savePlanServer").addEventListener("click",async()=>{
 const planId=document.getElementById("serverPlanSelect").value;
 const button=document.getElementById("savePlanServer"),message=document.getElementById("serverAssignMessage");
 if(!planId){message.textContent="ابتدا یک پلن انتخاب کن.";return;}
 button.disabled=true;message.textContent="در حال ذخیره تخصیص...";
 try{
  await api("/owner/plans/"+encodeURIComponent(planId),{method:"PATCH",body:JSON.stringify({server_id:document.getElementById("serverAssignSelect").value||null})});
  message.textContent="تخصیص سرور پلن ذخیره شد.";
  await loadPlanBindings();
 }catch(e){message.textContent=e.message||"ذخیره تخصیص انجام نشد.";}
 finally{button.disabled=false;}
});

})();