(()=>{
"use strict";
const nav=document.querySelector(".nav"),content=document.querySelector(".content");
if(!nav||!content||typeof api!=="function")return;
const button=document.createElement("button");button.dataset.tab="subscriptions";button.innerHTML='<span class="nav-icon">◷</span>مدیریت اشتراک‌ها';nav.insertBefore(button,nav.querySelector('[data-tab="tickets"]'));
const section=document.createElement("section");section.id="tab-subscriptions";section.className="tab";
section.innerHTML=`
<div class="heading"><div class="eyebrow">SUBSCRIPTION LIFECYCLE</div><h1>مدیریت <span>اشتراک‌ها</span></h1><p>نمایش وضعیت ثبت‌شده اشتراک، زمان انقضا، حجم مصرفی و وضعیت وجود کانفیگ. این بخش فعلاً فقط خواندنی است؛ فعال‌سازی، تمدید یا تغییر مصرف بدون تأیید پرداخت و پنل واقعی انجام نمی‌شود.</p></div>
<div class="grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:14px"><div class="panel"><small>کل اشتراک‌ها</small><h2 id="subTotal">—</h2></div><div class="panel"><small>فعال</small><h2 id="subActive">—</h2></div><div class="panel"><small>در انتظار</small><h2 id="subPending">—</h2></div><div class="panel"><small>منقضی‌شده</small><h2 id="subExpired">—</h2></div><div class="panel"><small>انقضا در ۷ روز</small><h2 id="subExpiring">—</h2></div></div>
<div class="panel"><div class="panel-head"><h2>فهرست اشتراک‌ها</h2><button class="btn secondary" id="subReload" type="button">↻ تازه‌سازی</button></div>
<form id="subFilterForm" class="grid"><label class="field">جست‌وجو<input id="subSearch" type="search" placeholder="ایمیل، شناسه اشتراک، سفارش یا پلن"></label><label class="field">وضعیت<select id="subStatus"><option value="">همه وضعیت‌ها</option><option value="active">فعال</option><option value="pending">در انتظار</option><option value="expired">منقضی</option><option value="suspended">معلق</option><option value="revoked">لغوشده</option></select></label><label class="field">انقضا<select id="subExpiry"><option value="">همه زمان‌ها</option><option value="7">در ۷ روز آینده</option><option value="30">در ۳۰ روز آینده</option></select></label><div class="field" style="display:flex;align-items:end"><button class="btn" type="submit">اعمال فیلتر</button></div></form>
<p class="muted" id="subCount">—</p><div id="subTable" class="table-wrap"><div class="empty">برای دریافت اشتراک‌ها آماده است.</div></div>
<div class="actions" style="display:flex;justify-content:space-between;align-items:center;margin-top:12px"><button class="btn secondary" id="subPrev" type="button">صفحه قبل</button><span id="subPage" class="muted">صفحه ۱</span><button class="btn secondary" id="subNext" type="button">صفحه بعد</button></div></div>
<div class="panel"><p class="muted">توجه: «کانفیگ ذخیره‌شده» فقط وجود یک رکورد در جدول اطلاعات کانفیگ را نشان می‌دهد؛ رمزنگاری واقعی، مدیریت کلید و صدور/ابطال کانفیگ هنوز در Worker پیاده‌سازی نشده‌اند. این وضعیت به معنی وجود کانفیگ امن یا فعال‌بودن اتصال WireGuard نیست. حجم و زمان فقط بر اساس داده‌های ثبت‌شده در پایگاه داده نمایش داده می‌شوند؛ همگام‌سازی واقعی مصرف هنوز به API فروشنده نیاز دارد.</p></div>`;
content.appendChild(section);
const $=id=>document.getElementById(id);let page=1,total=0,limit=20;
const fmtBytes=n=>{if(n===null||n===undefined)return "نامحدود/ثبت‌نشده";let v=Number(n);if(!Number.isFinite(v))return "—";const u=["B","KB","MB","GB","TB"];let i=0;while(v>=1024&&i<u.length-1){v/=1024;i++;}return (i===0?Math.round(v):v.toFixed(1))+" "+u[i];};
const fmtDate=n=>n?new Date(Number(n)*1000).toLocaleString("fa-IR"):"—";
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const statusLabel=s=>({active:"فعال",pending:"در انتظار",expired:"منقضی",suspended:"معلق",revoked:"لغوشده"}[s]||s||"—");
async function load(){
 $("subTable").innerHTML='<div class="empty">در حال دریافت اطلاعات...</div>';
 const params=new URLSearchParams({page:String(page),limit:String(limit),q:$("subSearch").value.trim(),status:$("subStatus").value});if($("subExpiry").value)params.set("expiring_days",$("subExpiry").value);
 try{const data=await api("/owner/subscriptions?"+params.toString());const x=data.summary||{};
 $("subTotal").textContent=Number(x.total||0).toLocaleString("fa-IR");$("subActive").textContent=Number(x.active||0).toLocaleString("fa-IR");$("subPending").textContent=Number(x.pending||0).toLocaleString("fa-IR");$("subExpired").textContent=Number(x.expired||0).toLocaleString("fa-IR");$("subExpiring").textContent=Number(x.expiring_7d||0).toLocaleString("fa-IR");
 total=Number(data.total||0);$("subCount").textContent="تعداد نتایج: "+total.toLocaleString("fa-IR");$("subPage").textContent="صفحه "+page.toLocaleString("fa-IR")+" از "+Math.max(1,Math.ceil(total/limit)).toLocaleString("fa-IR");$("subPrev").disabled=page<=1;$("subNext").disabled=page*limit>=total;
 const rows=data.subscriptions||[];if(!rows.length){$("subTable").innerHTML='<div class="empty">اشتراکی با این فیلتر پیدا نشد.</div>';return;}
 $("subTable").innerHTML='<table><thead><tr><th>مشتری / شناسه</th><th>پلن / سرور</th><th>وضعیت</th><th>انقضا</th><th>مصرف / باقیمانده</th><th>کانفیگ</th></tr></thead><tbody>'+rows.map(r=>{
 const quota=Number(r.quota_bytes||0),used=Number(r.usage_bytes||0),usage=quota>0?fmtBytes(used)+" از "+fmtBytes(quota)+" ("+Number(r.usage_percent||0)+"%)":"مصرف نامشخص";
 const expiry=r.expires_at?fmtDate(r.expires_at)+(r.effective_status==="expired"?" · گذشته":r.effective_status==="active"&&Number(r.days_until_expiry)<=7?" · "+Math.max(0,Number(r.days_until_expiry))+" روز تا انقضا":""):"ثبت‌نشده";
 const credential=r.credential_state==="stored"?"رکورد ذخیره‌شده":r.credential_state==="revoked"?"ابطال‌شده":"وجود ندارد";
 return '<tr><td>'+esc(r.customer_email)+'<br><small>'+esc(r.id)+'</small></td><td>'+esc(r.plan_title||"—")+'<br><small>'+esc(r.server_label||"بدون سرور تخصیص‌یافته")+'</small></td><td>'+esc(statusLabel(r.effective_status))+'</td><td>'+esc(expiry)+'</td><td>'+esc(usage)+'<br><small>باقی‌مانده: '+esc(fmtBytes(r.remaining_bytes))+'</small></td><td>'+esc(credential)+'</td></tr>';
 }).join("")+'</tbody></table>';
 }catch(error){$("subTable").innerHTML='<div class="empty">'+esc(error.message||"دریافت اطلاعات ناموفق بود")+'</div>';}
}
button.addEventListener("click",()=>{document.querySelectorAll("[data-tab]").forEach(b=>b.classList.remove("active"));document.querySelectorAll(".tab").forEach(t=>t.classList.remove("active"));button.classList.add("active");section.classList.add("active");const title=$("pageTitle");if(title)title.textContent="مدیریت اشتراک‌ها";load();});
$("subFilterForm").addEventListener("submit",e=>{e.preventDefault();page=1;load();});$("subReload").addEventListener("click",load);$("subPrev").addEventListener("click",()=>{if(page>1){page--;load();}});$("subNext").addEventListener("click",()=>{if(page*limit<total){page++;load();}});
})();