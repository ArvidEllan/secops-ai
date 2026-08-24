// Shared helpers for all SecOps AI dashboards.
const SecOps = {
  async get(path){ const r = await fetch(path); if(!r.ok) throw new Error(path+' -> '+r.status); return r.json(); },
  async post(path, body){ const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body??{})}); const j = await r.json().catch(()=>({})); if(!r.ok) throw new Error(j.error||path+' -> '+r.status); return j; },

  nav(active){
    const items = [
      ['/', 'Home'],
      ['/risk-dashboard/', 'Risk Dashboard'],
      ['/vuln-triage/', 'DD Triage'],
      ['/attack-surface/', 'Attack Surface'],
      ['/threat-intel/', 'Threat Intel'],
      ['/cloud-landscape/', 'IT Landscape'],
      ['/exec-summary/', 'Exec Summary'],
      '/live-ops/',
      ['/bia-viewer/', 'BIA Viewer'],
      ['/enterprise-arch/', 'Enterprise Arch'],
      ['/mcp-monitor/', 'MCP Monitor'],
    ];
    const nav = items.map((it)=>{
      const [href,label] = Array.isArray(it)?it:[it, it.replace(/\//g,'').replace(/-/g,' ').replace(/^./,c=>c.toUpperCase())];
      return `<a href="${href}" class="${active===href?'active':''}">${label}</a>`;
    }).join('');
    document.body.insertAdjacentHTML('afterbegin',
      `<header class="topbar"><div class="brand">SecOps<span class="dot">.</span>AI</div><nav>${nav}</nav></header>`);
  },

  badge(sev){
    const s = (sev??'').toString().toLowerCase();
    const map = {critical:'b-critical',high:'b-high',medium:'b-medium',low:'b-low',
                 read:'b-read',write:'b-write',ok:'b-ok',true:'b-ok',false:'b-critical',
                 breached:'b-critical',due_soon:'b-medium',on_track:'b-ok',track_only:'b-muted',
                 unknown_date:'b-muted',blocked:'b-critical',monitored:'b-medium',allowed:'b-high'};
    return `<span class="badge ${map[s]||'b-muted'}">${sev}</span>`;
  },

  bandBadge(band, score){
    const cls = band==='Critical'?'b-critical':band==='High'?'b-high':band==='Medium'?'b-medium':'b-low';
    return `<span class="badge ${cls}">Risk ${score} · ${band}</span>`;
  },

  gradeBadge(g){
    const cls = g==='A'||g==='B' ? 'b-ok' : g==='C' ? 'b-medium' : 'b-critical';
    return `<span class="badge ${cls}" title="TLS grade">${g}</span>`;
  },

  heatColor(score){ // 1..25
    if(score>=15) return '#f85149';
    if(score>=10) return '#ff7b72';
    if(score>=5)  return '#d29922';
    return '#3fb950';
  },

  esc(s){ return (s??'').toString().replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); },

  toast(msg){
    const t=document.createElement('div'); t.className='toast'; t.innerHTML=msg;
    document.body.appendChild(t); setTimeout(()=>t.remove(), 5000);
  },

  downloadCSV(filename, rows){
    if(!rows.length){ this.toast('Nothing to export.'); return; }
    const cols = Object.keys(rows[0]);
    const esc = v => '"'+String(v??'').replace(/"/g,'""')+'"';
    const csv = [cols.join(','), ...rows.map(r=>cols.map(c=>esc(r[c])).join(','))].join('\r\n');
    const blob = new Blob([csv], {type:'text/csv'});
    const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=filename; a.click();
    this.toast('Exported <b>'+filename+'</b>');
  },

  fmtTime(iso){ if(!iso) return '—'; const d=new Date(iso); return isNaN(d)?iso:d.toLocaleString(); },

  relTime(iso){
    if(!iso) return '—';
    const d = new Date(iso); if(isNaN(d)) return iso;
    const s = (Date.now()-d.getTime())/1000;
    if(s<0)   { const f=-s; return f<3600?`in ${Math.ceil(f/60)}m`:f<86400?`in ${Math.ceil(f/3600)}h`:`in ${Math.ceil(f/86400)}d`; }
    if(s<60)  return 'just now';
    if(s<3600)return `${Math.floor(s/60)}m ago`;
    if(s<86400)return `${Math.floor(s/3600)}h ago`;
    return `${Math.floor(s/86400)}d ago`;
  },

  // Simple tab helper: renders .tabs buttons bound to section[data-tab] visibility.
  tabs(containerSel, onChange){
    const root = document.querySelector(containerSel);
    root.addEventListener('click', e=>{
      const btn = e.target.closest('button[data-tab]'); if(!btn) return;
      root.querySelectorAll('button[data-tab]').forEach(b=>b.classList.toggle('active', b===btn));
      document.querySelectorAll('[data-tab-panel]').forEach(p=>p.hidden = p.dataset.tabPanel!==btn.dataset.tab);
      if(onChange) onChange(btn.dataset.tab);
    });
  },

  // SSE subscription with auto-reconnect; returns close().
  stream(url, handlers){
    let es, closed=false;
    const connect=()=>{
      es = new EventSource(url);
      for(const [evt,fn] of Object.entries(handlers)) es.addEventListener(evt, e=>{
        try{ fn(JSON.parse(e.data)); }catch{ fn(e.data); }
      });
      es.onerror=()=>{ if(!closed){ es.close(); setTimeout(connect, 3000); } };
    };
    connect();
    return ()=>{ closed=true; es && es.close(); };
  },
};
