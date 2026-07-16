// Shared helpers for all SecOps AI dashboards.
const SecOps = {
  async get(path){ const r = await fetch(path); if(!r.ok) throw new Error(path+' -> '+r.status); return r.json(); },

  nav(active){
    const items = [
      ['/', 'Home'],
      ['/risk-dashboard/', 'Risk Dashboard'],
      ['/vuln-triage/', 'DD Triage'],
      ['/bia-viewer/', 'BIA Viewer'],
      ['/enterprise-arch/', 'Enterprise Arch'],
      ['/mcp-monitor/', 'MCP Monitor'],
    ];
    const nav = items.map(([href,label]) =>
      `<a href="${href}" class="${active===href?'active':''}">${label}</a>`).join('');
    document.body.insertAdjacentHTML('afterbegin',
      `<header class="topbar"><div class="brand">SecOps<span class="dot">.</span>AI</div><nav>${nav}</nav></header>`);
  },

  badge(sev){
    const s = (sev||'').toString().toLowerCase();
    const map = {critical:'b-critical',high:'b-high',medium:'b-medium',low:'b-low',
                 read:'b-read',write:'b-write',ok:'b-ok',true:'b-ok',false:'b-critical'};
    return `<span class="badge ${map[s]||'b-muted'}">${sev}</span>`;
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

  fmtTime(iso){ if(!iso) return '—'; const d=new Date(iso); return isNaN(d)?iso:d.toLocaleString(); }
};
