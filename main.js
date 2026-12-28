'use strict';
const $ = id => document.getElementById(id);
const api = 'https://cyberpulse.solcen21.workers.dev/';
const labels = {all:'All items',news:'News',breaches:'Breaches',cves:'CVEs',critical:'Critical'};
const endpoints = {news:'feeds?type=news', breaches:'feeds?type=breaches', cves:'board', kev:'signals?scope=kev'};
const hour = 3600000;
const state = {};
const pages = new Map();
let filter = 'all', paused = matchMedia('(prefers-reduced-motion: reduce)').matches;
let lastCheck, manualUntil = 0;
const utc = date => new Date(date).toISOString().slice(11,19)+' UTC';
const stamp = date => new Date(date).toISOString().slice(5,16).replace('T',' ')+' UTC';
const nvdDate = date => Date.parse(/(Z|[+-]\d\d:\d\d)$/i.test(date) ? date : date+'Z');
function node(tag, text, className='') {
    const el = document.createElement(tag);
    el.textContent = text;
    el.className = className;
    return el;
}
function link(title, url) {
    if (!/^https?:\/\//i.test(url)) return node('b',title);
    const a = node('a',title);
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
}
const detail = id => 'https://cyberpulse.solcen21.com/#/cve/'+encodeURIComponent(id);
async function get(path) {
    const response = await fetch(api+path,{signal:AbortSignal.timeout(35000)});
    if (!response.ok) throw Error('HTTP '+response.status);
    return response.json();
}
async function readBoard(data) {
    const items = [];
    for (const {key,count} of data.pages) {
        const rows = pages.get(key) || await get('board?page='+encodeURIComponent(key));
        if (!Array.isArray(rows) || rows.length !== count) throw Error('Incomplete CVE page');
        pages.set(key,rows);
        for (const [id,date,score,product,description] of rows) {
            const time = nvdDate(date);
            if (time < Date.now()-168*hour) break;
            if (/^\s*(Rejected reason:|\*\*\s*REJECT)/i.test(description)) continue;
            items.push({id,time,score,title:[id,product].filter(Boolean).join(' · '),
                source:'NVD',description,link:detail(id)});
        }
        if (rows.length && nvdDate(rows.at(-1)[1]) < Date.now()-168*hour) break;
    }
    for (const key of pages.keys()) if (!data.pages.some(p=>p.key===key)) pages.delete(key);
    return items;
}
async function load(type) {
    const previous = state[type];
    const path = endpoints[type];
    try {
        const data = await get(path+(path.includes('?')?'&':'?')+'since='+encodeURIComponent(previous?.updated||''));
        if (data.unchanged && previous?.updated) {
            previous.failed = false;
            return;
        }
        if (type==='kev') {
            if (!data.kev?.catalog) throw Error('Missing catalog');
            state.kev = data.kev;
            return;
        }
        if (!data.ok || !Array.isArray(data.items)) throw Error('Missing feed');
        const items = type==='cves' ? await readBoard(data) :
            data.items.map(row=>({...row,time:Date.parse(row.pubDate)}));
        state[type] = {items:items.map(row=>({...row,type})),updated:data.health?.updated,
            missing:data.health?.sources?.filter(s=>!s.ok).length};
    } catch (error) {
        console.warn(type,error);
        state[type] = {...previous,failed:true};
    }
}
function card(item) {
    const el = node('article','',item.type);
    const meta = node('div','','meta');
    const severity = item.score>=9?'Critical':item.score>=7?'High':'CVE';
    const tag = item.id ? severity+(item.score>0?' · CVSS '+item.score:'') : labels[item.type];
    meta.append(node('b',tag),node('div',item.source||''));
    if (item.score>=9) el.className='critical';
    if (item.id && state.kev?.catalog?.[item.id]) meta.append(node('b','CISA KEV'));
    meta.append(node('time',stamp(item.time)));
    const title = node('h3','');
    title.append(link(item.title,item.link));
    el.append(meta,title);
    if (item.description) el.append(node('p',item.description));
    return el;
}
function render(reset=false) {
    const unique = new Map();
    for (const type of ['breaches','news','cves']) {
        for (const row of state[type]?.items||[]) {
            const key = row.id || row.link || row.title;
            if (key && !unique.has(key) && row.time<=Date.now()) unique.set(key,row);
        }
    }
    const sorted = [...unique.values()].sort((a,b)=>b.time-a.time);
    const hours = [24,72,168].find(h=>sorted[0]?.time>=Date.now()-h*hour) || 168;
    const all = sorted.filter(row=>row.time>=Date.now()-hours*hour);
    $('period').textContent = 'LAST '+(hours===168?'7D':hours+'H');
    const feed = $('feed');
    for (const [key,label] of Object.entries(labels)) {
        const rows = all.filter(row=>key==='all'||row.type===key||(key==='critical'&&row.score>=9));
        const button = $(key+'Tab');
        button.setAttribute('aria-pressed',key===filter);
        button.lastChild.textContent = rows.length;
        if (key!==filter) continue;
        const offset = reset ? 0 : feed.scrollTop;
        feed.replaceChildren(...rows.map(card));
        if (!rows.length) feed.append(node('article','No matching items in the available feeds.'));
        feed.scrollTop = offset;
    }
    const recent = Object.entries(state.kev?.catalog||{}).sort((a,b)=>b[1].added.localeCompare(a[1].added));
    $('kev').replaceChildren(...recent.slice(0,4).map(([id,k])=>{
        const a = link('',detail(id));
        const line = node('div',id,'row');
        line.append(node('time',k.added));
        a.append(line,k.product||k.vendor);
        return a;
    }));
    if (!recent.length) $('kev').textContent='Catalog unavailable';
    if (lastCheck) health();
}
function health() {
    const issues = [];
    $('health').replaceChildren(...Object.keys(endpoints).map(key=>{
        const s = state[key]||{};
        const updated = Date.parse(s.updated);
        const age = Date.now()-updated;
        const problem = s.failed ? (s.items||s.catalog?'Cached':'Unavailable') :
            !Number.isFinite(age)?'Unknown age':age < -hour?'Clock mismatch':
            age>(key==='kev'?72:6)*hour?'Stale':s.missing?s.missing+' sources down':'';
        const name = labels[key]||'CISA KEV';
        if (problem) issues.push(name+' · '+problem);
        const row = node('div',name,'row');
        const info = node('span',problem||stamp(updated),problem?'warn':'good');
        if (Number.isFinite(updated)) info.title = new Date(updated).toUTCString();
        row.append(info);
        return row;
    }));
    $('status').className = issues.length?'warn':'';
    $('status').textContent = 'Checked '+utc(lastCheck)+'  /  '+(issues.join('  /  ')||'Feeds current')+'  /  Refresh every 10 min';
}
async function refresh() {
    if ($('refresh').disabled) return;
    $('refresh').disabled=true;
    $('refresh').textContent='Checking…';
    try {
        await Promise.all(Object.keys(endpoints).map(async key=>{
            await load(key);
            if (!lastCheck && key!=='kev') render();
        }));
        lastCheck=Date.now();
        render();
    } finally {
        $('refresh').disabled=false;
        $('refresh').textContent='Refresh';
    }
}
for (const [key,label] of Object.entries(labels)) {
    const b=node('button',label,key);
    b.id=key+'Tab';
    b.append(node('strong','–'));
    b.onclick=()=>{filter=key;render(true)};
    document.querySelector('nav').append(b);
}
function showPause() { $('pause').textContent=paused?'Resume':'Pause'; }
$('pause').onclick=()=>{paused=!paused;showPause()};
$('refresh').onclick=refresh;
showPause();
const feed=$('feed');
for (const event of ['wheel','touchmove','pointerdown','keydown']) {
    feed.addEventListener(event,()=>{manualUntil=Date.now()+8000},{passive:true});
}
let last=0, distance=0;
function scrollFrame(now) {
    if (!paused && Date.now()>manualUntil && !feed.querySelector('a:focus-visible') && feed.scrollHeight>feed.clientHeight) {
        distance+=Math.min(now-last,100)*0.024;
        if (distance>=1) {
            if (feed.scrollTop+feed.clientHeight>=feed.scrollHeight-1) feed.scrollTop=0;
            else feed.scrollTop+=Math.floor(distance);
            distance%=1;
        }
    }
    last=now;
    requestAnimationFrame(scrollFrame);
}
requestAnimationFrame(scrollFrame);
function tick(){ $('clock').textContent=utc(Date.now()); }
tick();
setInterval(tick,1000);
refresh();
setInterval(refresh,600000);
