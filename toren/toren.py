"""De Verkeerstoren • lokale roosterproef, Python 3.9+"""
import os, sqlite3, secrets, hashlib, getpass, time
from pathlib import Path
from datetime import date,timedelta
from html import escape as h
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server, WSGIRequestHandler

os.umask(0o077)
root=Path('/data')
root.mkdir(mode=0o700,exist_ok=True)
db=sqlite3.connect(root/'rooster.db')
q=db.execute
q('create table if not exists people(name text primary key, salt blob, pw blob, admin int)')
q('create table if not exists shifts(id integer primary key autoincrement,name text,d text,a text,b text,role text)')
q('create table if not exists support_names(pos integer primary key,name text unique)')
q('create temp view scheduled as select * from shifts where name not in (select name from support_names where pos=0 and name is not null)')
q('create table if not exists away(name text,d text,primary key(name,d))')
q('create table if not exists jan27_notes(k text primary key,v text)')
q('create table if not exists shift_reason(sid integer primary key, reason text not null)')
q('create trigger if not exists forget_reason after delete on shifts begin delete from shift_reason where sid=old.id; end')
q("create temp view if not exists visible_reasons as select sid,reason from shift_reason where reason <> 'Bijstand bij één ingeroosterde medewerker'")
db.commit()
sessions={}
csrf=secrets.token_urlsafe(32)
failures=[]
def digest(p,s):
    return hashlib.pbkdf2_hmac('sha256',p.encode(),s,600000)
def add(n,p,admin=0):
    if not 1<=len(n)<=40 or len(p)<12: raise ValueError
    s=os.urandom(16)
    q('insert into people values(?,?,?,?)',(n,s,digest(p,s),admin))
q('create table if not exists activation(name text primary key,code text,expires integer)')
def provision(suffix):
    if not suffix:return
    with db:
        q('begin immediate')
        names={n for n, in q('select name from roster_names union select name from scheduled')}
        existing={n.casefold() for n, in q('select name from people')}
        created=0
        for n in sorted(names):
            if n.casefold() in existing or not n or len(n+suffix)<12:continue
            add(n,n+suffix)
            q('insert into activation values(?,?,?)',(n,secrets.token_hex(5),int(time.time())+14*86400))
            existing.add(n.casefold())
            created+=1
    logging.warning('Roosteraccounts: %d namen, %d nieuw, %d wachtend',len(names),created,q('select count(*) from activation').fetchone()[0])

def activate(n,f,now,row):
    ticket=q('select code,expires from activation where name=?',(n,)).fetchone()
    if not ticket:return row if q('select 1 from people where name=? and pw=?',(n,row[1])).fetchone() else None
    if row[2] or ticket[1]<now or not secrets.compare_digest(ticket[0].encode(),f.get('code','').strip().lower().encode()):return None
    new=f.get('new','')
    if len(new)<12 or new.casefold()==f['p'].casefold() or new!=f.get('again'):return None
    salt=os.urandom(16)
    pw=digest(new,salt)
    with db:
        if q('delete from activation where name=? and code=? and expires>=?',(n,ticket[0],now)).rowcount!=1:return None
        q('update people set salt=?,pw=? where name=? and admin=0',(salt,pw,n))
    return salt,pw,0

q('create table if not exists recovery(name text primary key, fingerprint text, expires real, attempts integer)')

def issue_reset(name,now):
    if not q('select 1 from people where name=? and admin=0 and name not in (select name from activation)',(name,)).fetchone():raise ValueError
    code=secrets.token_hex(8)
    q('insert or replace into recovery values(?,?,?,5)',(name,key_for(code),now+900))
    return '-'.join(code[i:i+4] for i in range(0,16,4))

def reset_password(name,f,now):
    new=f.get('new','')
    if not 12<=len(new)<=256 or new!=f.get('again'):
        return 'Gebruik 12 tot 256 tekens en vul twee keer hetzelfde nieuwe wachtwoord in.'
    code=f.get('reset','').strip().lower().replace('-','').replace(' ','')
    with db:
        db.execute('begin immediate')
        ticket=q('select fingerprint from recovery join people using(name) where name=? and admin=0 and expires>? and attempts>0',(name,now)).fetchone()
        if not ticket or not secrets.compare_digest(ticket[0],key_for(code)):
            q('update recovery set attempts=attempts-1 where name=? and attempts>0',(name,))
            return 'Controleer je naam en herstelcode. Vraag bij de planner een nieuwe code aan als de oude is verlopen of opgebruikt.'
        salt=os.urandom(16)
        q('update people set salt=?,pw=? where name=? and admin=0',(salt,digest(new,salt),name))
        q('delete from recovery where name=?',(name,))
        q('delete from devices where name=?',(name,))
    for token,row in list(sessions.items()):
        if row[0]==name:sessions.pop(token,None)
    return ''

def tickets(form):
    out='<section><details><summary>Medewerkers · activatiecodes en wachtwoordherstel</summary><p>Geef de code persoonlijk door. Een code is 14 dagen geldig en vervalt bij het instellen van een eigen wachtwoord.</p>'
    for n,code,until in q('select p.name,a.code,a.expires from people p left join activation a on p.name=a.name where p.admin=0 order by p.name'):
        out+='<main><b>'+h(n)+'</b> · '
        if code:
            out+=('<code>'+h(code)+'</code>' if until>=time.time() else 'Verlopen')
            out+=form('renew_code','<input type=hidden name=n value="'+h(n)+'">','Code vervangen')
        else:out+='Actief'+form('issue_reset','<input type=hidden name=n value="'+h(n)+'">','Herstelcode maken')
        out+='</main>'
    return out+'</details></section>'

style="""<!doctype html><html lang=nl><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1"><title>De Verkeerstoren · Rooster</title>
<style>body{background:#f3f5f6;color:#153247;font:16px system-ui;margin:auto;max-width:1080px;padding:4vw}header{background:#52684d;color:white;padding:22px;border-radius:16px;border-bottom:5px solid #f4586e}small{letter-spacing:2px}section,article{background:white;border-radius:12px;padding:16px;margin:12px 0}form,nav{display:flex;flex-wrap:wrap;gap:8px;align-items:end}input,select,button,a{font:inherit;padding:9px;border-radius:7px;border:1px solid #bccbd1;max-width:100%}button,a{background:#52684d;color:white;text-decoration:none;cursor:pointer;border:none}label{display:grid;font-size:14px;gap:4px}p{border-left:4px solid #e6aa48;padding:9px;background:#fff7e7}article{display:grid;grid-template-columns:115px 1fr;gap:10px}div form{display:inline}div button{font-size:13px;background:#82413c;padding:5px}main{padding:7px;border-bottom:1px solid #dae2e6}summary{cursor:pointer} @media(max-width:600px){article{display:block}}@media print{section,form,nav,button,details{display:none}article{break-inside:avoid}}</style>
<header class="identity"><!--badge--><div><small>YPENBURG &nbsp; / &nbsp; TEAMROOSTER</small><h2>De Verkeerstoren</h2></div></header>"""
import json,re
import urllib.request,threading,base64,zlib,statistics,logging
from datetime import datetime
FOUR={}
HIST={}
WEATHER={}
def setup_counts():
    global HIST,FOUR
    raw=json.loads((root/'options.json').read_text()).get('januari_omzet')
    if raw:
        rows=json.loads(zlib.decompressobj().decompress(base64.b64decode(raw),65536))
        assert all(date.fromisoformat(k).month==1 and len(v)==7 and all(type(t)==int for t in v) for k,v in rows.items())
        FOUR={k:v for k,v in rows.items() if 2023<=int(k[:4])<=2026}
        HIST={k:v for k,v in rows.items() if k.startswith("2026-01-")}
    saved=q("select payload from snapshots where id=28").fetchone()
    if saved:FOUR=json.loads(saved[0])
def fetch(url,body=None):
    req=urllib.request.Request(url,body,headers={'User-Agent':'LunchroomPlanner/0.4 https://github.com/jacquesschaaf-hash/lunchroom-planner'})
    with urllib.request.urlopen(req,timeout=18) as f:return f.read(5000000)
def parse_knmi(raw):
    rows={}
    for line in raw.decode('utf-8-sig').splitlines():
        p=line.strip().split(',')
        if len(p)!=5 or p[0].strip()!='344':continue
        try:
            t=datetime.strptime(p[1].strip(),'%Y%m%d')+timedelta(hours=int(p[2]))
            if t.month==1 and 10<=t.hour<=16:rows[t.strftime('%Y-%m-%d-%H')]=[int(p[3])/10,max(0,int(p[4])/10)]
        except ValueError:continue
    return rows
def parse_met(raw):
    out={}
    for row in json.loads(raw)['properties']['timeseries']:
        t=datetime.fromisoformat(row['time'].replace('Z','+00:00'))+timedelta(hours=1)
        if (t.year,t.month)!=(2027,1):continue
        x=row['data']
        if 'next_6_hours' in x:
            for i in range(6):
                u=t+timedelta(hours=i)
                if u.month==1 and 10<=u.hour<=16:
                    out.setdefault(u.strftime('%Y-%m-%d-%H'),[x['instant']['details']['air_temperature'],x['next_6_hours']['details']['precipitation_amount'],6,t.hour])
        if 'next_1_hours' in x and 10<=t.hour<=16:
            out[t.strftime('%Y-%m-%d-%H')]=[x['instant']['details']['air_temperature'],x['next_1_hours']['details']['precipitation_amount']]
    return out
def refresh():
    global WEATHER
    old={}
    for y in [2026]:
        cache=root/f'knmi{y}.json'
        try:
            if cache.exists():old.update(json.loads(cache.read_text()));continue
            raw=fetch('https://www.daggegevens.knmi.nl/klimatologie/uurgegevens',f'stns=344&vars=T:RH&start={y}010101&end={y}013124'.encode())
            sub=parse_knmi(raw)
            if sub:cache.write_text(json.dumps(sub));old.update(sub)
        except Exception as exc:logging.warning('KNMI %s %s',y,type(exc).__name__)
    while True:
        try:
            forward=parse_met(fetch('https://api.met.no/weatherapi/locationforecast/2.0/compact?lat=52.04&lon=4.37'))
            WEATHER={**old,**forward}
            logging.warning('Januari: %d historische weeruren, %d prognose-uren',len(old),len(forward))
        except Exception as exc:
            WEATHER=old
            logging.warning('MET %s',type(exc).__name__)
        time.sleep(3600)
# Regio Midden, OCW. Adviesweken kunnen per school verschillen.
def holiday(d):
    periods=[('2026-10-17','2026-10-25','Herfst'),('2026-12-19','2027-01-03','Kerst'),
      ('2027-02-20','2027-02-28','Voorjaars'),('2027-04-24','2027-05-02','Mei'),
      ('2027-07-17','2027-08-29','Zomer'),('2027-10-16','2027-10-24','Herfst'),
      ('2027-12-25','2028-01-09','Kerst')]
    return next((name+'vakantie' for lo,hi,name in periods if lo<=str(d)<=hi),'')
def calendar_labels(first,last):
    dates=[first+timedelta(days=i) for i in range((last-first).days+1)]
    return {str(d):holiday(d) for d in dates if holiday(d)}
def comparison():
    out={}
    for n in range(2,32):
        day=date(2027,1,n)
        peers=[k for k in HIST if date.fromisoformat(k).weekday()==day.weekday()]
        if not peers:continue
        for h in range(10,17):
            wx=WEATHER.get(f'{day}-{h}')
            same=[]
            temps=[WEATHER[f'{k}-{h}'][0] for k in peers if f'{k}-{h}' in WEATHER]
            if wx and len(wx)==2:
                for k in peers:
                    past=WEATHER.get(f'{k}-{h}')
                    if past and abs(past[0]-wx[0])<=4 and (past[1]>=0.1)==(wx[1]>=0.1):same.append(HIST[k][h-10])
            out[f'{n}-{h}']=[round(statistics.mean(HIST[k][h-10] for k in peers)/100,2),len(peers),wx,round(statistics.mean(same)/100,2) if len(same)>=5 else None,len(same),round(statistics.mean(temps),1) if temps else None]
    return out

JAN='<!doctype html><html lang="nl"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>De Verkeerstoren • Uurbezetting januari 2027</title>\n<style>\n*{box-sizing:border-box}body{margin:auto;padding:2%;max-width:1450px;background:#f3f6f7;color:#17364a;font:15px/1.45 system-ui}header{background:#12354a;color:white;padding:22px;border-radius:15px;border-bottom:5px solid #ffc36b}h1,h2,p{margin:5px 0}header small{letter-spacing:2px}section,aside{background:white;border-radius:12px;padding:14px;margin:12px 0}button,select{cursor:pointer;background:white;font:inherit;color:inherit;border:1px solid #abc0c8;padding:5px;border-radius:6px}button:hover,button:focus{outline:2px solid #126f79}nav{display:flex;flex-wrap:wrap;gap:14px;align-items:center}strong{font-size:19px}#summary{display:flex;gap:20px;flex-wrap:wrap;margin:15px 0 0}#summary span{border-left:3px solid #ffc36b;padding-left:9px}table{width:100%;border-spacing:3px;font-size:14px}th{white-space:nowrap}td,th{padding:4px;text-align:center;border-radius:4px}td{background:#ecf2f4}td:last-child{text-align:left;min-width:215px;font-size:13px;padding-left:9px}th:first-child{position:sticky;left:0;background:#e1ebee;z-index:1}thead th{position:sticky;top:0;background:#e1ebee;z-index:2}tbody button{width:100%;min-width:54px;border:none;font-weight:650;font-size:15px}td:has(button){padding:0;background:white}.ok{background:#d9f1eb;color:#124c44}.plus{background:#ffdfaa;color:#653604}.minus{background:#ffced1;color:#861932}.alt{background:#ddecff;color:#154478}i{font-style:normal;padding:3px 6px;border-radius:4px;display:inline-block}small{font-size:12px}dialog{border:none;border-radius:14px;max-width:min(95vw,620px);color:inherit;padding:22px}dialog::backdrop{background:#102a4299}dialog button{float:right}#grid{overflow:auto;max-height:76vh}input,textarea{font:inherit}textarea{width:100%;display:block}details{margin-top:10px}summary{cursor:pointer} @media print{@page{size:A3 landscape;margin:8mm}body{padding:0;max-width:none;print-color-adjust:exact;-webkit-print-color-adjust:exact}#grid{overflow:visible;max-height:none}nav,dialog,details{display:none}header,section,aside{margin:3px;padding:6px}td,th,tbody button{font-size:12px;padding:2px}table{border-spacing:2px}tr{break-inside:avoid}h1{font-size:20px}}\n.money .other,.money #legend{display:none}.money td:last-child{min-width:102px}.money td span{display:block;text-align:right;padding:2px 6px;font-size:14px;font-weight:500;white-space:nowrap;font-variant-numeric:tabular-nums}.money td span:last-child{font-weight:bold;border-radius:4px}.money th div{font-weight:500;text-align:right;line-height:24px}.money td button{background:white;padding:2px;min-width:94px}.money td{vertical-align:bottom}.money th{min-width:108px}.money #grid{max-height:70vh}@media print{.money #grid{max-height:none;overflow:visible}}</style>\n<header><small>DE VERKEERSTOREN &nbsp; / &nbsp; LUNCHROOM</small><h1>Uurbezetting · januari 2027</h1><div id=mode></div><div id=summary></div></header>\n<section><nav><select id=view aria-label="Vergelijking"><option value=money>Omzet min brutoloon</option><option value=sales>Omzet, loonkosten en weer</option><option value=norm selected>Bezetting t.o.v. norm</option></select><select id=basis aria-label="Historische vergelijking"><option value=date>Zelfde datum en uur</option><option value=weekday selected>Zelfde weekdag en uur</option></select><label class=other>Norm <select id=source><option value=combined>Advies maandblad</option><option value=v3 selected>Voorstel V3 · planning en budget</option><option value=v2>Vast voorstel v2</option><option value=advice>Historisch advies · vakantie en weer</option><option value=winter>Winternorm</option><option value=avg>Gemiddelde per weekdag</option></select></label><b id=average></b><label class="other winter">Lunch tot <select id=end><option value=15>15.00</option><option value=16>16.00</option></select></label><label class=other><input id=filter type=checkbox> Alleen dagen boven norm</label><button onclick="print()">Afdrukken / PDF</button><a href="?week=2027-01-02">Naar planner</a><a href="?blad=2027-01">Maandblad · financiële norm</a></nav>\n<p class="other winter">Winternorm op werkdagen vanaf 12.00 uur tijdens de lunch 2, daarbuiten 1. In het weekend 2. Kies bij een weekdag eventueel de hele dag 2.</p><details class="other winter"><summary>Norm per weekdag instellen</summary><div id=norms></div></details>\n<p id=legend><i class=ok>Op norm</i> <i class=plus>Boven norm</i> <i class=minus>Onder norm in één of meer kwartieren</i> <i class=alt>Boven norm met toelichting</i>  &nbsp; 3→2 betekent eerst drie, daarna twee medewerkers. Klik op een uur voor tijden, namen en een eigen toelichting.</p></section>\n<details style="padding:10px;background:white"><summary id=paytitle></summary><table id=paytable></table></details><section id=explain></section><div id=grid><table><thead id=head><tr><th>Januari</th><th>10–11</th><th>11–12</th><th>12–13</th><th>13–14</th><th>14–15</th><th>15–16</th><th>16–17</th><th>Boven norm · afspraken en reden</th></tr></thead><tbody id=rows></tbody></table></div>\n<aside class=other><b>Over de vergelijking</b><p>De laatste kolom vermeldt momenten boven de norm en bekende afspraken. Een reservering bewijst niet dat de extra inzet daarvoor gepland is. Het rooster noemt geen weersreden. Bij ontbrekende informatie blijft de reden open.</p><p>Bronnen zijn het voorlopige januarirooster en voorstel v2. De vergelijking telt alle ingeplande medewerkers per kwartier tussen 10 en 17 uur, zonder opties of pauzeaftrek. Opleidingsstatus is onbekend. Uren vóór 10 en na 17 tellen alleen mee in het maandtotaal. Boven de norm betekent geen automatisch advies om een dienst te schrappen.</p><p>Actueel toont de diensten uit de planner bij openen. Herlaad na wijzigingen. Het voorstel is een vaste vergelijking. Notities worden voor beide weergaven op de Pi bewaard. Normkeuzes zijn tijdelijk.</p><p>Weerdata · KNMI · <a href="https://api.met.no/" target="_blank" rel="noopener">MET Norway</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a></p><p>Lightspeed · registratieuur van artikelen, januari 2026, dezelfde weekdag. Btw teruggerekend per regel. Geen correctie voor prijsstijgingen of reserveringen. Brutoloon per kwartier, zonder pauzeaftrek. Omzet min brutoloon is geen winst. De weervergelijking gebruikt minimaal vijf uren met maximaal 4 °C verschil en dezelfde neerslagklasse (grens 0,1 mm). Alleen bij uurprognoses.</p></aside>\n<dialog id=detail><button onclick="detail.close()">Sluiten</button><div id=body></div><label>Eigen reden of toelichting voor dit uur<textarea maxlength=600 rows=3 id=note placeholder="Bijvoorbeeld borrel, terrasweer, inwerken of groepsbezoek"></textarea></label><button onclick="applyNote()">Opslaan op Pi</button></dialog>\n<script id=state type=application/json>__STATE__</script>\n<script>\nconst data=__LIVE__, days=[\'Zo\',\'Ma\',\'Di\',\'Wo\',\'Do\',\'Vr\',\'Za\'], $=id=>document.getElementById(id), dow=n=>new Date(2027,0,+n).getDay(),time=q=>String(Math.floor(q/4)).padStart(2,\'0\')+\':\'+String(q%4*15).padStart(2,\'0\'),fmt=x=>String(x).replace(\'.\',\',\'), esc=s=>s.replaceAll(\'&\',\'&amp;\').replaceAll(\'<\',\'&lt;\').replaceAll(\'>\',\'&gt;\')\nlet saved=JSON.parse($(\'state\').textContent),notes=saved.notes||{},key\n$(\'source\').value=\'combined\';$(\'end\').value=saved.end||15\n$(\'norms\').innerHTML=[2,3,4,5].map(w=>\'<label><input type=checkbox id=w\'+w+\' \'+(saved.full?.includes(w)?\'checked\':\'\')+\'> \'+days[w]+\' hele dag 2 </label>\').join(\' \')\nfunction staff(n,q){return data[n][0].filter(([name,a,b])=>a<=q&&q<b).map(r=>r[0])}\nfunction reference(){return $(\'source\').selectedOptions[0].text}\nfunction school(n){return saved.school?.[\'2027-01-\'+String(n).padStart(2,\'0\')]||\'\'}\nfunction stamp(n){return days[dow(n)]+\' \'+n+(school(n)?\'<br><small style="color:#894209">\'+school(n)+\'</small>\':\'\')}\nfunction winter(w,q){return w===6||w===0||$(\'w\'+w)?.checked||q>=48&&q<4*+$(\'end\').value?2:1}\nlet forecasts={}\nfunction model(){\n forecasts={}\n if(![\'advice\',\'v3\'].includes($(\'source\').value))return\n let rows=Object.entries(saved.history||{}),levels=[]\n for(let [k,v] of rows){\n  let w=new Date(k+\'T12:00\').getDay()\n  if(w!==1)v.forEach((c,i)=>levels.push(c/winter(w,40+i*4)))\n }\n levels.sort((a,b)=>a-b)\n let threshold=levels[Math.floor(levels.length*.75)]\n for(let n=1;n<=31;n++){\n  let peers=rows.filter(([k])=>new Date(k+\'T12:00\').getDay()===dow(n))\n  if(!peers.length)continue\n  let similar=peers.filter(([k])=>Boolean(school(n))===(+k.slice(-2)<=({2023:8,2024:7,2025:5,2026:4}[k.slice(0,4)]||0)))\n  for(let h=10;h<17;h++){\n   let key=n+\'-\'+h,mean=r=>r.reduce((s,x)=>s+x[1][h-10],0)/r.length\n   let base=mean(peers),target=(similar.reduce((s,x)=>s+x[1][h-10],0)+4*base)/(similar.length+4)\n   let weather=saved.stats?.[key],matched=weather?.[3]!=null&&weather[4]>=5\n   if(matched)target=Math.max(0,target+(weather[3]*100-base)*0.5)\n   let floor=winter(dow(n),h*4)\n   forecasts[key]={base,target,extra:threshold>0&&target>threshold*floor?1:0,desc:\'Januari · \'+(school(n)||\'buiten schoolvakantie\')+\' · \'+similar.length+\' van \'+peers.length+\' vergelijkbare verkoopdagen met dezelfde vakantiestatus. Raming \'+money(Math.round(target))+\' · grens voor extra inzet \'+money(Math.round(threshold*floor))+\' · \'+(matched?\'weer meegewogen\':\'geen betrouwbare weercorrectie\')+\'.\'}\n  }\n }\n}\nlet proposal={}\nfunction planV3(){\n proposal={}\n for(let id of Object.keys(data)){\n  let n=+id, d=\'2027-01-\'+String(n).padStart(2,\'0\'),w=dow(n)\n  let pool=saved.original[id]||data[n][0], group=saved.events?.[id], blocked=saved.absent[d]||[]\n  let sales=saved.override[d]??(forecasts[n+\'-10\']?Math.round([10,11,12,13,14,15,16].reduce((s,h)=>s+forecasts[n+\'-\'+h].base,0)):null)\n  let rate=average*(100+saved.loadPct)/100, budget=sales==null?null:Math.round(sales*.35)\n  let slots=[],reason=\'\',early=Math.min(40,...pool.map(r=>r[1])),late=Math.max(68,...pool.map(r=>r[2]))\n  if(group&&n===2){\n   slots=pool.map(r=>r.slice(1));reason=\'Groep zonder tijdstip. Oorspronkelijke diensten behouden tot bevestiging.\'\n  }else if(group){\n   slots=[[early,60],[40,late]];reason=\'Koffie om 10 uur. Twee tot 15 uur voor ontvangst en lunch, daarna één.\'\n  }else if(w===6||w===0){\n   slots=[[early,late],[40,54],[54,68]];reason=\'Weekend · minimaal twee tegelijk.\'\n  }else{\n   slots=[[early,60],[48,late]];reason=\'Lunch 12–15 uur met twee, daarbuiten één.\'\n  }\n  let duration=()=>slots.reduce((s,[a,b])=>s+(b-a)/4,0)\n  if(!group&&budget!=null&&budget>=(duration()+3)*rate){\n   let best=0,start\n   for(let h=10;h<=14;h++){\n    let sum=[h,h+1,h+2].reduce((s,i)=>s+(forecasts[n+\'-\'+i]?.target||0),0)\n    if(sum>best){best=sum;start=h}\n   }\n   if(start&&best*.35>=rate*9){slots.push([start*4,start*4+12]);reason+=\' Extra kracht in de drukste drie uur binnen budget.\'}\n  }\n  let used=new Set(),shifts=[]\n  for(let [a,b] of slots){\n   let score=r=>100*(Math.max(0,r[1]-a)+Math.max(0,b-r[2]))+Math.abs(a-r[1])+Math.abs(b-r[2])\n   let r=pool.filter(x=>!used.has(x[0])&&!blocked.includes(x[0])&&(saved.windows[n+String.fromCharCode(45)+x[0]]?.[0]??0)<=a&&(saved.windows[n+String.fromCharCode(45)+x[0]]?.[1]??96)>=b).sort((x,y)=>score(x)-score(y))[0]\n   if(r)used.add(r[0])\n   shifts.push([r?.[0]||\'Open dienst\',a,b,!r||a<r[1]||b>r[2]])\n  }\n  let hours=duration(),cost=Math.round(hours*rate)\n  proposal[id]={shifts,hours,cost,budget,sales,reason}\n }\n}\nfunction v3info(n){\n let p=proposal[n]\n if(!p)return \'\'\n let diff=p.budget==null?\'Geen omzetraming\':money(Math.abs(p.cost-p.budget))+(p.cost>p.budget?\' boven budget\':\' ruimte\')\n return \'<details><summary>V3 · \'+fmt(p.hours)+\' u · \'+diff+\'</summary>\'+p.shifts.map(([name,a,b,check])=>time(a)+\'–\'+time(b)+\' \'+esc(name)+(check?\' · beschikbaarheid controleren\':\'\')).join(\'<br>\')+\'<p>\'+p.reason+\'</p>Omzet \'+money(p.sales)+\' · personeel \'+money(p.cost)+\' · budget \'+money(p.budget)+\'</details>\'\n}\nfunction norm(n,q){\nif($(\'source\').value===\'combined\')return saved.combined?.[\'2027-01-\'+String(n).padStart(2,\'0\')]?.norm[Math.floor(q/4)-10]??winter(dow(n),q)\nif($(\'source\').value===\'v3\')return proposal[n].shifts.filter(([,a,b])=>a<=q&&q<b).length\nif($(\'source\').value===\'advice\')return winter(dow(n),q)+(forecasts[n+\'-\'+Math.floor(q/4)]?.extra||0)\nif($(\'source\').value===\'v2\')return data[n][1].filter(([,a,b])=>a<=q&&q<b).length\nif($(\'source\').value===\'avg\'){\n let peers=Object.keys(data).filter(x=>dow(x)===dow(n)&&data[x][0].length)\n return peers.reduce((s,x)=>s+staff(x,q).length,0)/(peers.length||1)\n}\nreturn winter(dow(n),q)}\nfunction eventFor(n){return esc((saved.events||{})[n]||String())}\nconst euro=v=>\'€ \'+Number(v).toFixed(2).replace(\'.\',\',\')\nconst wages=new Map(Object.entries(saved.wages||{}).filter(([,v])=>v>0))\nconst average=wages.size?Math.round([...wages.values()].reduce((s,c)=>s+c,0)/wages.size):1800\nfunction wagePanel(){\n $(\'average\').textContent=(wages.size?\'Gemiddeld bruto-uurloon \':\'Schatting zonder loonstroken \')+money(average)\n $(\'paytitle\').textContent=\'Berekening · \'+wages.size+\' bekende uurlonen · alleen planner\'\n $(\'paytable\').innerHTML=\'<tr><td colspan=2>Elk bekend uurloon telt één keer mee. Werkelijke planning per medewerker op de dienstdatum. Hieronder de tarieven op 1 januari. Het gemiddelde geldt voor ontbrekende tarieven en voorstel V3. Exclusief werkgeverslasten.</td></tr>\'+[...wages.keys()].sort().map(n=>\'<tr><th>\'+esc(n)+\'</th><td>\'+money(wages.get(n))+\'</td></tr>\').join(\'\')\n}\nfunction compare(n,h){\nlet w=(saved.stats||{})[n+\'-\'+h],view=$(\'view\').value\nlet desc=\'\',extra=\'\',cls=\'\'\nlet cost=amounts(n,h).cost/100\nif(w){\nlet [base,num,wx,like,matches,climate]=w\nlet ratio=base>0?Math.round(cost/base*100)+\'%\':\'—\'\nlet weather=wx?fmt(wx[0])+\' °C · \'+fmt(wx[1])+\' mm/\'+(wx[2]===6?\'6u\':\'u\'):climate!==null?\'hist. \'+fmt(climate)+\' °C\':\'geen weerdata\'\ndesc+=\'<br>Gemiddelde netto-omzet op \'+num+\' vergelijkbare verkoopdagen in januari 2026: \'+euro(base)+\'<br>Personeel: \'+euro(cost)+\' (\'+ratio+\') · na personeel: \'+euro(base-cost)\ndesc+=\'<br>\'+(wx?(wx[2]===6?\'Zesuursblok vanaf \'+wx[3]+\'.00 uur, temperatuur bij aanvang. \':\'Uurverwachting. \'):\'Geen prognose. Historisch gemiddelde op dit uur. \')+weather\nif(like!==null)desc+=\'<br>Omzet bij vergelijkbaar weer: \'+euro(like)+\' (\'+matches+\' dagen).\'\nif(view===\'sales\'){extra=\'Omzet \'+euro(base)+\'<br>Pers. \'+euro(cost)+\'<br>\'+ratio+\' · \'+weather;cls=cost>base?\'minus\':\'alt\'}\n}else if(view===\'sales\'){extra=\'Geen omzetdata<br>Pers. \'+euro(cost);cls=\'alt\'}\nreturn {desc,cls,extra}}\nfunction money(c){return c==null?\'—\':(c<0?\'−\':\'\')+euro(Math.abs(c)/100)}\nfunction amounts(n,h){\n const dates=Object.keys(saved.history||{}).filter(k=>$(\'basis\').value===\'weekday\'?new Date(k+\'T12:00:00\').getDay()===dow(n):Number(k.slice(-2))===n).sort()\n const revenue=dates.length?Math.round(dates.reduce((s,k)=>s+saved.history[k][h-10],0)/dates.length):null\n const minutes=[0,1,2,3].reduce((s,q)=>s+15*staff(n,h*4+q).length,0)\n const today=new Map(Object.entries(saved.daily?.[\'2027-01-\'+String(n).padStart(2,\'0\')]||{}))\n const cost=Math.round([0,1,2,3].flatMap(q=>staff(n,h*4+q)).reduce((sum,name)=>sum+(today.get(name)??average),0)/4)\n return {dates,revenue,cost,minutes}\n}\nfunction signed(r,c){return r==null?\'—\':(r>c?\'+\':\'\')+money(r==null?null:r-c)}\nfunction triple(r,c){\nreturn \'<span class="\'+(r==null||r==c?\'\':r<c?\'minus\':\'ok\')+\'">\'+signed(r,c)+\'</span>\'\n}\nfunction financial(){\n let html=\'\',income=0,costs=0,complete=true,src=0\n $(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Dag 10–17</th></tr>\'\n for(let n=1;n<=31;n++){\n let day=stamp(n)\n if(!data[n]||!data[n][src].length){html+=\'<tr><th>\'+day+\'</th><td colspan=8>Geen diensten</td></tr>\';continue}\n let r=0,c=0,row=\'\',m=0\n for(let h=10;h<17;h++){\n let v=amounts(n,h);m=v.dates.length;r+=v.revenue||0;c+=v.cost\n row+=\'<td><button onclick="showHour(\'+n+\',\'+h+\')">\'+triple(v.revenue,v.cost)+\'</button></td>\'\n }\n income+=r;costs+=c;if(!m)complete=false\n html+=\'<tr><th>\'+day+\'</th>\'+row+\'<td>\'+triple(m?r:null,c)+\'</td></tr>\'\n if(eventFor(n))html+=\'<tr><td colspan=9>\'+day+\' · \'+eventFor(n)+\'</td></tr>\'\n }\n $(\'rows\').innerHTML=html\n $(\'mode\').textContent=\'Actueel rooster · 10.00–17.00 · \'+($(\'basis\').value===\'weekday\'?\'dezelfde weekdag\':\'dezelfde datum\')+\' in januari 2026\'\n $(\'summary\').innerHTML=[\'Januari 10–17 uur · \'+signed(complete?income:null,costs)].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\n $(\'explain\').textContent=\'Gemiddelde omzet excl. btw min geraamd brutoloon (excl. werkgeverslasten). Groen is positief, rood is negatief. Klik op een uur voor de bedragen uit januari 2026. Alleen dagen met verkoop tellen mee. Een uur zonder verkoop op zo’n dag telt als € 0. De totalen omvatten alleen 10–17 uur. Inkoop, overige kosten en extra reserveringsomzet zijn niet apart meegerekend.\'\n}\nfunction breakdown(n,h){\n let v=amounts(n,h)\n return \'<h3>\'+h+\'.00–\'+(h+1)+\'.00 uur</h3>\'+v.dates.map(k=>\'<div>\'+days[new Date(k+\'T12:00:00\').getDay()]+\' \'+k.split(\'-\').reverse().join(\'-\')+\' · \'+money(saved.history[k][h-10])+\'</div>\').join(\'\')+\'<p>Gemiddelde omzet \'+money(v.revenue)+\'<br>Personeel \'+fmt(v.minutes/60)+\' uur · individuele tarieven = \'+money(v.cost)+\'<br><b>Verschil \'+money(v.revenue==null?null:v.revenue-v.cost)+\'</b></p>\'\n}\nfunction render(){\nmodel()\nlet v3=$(\'source\').value===\'v3\'\nif(v3)planV3()\nwagePanel()\nlet cash=$(\'view\').value===\'money\'\ndocument.body.classList.toggle(\'money\',cash)\n$(\'basis\').hidden=!cash\ndocument.querySelectorAll(\'.winter\').forEach(el=>el.hidden=![\'advice\',\'winter\'].includes($(\'source\').value))\nif(cash){financial();return}\n\nlet view=$(\'view\').value\n$(\'legend\').hidden=view!==\'norm\'\n$(\'explain\').textContent=(view===\'sales\'?\'Roze betekent dat het brutoloon hoger ligt dan de historische omzet excl. btw. Hist. geeft de historische temperatuur aan.\':\'Bovenaan staat de actuele bezetting. Daaronder staat het verschil met de norm per kwartier. Een pijl geeft een verandering aan. \'+($(\'source\').value===\'avg\'?\'Het gemiddelde telt dezelfde weekdagen met diensten in dit januarirooster mee, inclusief de dag zelf. \':\'\'))+\' De afwijkingen van 10 tot 17 uur volgen de gekozen norm (\'+reference()+\').\'\nif($(\'source\').value===\'advice\')$(\'explain\').textContent+=\' Proefadvies per uur. De winternorm blijft het minimum. Bij omzet per medewerker boven het 75e percentiel van januari adviseren we één extra kracht. Dezelfde weekdag en vakantiestatus tellen mee, aangevuld met vier keer het weekdaggemiddelde. Bij minstens vijf weervergelijkingen telt de helft van het weerverschil mee. Zonder historie geldt de winternorm. Controleer groepen en inwerken zelf.\'\nif(v3)$(\'explain\').textContent+=\' V3 is een concept. Groen betekent gelijke bezetting, ook bij budgetoverschrijding. Open V3 rechts voor namen en kosten. Controleer zelfstandigheid, pauzes, reserveringen en gewijzigde tijden. Notities worden niet automatisch ingepland. Budget op basis van dezelfde weekdag in januari 2026. Voor extra diensten telt de drukste periode met vakantie en waar mogelijk weer mee. Eigen omzet gaat voor. Opslag \'+saved.loadPct+\'%.\'\nlet total=0,plus=0,minus=0,count=0,html=\'\',src=0\n$(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Boven norm · afspraken en reden</th></tr>\'\nfor(let n=1;n<=31;n++){\nlet date=stamp(n), row=\'<tr><th>\'+date+\'</th>\'\nif(!data[n]){if(!$(\'filter\').checked)html+=row+\'<td colspan=8>\'+(n===1?\'Gesloten\':\'Geen diensten\')+\'</td></tr>\';continue}\nfor(let [,a,b] of data[n][src])total+=(b-a)/4\nlet why=(saved.reasons||[]).filter(r=>r[0]===n),over=[],remarks=why.map(reasonText),unknown=false\nfor(let h=10;h<17;h++){\nlet explained=true,deviations=[],nums=[],hi=false,lo=false,txt=notes[n+\'-\'+h]\nfor(let q=h*4;q<h*4+4;q++){\nlet a=staff(n,q).length,d=a-norm(n,q)\nlet delta=(d>0?\'+\':\'\')+fmt(+d.toFixed(2))\nif(deviations.at(-1)!==delta)deviations.push(delta)\nif(nums.at(-1)!==a)nums.push(a)\nif(d>0){hi=true;plus+=d/4;if(!txt?.trim()&&!why.some(r=>r[1]<=q&&q<r[2])){unknown=true;explained=false};if(over.at(-1)?.[1]===q)over.at(-1)[1]++;else over.push([q,q+1])}\nif(d<0){lo=true;minus-=d/4}\n}\nif(txt)remarks.push(h+\'u · \'+esc(txt))\nlet z=compare(n,h);if(view===\'norm\')z.extra=deviations.join(\'→\');row+=\'<td><button class="\'+(z.cls||(lo?\'minus\':hi?explained?\'alt\':\'plus\':\'ok\'))+\'" onclick="showHour(\'+n+\',\'+h+\')">\'+nums.join(\'→\')+(z.extra?\'<br><small>\'+z.extra+\'</small>\':\'\')+\'</button></td>\'\n}\nif(over.length)count++;else if($(\'filter\').checked)continue\nlet ev=eventFor(n);if(staff(n,39).length)ev+=\' · 09.45–10.00 \'+staff(n,39).length+\' aanwezig\';if(staff(n,68).length)ev+=\' 17.00–17.15 één aanwezig\'\nhtml+=row+\'<td>\'+(v3?v3info(n):\'\')+(over.length?\'<b>\'+over.map(([a,b])=>time(a)+\'–\'+time(b)).join(\', \')+\'</b><br>\':\'\')+(ev?ev+\'<br>\':\'\')+remarks.join(\'<br>\')+(unknown?\'<div>\'+(ev?\'Verband met afspraak onbekend\':\'Reden niet vermeld\')+\'</div>\':\'\')+(!v3&&!ev&&!remarks.length&&!over.length?\'—\':\'\')+\'</td></tr>\'\n}\n$(\'rows\').innerHTML=html;$(\'mode\').textContent=\'Actueel rooster vergeleken met \'+reference()+($(\'source\').value===\'winter\'?\' · lunch 12–\'+$(\'end\').value+\' uur\':\'\')\n$(\'summary\').innerHTML=[fmt(total)+\' uur gepland\',count+(count===1?\' dag boven norm\':\' dagen boven norm\'),fmt(+plus.toFixed(2))+\' uur boven norm\',fmt(+minus.toFixed(2))+\' uur onder norm\'].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\nif(v3){\n let plans=Object.values(proposal),hours=plans.reduce((s,p)=>s+p.hours,0),cost=plans.reduce((s,p)=>s+p.cost,0)\n $(\'summary\').innerHTML+=\'<span>V3 · \'+fmt(hours)+\' u · \'+money(cost)+\' · \'+plans.filter(p=>p.budget!=null&&p.cost>p.budget).length+\' dagen boven 35%</span>\'\n}\n}\nfunction reasonText([,a,b,name,v]){return time(a)+\'–\'+time(b)+\' · \'+esc(name)+\' · \'+esc(v)}\nfunction showHour(n,h){key=n+\'-\'+h;let x=\'<h2>\'+days[dow(n)]+\' \'+n+\' januari</h2><p>\'+eventFor(n)+\'</p>\'\nif($(\'view\').value!==\'money\'&&$(\'source\').value===\'v3\')x+=v3info(n).replace(\'<details>\',\'<details open>\')\nif(school(n))x+=\'<p>\'+school(n)+\' · regio Midden</p>\'\nif($(\'view\').value!==\'money\'&&$(\'source\').value===\'advice\')x+=\'<p>\'+(forecasts[key]?.desc||\'Geen vergelijkbare omzetdata. Winternorm toegepast.\')+\'</p>\'\nfor(let q=h*4;q<h*4+4;q++){let people=staff(n,q);x+=\'<p><b>\'+time(q)+\'–\'+time(q+1)+\'</b> · \'+people.length+($(\'view\').value===\'money\'?\'\':\' / \'+reference()+\' \'+fmt(+norm(n,q).toFixed(2)))+\'<br>\'+people.map(esc).join(\', \')+\'</p>\'}\nfor(let r of saved.reasons||[])if(r[0]===n&&r[1]<4*h+4&&r[2]>4*h)x+=\'<p>Reden uit maandblad · \'+reasonText(r)+\'</p>\'\n$(\'body\').innerHTML=x+($(\'view\').value===\'money\'?breakdown(n,h):\'<p>\'+compare(n,h).desc+\'</p>\');$(\'note\').value=notes[key]||\'\';$(\'detail\').showModal()}\nasync function applyNote(){\nconst k=key,v=$(\'note\').value.trim()\ntry{\nlet r=await fetch(\'?bezetting=1\',{method:\'POST\',body:new URLSearchParams({csrf:\'__CSRF__\',op:\'notitie\',k,v})})\nif(!r.ok||await r.text()!==\'OK\')throw Error()\nnotes[k]=v;$(\'detail\').close();render()\n}catch{alert(\'Niet opgeslagen. Controleer je verbinding en meld je zo nodig opnieuw aan.\')}\n}\ndocument.querySelectorAll(\'input,select\').forEach(x=>x.onchange=render);render()\n</script></html>\n'
q('create table if not exists snapshots(id integer primary key, payload text)')
stored=q('select payload from snapshots where id=1').fetchone()
incoming=json.loads((root/'options.json').read_text()).get('import_json','') or ''
if not stored and incoming:
    if hashlib.sha256(incoming.strip().encode()).hexdigest()!='328d3856fa1173dc10d235ac0656bcbfdc4bb1be7a4d1b59664c37d78da0c7eb':raise SystemExit('Onbekend importbestand. Controleer import_json.')
    with db:q('insert into snapshots values(1,?)',(incoming.strip(),))
    stored=(incoming,)
SEED,EVENTS=json.loads(stored[0]) if stored else ({},{})
def clock(t):return '%02d:%02d'%(t//4,15*(t%4))
def units(t):return int(t[:2])*4+int(t[3:])/15
def live():
    data={day:[[],v[1]] for day,v in SEED.items()}
    for n,d,a,b in q("select name,d,a,b from scheduled where d like '2027-01-%' order by a"):
        data.setdefault(str(int(d[-2:])),[[],[]])[0].append([n,units(a),units(b)])
    return json.dumps(data).replace('<',r'\u003c')
with db:
    q('create table if not exists imports(source text primary key)')
    q('create table if not exists roster_names(name text primary key)')
    if SEED and not q("select 1 from imports where source='jan27'").fetchone():
        for day,pair in SEED.items():
            d='2027-01-'+day.zfill(2)
            for n,a,b in pair[0]:
                q('insert or ignore into roster_names values(?)',(n,))
        if not q("select 1 from shifts where d like '2027-01-%'").fetchone() and not q("select 1 from people join roster_names using(name)").fetchone():
            for day,pair in SEED.items():
                for n,a,b in pair[0]:
                    q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(n,'2027-01-'+day.zfill(2),clock(a),clock(b)))
            q("insert into imports values('jan27')")

with db:
    q('create table if not exists budget_settings(ym text primary key, surcharge integer not null)')
    q('create table if not exists budget_sales(d text primary key, cents integer not null)')
    q('create table if not exists jan_wages(name text primary key, cents integer not null)')
def import_wages(e,start):
    def end(status):
        start(status,[('Content-Type','text/plain'),('Cache-Control','no-store')])
        return [b'OK' if status.startswith('200') else b'Closed']
    try:
        expected=json.loads((root/'options.json').read_text()).get('import_controle','')
        size=int(e.get('CONTENT_LENGTH') or 0)
        if e['REQUEST_METHOD']!='POST' or not expected or not 1<=size<=4096:return end('403 Forbidden')
        raw=e['wsgi.input'].read(size)
        if not secrets.compare_digest(hashlib.sha256(raw).hexdigest(),expected):return end('403 Forbidden')
        batch=json.loads(raw)
        rows=batch['rates']
        names={r[0] for r in q('select name from roster_names')}
        if not rows or not set(rows)<=names or not all(type(v)==int and 0<v<100000 for v in rows.values()):return end('400 Bad Request')
        with db:
            q('insert into imports values(?)',('pay:'+expected,))
            db.executemany('insert or replace into jan_wages values(?,?)',rows.items())
        logging.warning('Aantal ingelezen tarieven %d',len(rows))
        return end('200 OK')
    except (ValueError,TypeError,KeyError,sqlite3.IntegrityError):return end('400 Bad Request')
def team_month(user,first,last,team):
    ym=str(first)[:7]
    mode='team' if team else 'mijn'
    title='Teamrooster' if team else 'Mijn maand'
    months='januari februari maart april mei juni juli augustus september oktober november december'.split()
    out="""<style>
    .cal{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:5px;margin:12px 0}
    .cal>div{background:white;border-radius:8px;min-height:110px;padding:7px;overflow-wrap:anywhere}
    .cal .today{box-shadow:inset 0 0 0 2px #007067}
    .cal a{padding:0;background:none;color:#163849;display:block;font-weight:bold}
    .cal span{display:block;font-size:13px;border-radius:5px;padding:5px;margin-top:4px;background:#edf2f5}
    .cal .own{background:#d2f3df;color:#11573a}.cal .off{background:#ffd9df;color:#7a1535}
    .cal .open{background:#dbeaff;color:#174878}.cal .transfer{background:#ffdfaf;color:#663900}
    @media(max-width:850px){.cal{grid-template-columns:1fr}.cal>div{grid-column:1!important;min-height:0}.cal span{font-size:15px}}
    </style>"""
    today=localminute()[:10]
    prev=str(first-timedelta(days=1))[:7]
    after=str(last+timedelta(days=1))[:7]
    out+=f'<section><h2>{title} · {months[first.month-1]} {first.year}</h2><nav><a href="?{mode}={prev}">← Vorige</a><a href="?{mode}={today[:7]}">Deze maand</a><a href="?{mode}={after}">Volgende →</a></nav>'
    focus=today if today.startswith(ym) else str(first)
    out+=f'<nav><a href="?week={focus}">Mijn week</a><a href="?mijn={ym}">Mijn maand</a><a href="?team={ym}">Teamrooster</a><a href="?beschikbaar={ym}">Beschikbaarheid</a><a href="?mijn={ym}&amp;ics=1">Eigen agenda ↓ .ics</a></nav>'
    days={str(first+timedelta(days=i)):[] for i in range(last.day)}
    minutes=count=0
    for name,d,a,b in q('select name,d,a,b from scheduled where d between ? and ? order by d,a,b,name',(str(first),str(last))):
        own=name==user
        if own:
            count+=1
            minutes+=int((units(b)-units(a))*15)
        if own or team:
            css='own' if own else 'colleague'
            who='Jij' if own else h(name)
            days[d].append(f'<span class="{css}"><b>{who}</b> {a}–{b}</span>')
    for d, in q('select d from away where name=? and d between ? and ?',(user,str(first),str(last))):
        days[d].append('<span class="off">Jij bent verhinderd</span>')
    for d,a,b,owner in q("select d,a,b,owner from offers where d between ? and ? and d||' '||a>? order by d,a",(str(first),str(last),localminute())):
        if not team and owner!=user:continue
        css='transfer' if owner else 'open'
        label='Ter overname' if owner else 'Open dienst'
        days[d].append(f'<span class="{css}">{label} {a}–{b}</span>')
    out+=f'<p><b>{h(user)} · {count} eigen diensten · {minutes//60} uur en {minutes%60} minuten</b></p><p>Kies een datum om de week te openen of je in te schrijven. De agenda-export bevat alleen je eigen diensten voor deze maand.</p></section><div class="cal">'
    for d,entries in days.items():
        dt=date.fromisoformat(d)
        weekday='Ma Di Wo Do Vr Za Zo'.split()[dt.weekday()]
        pos=f' style="grid-column:{first.weekday()+1}"' if dt==first else ''
        cls='today' if d==today else ''
        out+=f'<div class="{cls}"{pos}><a href="?week={d}">{weekday} {dt.day}</a>'+(''.join(entries) or ('Geen diensten' if team else 'Vrij'))+'</div>'
    return out+'</div>'

# Planningstarieven in centen, inclusief vakantietoeslag.
bands=[('age',a) for a in range(14,22)]+[('V',a) for a in range(18,21)]
HELPERS=[]
def seed_rates():
    global HELPERS
    with db:
        q('create table if not exists scales(since text,kind text,age integer,cents integer,primary key(since,kind,age))')
        q('create table if not exists wage_profile(name text,since text,born text,kind text,custom integer,primary key(name,since))')
        for since,values in [('2026-01-01',[498,556,715,874,1032,1191,1350,1589,None,None,1643]),
                             ('2026-07-01',[508,567,729,889,1051,1215,1376,1618,1314,1478,1643])]:
            for (kind,age),amount in zip(bands,values):
                if amount:q('insert or ignore into scales values(?,?,?,?)',(since,kind,age,amount))
        seed=json.loads((root/'options.json').read_text()).get('import_controle','') or ''
        q('create table if not exists support_names(pos integer primary key,name text unique)')
        HELPERS=[n for n, in q('select name from support_names order by pos')]
        if seed.startswith('profile3:'):
            prefix,compressed=seed.split('|',1)
            raw=zlib.decompressobj().decompress(base64.b64decode(compressed),150000)
            all_days=json.loads(raw)
            if not all(2023<=date.fromisoformat(k).year<=2026 and len(v)==7 and all(type(t)==int for t in v) for k,v in all_days.items()):raise ValueError
            if not q('select 1 from snapshots where id=28').fetchone():
                q('insert into snapshots values(28,?)',(raw.decode(),))
                logging.warning('Verkoopdagen voor adviesnorm: %d',len(all_days))
            seed='profile2:'+prefix[9:]
        if seed.startswith('profile2:'):
            _,helper,other,encoded=seed.split(':',3)
            HELPERS=[helper,other]
            db.executemany('insert or replace into support_names values(?,?)',enumerate(HELPERS))
            db.executemany('insert or ignore into roster_names values(?)',[(n,) for n in HELPERS])
            seed='profile1:'+encoded
        if not q("select 1 from imports where source='keep-july'").fetchone():
            if [r[0] for r in q("select cents from scales where since='2027-01-01' order by kind desc,age")]==[578,743,908,1074,1239,1445,1651,1321,1486,1651]:
                q("delete from scales where since='2027-01-01'")
            q("insert into imports values('keep-july')")
        if seed.startswith('profile1:') and not q("select 1 from imports where source='profile1'").fetchone():
            people=json.loads(base64.b64decode(seed[9:]))
            for name,born,kind in people:
                if not 0<len(name)<=40 or kind not in ('age','V') or str(date.fromisoformat(born))!=born:raise ValueError
                q("insert or ignore into wage_profile values(?,'2026-01-01',?,?,null)",(name,born,kind))
            q("insert into imports values('profile1')")
            logging.warning('Loonprofielen ingelezen: %d',len(people))
seed_rates()

def rate_data():
    return (dict(q('select name,cents from jan_wages')),list(q('select * from scales order by since')),list(q('select * from wage_profile order by since')))
def prices(d,data):
    legacy,scales,profiles=data
    levels={(k,a):v for start,k,a,v in scales if start<=d}
    current={n:(born,k,v) for n,start,born,k,v in profiles if start<=d}
    rates=legacy.copy()
    for n,(born,k,v) in current.items():
        age=int(d[:4])-int(born[:4])-(d[5:]<born[5:])
        value=v if k=='fixed' else levels.get((k,min(age,20 if k=='V' else 21)))
        if value is not None:rates[n]=value
    rates.update(dict.fromkeys(HELPERS[:1],0))
    rates.update(dict.fromkeys(HELPERS[1:2],2000))
    return rates
def month_prices(first,last,names):
    data=rate_data()
    daily={}
    for i in range(last.day):
        d=str(first+timedelta(days=i))
        daily[d]={n:v for n,v in prices(d,data).items() if n in names}
    return daily

def rate_page(e,reply,user,admin,csrf,params):
    if not admin or user!='planner':return reply('Alleen planner','403 Forbidden')
    try:
        d=params['tarieven'][0]
        if not re.fullmatch('20[0-9]{2}-[0-9]{2}-[0-9]{2}',d):raise ValueError
        date.fromisoformat(d)
        data=rate_data()
        names=sorted(set(data[0])|{r[0] for r in data[2]}|{n for n, in q('select name from roster_names union select name from people where admin=0')})
        def amount(t):
            if not re.fullmatch(r'[0-9]{1,3}([.,][0-9]{1,2})?',t):raise ValueError
            cents=round(float(t.replace(',','.'))*100)
            if not cents:raise ValueError
            return cents
        if e['REQUEST_METHOD']=='POST':
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<8192 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f={k:v[0] for k,v in parse_qs(e['wsgi.input'].read(size).decode()).items()}
            if f['csrf']!=csrf:return reply('Herlaad de pagina','403 Forbidden')
            with db:
                if f['action']=='profile':
                    n,k,b=f['name'],f['kind'],f['born']
                    if n in HELPERS or n not in names or k not in ('age','V','fixed') or str(date.fromisoformat(b))!=b or b>=d:raise ValueError
                    q('insert or replace into wage_profile values(?,?,?,?,?)',(n,d,b,k,amount(f['custom']) if k=='fixed' else None))
                elif f['action']=='scale' and d[5:] in ('01-01','07-01'):
                    for i,(k,a) in enumerate(bands):
                        if str(i) in f:q('insert or replace into scales values(?,?,?,?)',(d,k,a,amount(f[str(i)])))
                else:raise ValueError
            return reply('','303 See Other',[('Location','?tarieven='+d+'&ok=1')])
    except (ValueError,KeyError):return reply('Controleer datum, keuze en bedragen.','400 Bad Request')
    profiles={n:(b,k,v) for n,start,b,k,v in data[2] if start<=d}
    rates=prices(d,data)
    def euro(v):return ('%.2f'%(v/100)).replace('.',',') if v else ''
    def form(op):return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value="{op}">'
    out=f'<section><h2>Planningstarieven · alleen planner</h2><a href="?blad={d[:7]}">Maandblad</a><form method=get><label>Ingangsdatum<input required name=tarieven type=date value="{d}"></label><button>Datum kiezen</button></form><p>Inclusief 8% vakantietoeslag, vóór werkgeversopslag. Wijzigingen gelden vanaf {d} tot de volgende vastgelegde wijziging. Oudere datums laten eerdere tarieven zien.</p>'
    if 'ok' in params:out+='<b>Opgeslagen</b>'
    out+='<details><summary>Halfjaarlijkse tabel aanpassen</summary>'
    if d[5:] in ('01-01','07-01'):
        levels={(k,a):v for start,k,a,v in data[1] if start<=d}
        out+=form('scale')
        for i,(k,a) in enumerate(bands):
            out+=f'<label>{"Schaal V" if k=="V" else "Leeftijd"} {a} jaar<input name="{i}" size=6 inputmode=decimal value="{euro(levels.get((k,a)))}"></label>'
        out+='<button>Tabel opslaan</button></form>'
    else:out+='Kies 1 januari of 1 juli als ingangsdatum.'
    out+='</details></section>'
    for n in names:
        if n in HELPERS:
            out+=f'<section>{h(n)} · '+('€ 0,00' if private_member(n) else 'ZZP · fictief € 20,00 per uur · zonder opslag · buiten loonbetaling')+'</section>'
            continue
        b,k,v=profiles.get(n,('','',None))
        choices=''.join(f'<option value="{code}" {"selected" if code==k else ""}>{label}</option>' for code,label in [('age','Leeftijd'),('V','Leidinggevend V'),('fixed','Eigen tarief')])
        title={'age':'Leeftijd','V':'Schaal V','fixed':'Eigen tarief'}.get(k,'Loonstrook' if n in rates else 'Gemiddelde')
        out+=f'<section><details><summary>{h(n)} · {title} · {("€ "+euro(rates[n])) if n in rates else "geen tarief"}</summary>'+form('profile')+f'<input type=hidden name=name value="{h(n)}"><label>Geboortedatum<input required type=date name=born value="{b}"></label><label>Berekening<select name=kind>{choices}</select></label><label>Eigen tarief incl. 8%<input name=custom inputmode=decimal value="{euro(v)}"></label><button>Opslaan</button></form></details></section>'
    return reply(out)


with db:
    q('create table if not exists group_window(d text primary key,a integer,b integer,extra integer)')

with db:
    q("create table if not exists bookings(id integer primary key autoincrement, source text unique, d text, kind text, guests text, a text, b text, prep integer, cleanup integer, extra integer, sales integer, note text, state text, rev integer default 1)")

def booking_fields(f):
    d=f['d']
    if not re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}',d) or str(date.fromisoformat(d))!=d:raise ValueError
    kind,guests,note=(f[k].strip() for k in ('kind','guests','note'))
    if not kind or len(kind)>70 or len(guests)>25 or len(note)>500 or any(ord(x)<32 for x in kind+guests):raise ValueError
    a,b=f['a'],f['b']
    if not all(re.fullmatch(r'(?:[01][0-9]|2[0-3]):(?:00|15|30|45)',v) for v in (a,b)) or a>=b:raise ValueError
    prep,cleanup,extra=(int(f[k]) for k in ('prep','cleanup','extra'))
    if not (0<=extra<=15 and 0<=prep<=min(240,15*units(a)) and 0<=cleanup<=min(240,1440-15*units(b))) or prep%15 or cleanup%15:raise ValueError
    amount=f['sales'].strip().replace(',','.') or '0'
    if not re.fullmatch(r'[0-9]{1,6}(?:[.][0-9]{1,2})?',amount):raise ValueError
    return (d,kind,guests,a,b,prep,cleanup,extra,round(float(amount)*100),note)

def import_bookings():
    raw=json.loads((root/'options.json').read_text()).get('boekingen_import') or '[]'
    with db:
        for f in json.loads(raw):
            fields=booking_fields(f)
            q("insert or ignore into bookings(source,d,kind,guests,a,b,prep,cleanup,extra,sales,note,state) values(?,?,?,?,?,?,?,?,?,?,?,'Voorstel')",(f['source'],*fields))

    logging.warning("Boekingen uit mail opgeslagen: %d",q("select count(*) from bookings where source is not null").fetchone()[0])
try:import_bookings()
except (ValueError,TypeError,KeyError,AttributeError):logging.warning('Controleer boekingen_import')

def bookings(ym,all_states=False):
    return [dict(zip('id source d kind guests a b prep cleanup extra sales note state rev'.split(),r)) for r in q('select * from bookings where d like ? order by d,a,id',(ym+'-%',)) if all_states or r[-2]=='Bevestigd']

def booking_page(e,reply,params,csrf):
    ym=params['boekingen'][0]
    if not re.fullmatch(r'20[0-9]{2}-(?:0[1-9]|1[0-2])',ym):return reply('Ongeldige maand','400 Bad Request')
    if e['REQUEST_METHOD']=='POST':
        try:
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<=16000 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f={k:v[0] for k,v in parse_qs(e['wsgi.input'].read(size).decode(),keep_blank_values=True).items()}
            if f['csrf']!=csrf:return reply('Vernieuw de pagina','403 Forbidden')
            state=f['state']
            if state not in ('Voorstel','Bevestigd','Geannuleerd'):raise ValueError
            fields=booking_fields(f)
            with db:
                if f['id']:
                    if not q('update bookings set d=?,kind=?,guests=?,a=?,b=?,prep=?,cleanup=?,extra=?,sales=?,note=?,state=?,rev=rev+1 where id=? and rev=? and d like ?',(*fields,state,int(f['id']),int(f['rev']),ym+'-%')).rowcount:return reply('Boeking gewijzigd. Vernieuw de pagina.','409 Conflict')
                else:q('insert into bookings(d,kind,guests,a,b,prep,cleanup,extra,sales,note,state) values(?,?,?,?,?,?,?,?,?,?,?)',(*fields,state))
            return reply('','303 See Other',[('Location','?boekingen='+fields[0][:7])])
        except (ValueError,KeyError,TypeError):return reply('Controleer de velden. Gebruik kwartieren binnen dezelfde dag.','400 Bad Request')
    def form(r):
        def inp(k,label,attrs=''):
            val=r.get(k,'')
            if k=='sales' and val:val='%.2f'%(val/100)
            return f'<label>{label}<input name="{k}" {attrs} value="{h(str(val),quote=True)}"></label>'
        fields=inp('d','Datum','type=date required')+inp('kind','Boeking','required maxlength=70')+inp('guests','Gasten','maxlength=25')
        for k,title in [('a','Begin'),('b','Einde')]:fields+=inp(k,title,'type=time step=900 required')
        for k,title in [('prep','Voorbereiding (min)'),('cleanup','Opruimen (min)')]:fields+=inp(k,title,'required type=number min=0 step=15 max=240')
        fields+=inp('extra','Extra medewerkers','required type=number min=0 max=15')+inp('sales','Extra omzet excl. btw (€)','inputmode=decimal')
        return f"""<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=id value="{r.get('id','')}"><input type=hidden name=rev value="{r.get('rev','')}">{fields}
        <label style="grid-column:1/-1">Opmerkingen<textarea name=note maxlength=500 rows=3>{h(r.get('note',''))}</textarea></label>
        <button name=state value="Bevestigd">Bevestigen en opslaan</button><button name=state value="Voorstel">Als voorstel bewaren</button><button name=state value="Geannuleerd" style="background:#873a36">Boeking annuleren</button></form>"""
    d=params.get('dag',[ym+'-01'])[0]
    out=f"""<style>details{{background:white;padding:16px;margin:12px 0;border-radius:10px}}summary{{cursor:pointer;font-weight:bold}}form{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(205px,100%),1fr));gap:14px;margin-top:16px}}label{{display:grid;gap:5px}}input,textarea{{min-width:0;width:100%;box-sizing:border-box;font:inherit;padding:8px}}</style>
    <nav><a href="?blad={ym}">← Maandblad</a></nav><h2>Boekingen · {ym[5:]}-{ym[:4]}</h2>
    <p>Alleen bevestigde boekingen tellen mee voor het advies van 10–17 uur en de agenda van de planner. Extra medewerkers gelden ook voor voorbereiding en opruimen. Een bestaande handmatige groepsopslag en de boekingen tellen per kwartier voor de hoogste van beide.</p>
    <p>Vul alleen extra lunchroomomzet boven op de historische schatting in. Een eigen dagomzet gaat altijd voor. Voorstellen wijzigen geen diensten of bedragen.</p>
    <details><summary>+ Nieuwe boeking</summary>"""+form(dict(d=d,prep=0,cleanup=0,extra=0))+'</details>'
    for r in bookings(ym,True):
        label=f"{r['d'][8:]} · {r['a']}–{r['b']} · {r['kind']} · {r['guests'] or '?'} gasten"
        out+=f"""<details><summary>{h(label)} · {r['state']}{' · mail' if r['source'] else ''}</summary>{form(r)}</details>"""
    return reply(out)

def group_windows(ym):
    return {d:[a,b,v] for d,a,b,v in q('select * from group_window where d like ?',(ym+'-%',))}

def advice(ym):
    import calendar
    first=date.fromisoformat(ym+'-01')
    active={n for n, in q('select name from roster_names union select name from scheduled where d like ?',(ym+'-%',))}
    rates=rate_data()
    surcharge=(q('select surcharge from budget_settings where ym=?',(ym,)).fetchone() or (30,))[0]
    history=[(date.fromisoformat(k),v) for k,v in FOUR.items() if k[5:7]==ym[5:7] and 0<first.year-int(k[:4])<=4]
    groups=group_windows(ym)
    booked=bookings(ym)
    out={}
    for i in range(calendar.monthrange(first.year,first.month)[1]):
        day=first+timedelta(days=i)
        d=str(day)
        paid=[v for n,v in prices(d,rates).items() if n in active and n not in HELPERS and v>0]
        hourly=round(statistics.mean(paid))*(100+surcharge)/100 if paid else None
        yearly=[[v for t,v in history if t.weekday()==day.weekday() and t.year==day.year-offset] for offset in range(1,5)]
        event=EVENTS.get(str(day.day),'') if ym=='2027-01' else ''
        today=[r for r in booked if r['d']==d]
        if today:event=' · '.join(r['a']+'–'+r['b']+' '+r['kind']+' ('+r['guests']+')' for r in today)
        match=re.search(r'([01]?[0-9])[.:]([0-5][0-9])',event)
        rule=groups.get(d)
        quarters=[]
        financial=[];combined=[];why=[]
        for i in range(7):
            hour=i+10
            amount=None
            if all(yearly):
                means=[statistics.mean(v[i] for v in rows) for rows in yearly]
                amount=(means[0]+statistics.mean(means[1:]))/2
            budget=int(amount*.35/hourly) if hourly and amount is not None else None
            financial.append(max(0,budget) if budget is not None else None)
            reasons=[]
            if day.weekday()>=5:reasons.append('weekend')
            if 12<=hour<15:reasons.append('lunch')
            if holiday(day) and 11<=hour<16:reasons.append(holiday(day))
            if not today and not rule and match and hour==int(match[1]):reasons.append('groepsontvangst')
            base=max(budget or 0,2 if reasons else 1)
            manual=rule[2] if rule and rule[0]<=hour<rule[1] else 0
            extras=[max(manual,sum(r['extra'] for r in today if units(r['a'])-r['prep']//15<=t<units(r['b'])+r['cleanup']//15)) for t in range(hour*4,hour*4+4)]
            if max(extras):reasons.append('groep +'+str(max(extras)))
            quarters.extend(base+x for x in extras)
            base+=max(extras)
            combined.append(base)
            why.append(('€ '+str(round(amount/100)) if amount is not None else 'Geen vierjaarscijfer')+' · '+(', '.join(reasons) or 'regulier'))
        out[d]=dict(norm=combined,quarters=quarters,financial=financial,why=why,event=event,check=bool(event and not match and not rule))
    return out

def historical_norms(ym):
    return {d:v['norm'] for d,v in advice(ym).items()}

def private_member(name):
    return bool(HELPERS and name==HELPERS[0])

def personal_help(user,params,csrf):
    now=localminute()
    today=date.fromisoformat(now[:10])
    ym=params.get('mijn',[str(today)[:7]])[0]
    if not re.fullmatch(r'20[0-9]{2}-(?:0[1-9]|1[0-2])',ym):ym=str(today)[:7]
    first=date.fromisoformat(ym+'-01')
    following=(first+timedelta(days=32)).replace(day=1)
    prev=str(first-timedelta(days=1))[:7]
    nxt=str(following)[:7]
    title='Januari Februari Maart April Mei Juni Juli Augustus September Oktober November December'.split()[first.month-1]
    out=f"""<h2>Wanneer kan ik bijspringen?</h2>
    <p>Alleen voor jou · Je bent niet ingeroosterd. De planner kan deze uren gewoon invullen.</p>
    <h2>{title} {first.year}</h2><nav><a href="?mijn={prev}">← Vorige</a><a href="?">Deze maand</a><a href="?mijn={nxt}">Volgende →</a></nav>
    <p>Van 10 tot 17 uur, als iemand alleen staat of de bezetting onder het advies ligt. Alleen tijden met minimaal één medewerker in het rooster.</p>"""
    norms=advice(ym)
    rows={}
    for d,a,b in q('select d,a,b from scheduled where d>=? and d<? order by d',(str(first),str(following))):
        rows.setdefault(d,[]).append((units(a),units(b)))
    count=0
    for d,slots in rows.items():
        if d<now[:10]:continue
        periods=[]
        for t in range(40,68):
            n=sum(a<=t<b for a,b in slots)
            if not n or d+' '+clock(t+1)<=now:continue
            target=norms[d]['quarters'][t-40]
            if n>1 and n>=target:continue
            if unavailable(user,d,clock(t),clock(t+1)):continue
            why='Eén medewerker alleen' if n==1 else f'{n} aanwezig · advies {target}'
            if periods and periods[-1][1:]==[t,why]:periods[-1][1]=t+1
            else:periods.append([t,t+1,why])
        if periods:
            count+=1
            label='Ma Di Wo Do Vr Za Zo'.split()[date.fromisoformat(d).weekday()]
            out+=f'<article><b>{label} {d[8:]}-{d[5:7]}</b><div>'
            for a,b,why in periods:out+=f'<p><strong>{clock(a)}–{clock(b)}</strong> · {why}</p>'
            out+='</div></article>'
    if not count:out+='<section>Geen mogelijke hulpuren in het resterende rooster van deze maand.</section>'
    return out+f'<form method="post" action="?"><input type="hidden" name="csrf" value="{csrf}"><button name="op" value="exit">Uitloggen</button></form>'

def month(e,start,params,csrf,personal=None):
    import calendar
    def respond(body,status='200 OK',typ='text/html',extra=[]):
        start(status,[('Content-Type',typ+'; charset=utf-8'),('Cache-Control','no-store'),('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'self'; base-uri 'none'; connect-src 'self'")]+extra)
        return [body.encode()]
    try:
        ym=params['blad'][0]
        first=date.fromisoformat(ym+'-01')
        if not 2000<=first.year<=2100 or str(first)[:7]!=ym:raise ValueError
        last=first.replace(day=calendar.monthrange(first.year,first.month)[1])
    except ValueError:return respond('Ongeldige maand','400 Bad Request')
    names=[n for n, in q('select name from roster_names union select name from people where admin=0 union select name from scheduled where d between ? and ? order by name',(str(first),str(last)))]
    names=[n for n in names if not private_member(n)]
    def rows():return list(q('select id,name,d,a,b from scheduled where d between ? and ? order by d,a,name',(str(first),str(last))))
    def planner_rows():
        return [r[:5] if not r[-1] else r for r in q('select s.id,s.name,s.d,s.a,s.b,coalesce(x.reason,?) from scheduled s left join visible_reasons x on s.id=x.sid where s.d between ? and ? order by s.d,s.a,s.name',('',str(first),str(last)))]
    def unchanged(old):
        return isinstance(old,list) and tuple(old) in planner_rows()
    if e['REQUEST_METHOD']=='POST':
        try:
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<8192 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f=json.loads(e['wsgi.input'].read(size))
            if f['token']!=csrf:raise ValueError
            if f.get('op')=='remove_shift':
                key,n,d,a,b=f['old'][:5]
                if type(key)!=int or not isinstance(d,str) or not str(first)<=d<=str(last):raise ValueError
                with db:
                    q('begin immediate')
                    if not unchanged(f['old']):return respond('Dienst of reden gewijzigd. Vernieuw het maandblad.','409 Conflict')
                    deleted=q('delete from shifts where id=? and name=? and d=? and a=? and b=?',(key,n,d,a,b))
                    if deleted.rowcount!=1:return respond('Dienst al verwijderd of gewijzigd. Vernieuw het maandblad.','409 Conflict')
                return respond(json.dumps(planner_rows()),typ='application/json')
            if f.get('op')=='group':
                d=f['day']
                if not first<=date.fromisoformat(d)<=last or str(date.fromisoformat(d))!=d:raise ValueError
                with db:
                    if f['window'] is None:q('delete from group_window where d=?',(d,))
                    else:
                        a,b,v=f['window']
                        if not all(type(x)==int for x in (a,b,v)) or not (10<=a<b<=17 and 1<=v<=10):return respond('Controleer de uren en extra bezetting.','400 Bad Request')
                        q('insert or replace into group_window values(?,?,?,?)',(d,a,b,v))
                return respond(json.dumps(advice(ym)[d]),typ='application/json')
            if f.get('op')=='budget':
                rate=f['rate']
                if type(rate)!=int or not 0<=rate<=100:raise ValueError
                with db:
                    if f.get('day'):
                        d=f['day']
                        if not first<=date.fromisoformat(d)<=last or str(date.fromisoformat(d))!=d:raise ValueError
                        amount=f['sales']
                        if amount is None:q('delete from budget_sales where d=?',(d,))
                        elif type(amount)==int and 0<=amount<=100000000:q('insert or replace into budget_sales values(?,?)',(d,amount))
                        else:raise ValueError
                    q('insert or replace into budget_settings values(?,?)',(ym,rate))
                return respond('OK',typ='text/plain')
            key,n,d,a,b=f['row']
            reason=f.get('reason','')
            if not isinstance(reason,str) or len(reason)>600:return respond('Gebruik maximaal 600 tekens.','400 Bad Request')
            reason=reason.strip()
            if n not in names or not first<=date.fromisoformat(d)<=last or str(date.fromisoformat(d))!=d:raise ValueError
            if a>=b or not all(re.fullmatch(r'(?:[01]\d|2[0-3]):(?:00|15|30|45)',t,re.ASCII) for t in (a,b)):raise ValueError
            with db:
                q('begin immediate')
                if key and (type(key)!=int or not unchanged(f['old']) or f['old'][0]!=key):return respond('Dienst is gewijzigd. Vernieuw het maandblad.','409 Conflict')
                if unavailable(n,d,a,b):return respond('Medewerker is verhinderd.','409 Conflict')
                if q('select 1 from scheduled where name=? and d=? and a<? and b>? and id<>?',(n,d,b,a,key or -1)).fetchone():return respond('Deze medewerker heeft al een dienst op dit tijdstip.','409 Conflict')
                if key:q('update shifts set name=?,d=?,a=?,b=? where id=?',(n,d,a,b,key))
                else:key=q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(n,d,a,b)).lastrowid
                if reason:q('insert or replace into shift_reason values(?,?)',(key,reason))
                else:q('delete from shift_reason where sid=?',(key,))
            return respond(json.dumps(planner_rows()),typ='application/json')
        except sqlite3.IntegrityError:return respond('Dienst met geregistreerde uren of afgesloten maand.','409 Conflict')
        except (ValueError,TypeError,KeyError,OverflowError):return respond('Controleer datum en tijden. Gebruik kwartieren.','400 Bad Request')
    if 'ics' in params:
        lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Verkeerstoren//Lunchroom//NL','CALSCALE:GREGORIAN']
        stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
        for key,n,d,a,b in rows():
            if personal is not None and n!=personal:continue
            title=n.replace(chr(92),chr(92)*2).replace(';',r'\;').replace(',',r'\,').replace('\r',' ').replace('\n',' ')
            t=d.replace('-','')+'T'
            lines+=['BEGIN:VEVENT',f'UID:lunchroom-{key}@toren.local','DTSTAMP:'+stamp,'DTSTART:'+t+a.replace(':','')+'00','DTEND:'+t+b.replace(':','')+'00','SUMMARY:'+title+' · Lunchroom','CLASS:PRIVATE','END:VEVENT']
        if personal is None:
            for r in bookings(ym):
                t=r['d'].replace('-','')+'T'
                title=(r['kind']+' · '+r['guests']+' gasten').replace(chr(92),chr(92)*2).replace(';',r'\;').replace(',',r'\,')
                lines+=['BEGIN:VEVENT','UID:booking-'+str(r['id'])+'@toren.local','DTSTAMP:'+stamp,'DTSTART:'+t+r['a'].replace(':','')+'00','DTEND:'+t+r['b'].replace(':','')+'00','SUMMARY:'+title,'CLASS:PRIVATE','END:VEVENT']
        lines.append('END:VCALENDAR')
        out=''
        for line in lines:
            length=0
            for ch in line:
                if length+len(ch.encode())>75:out+='\r\n ';length=1
                length+=len(ch.encode())
                out+=ch
            out+='\r\n'
        return respond(out,typ='text/calendar',extra=[('Content-Disposition',f'attachment; filename="Lunchroom-{ym}.ics"')])
    daily=month_prices(first,last,names)
    rates=daily[str(first)]
    wages=[v for n,v in rates.items() if n not in HELPERS and v>0]
    estimate={}
    if ym=='2027-01':
        for i in range(last.day):
            d=first+timedelta(days=i)
            peers=[sum(v) for k,v in HIST.items() if date.fromisoformat(k).weekday()==d.weekday()]
            if peers:estimate[str(d)]=round(statistics.mean(peers))
    labels={}
    for r in bookings(ym,True):
        d=r['d']
        if r['state']=='Geannuleerd':continue
        labels.setdefault(d,[]).append(('Voorstel · ' if r['state']=='Voorstel' else '')+r['a']+' '+r['kind']+' · '+r['guests'])
        if r['state']=='Bevestigd' and d in estimate:estimate[d]+=r['sales']
    budget={'bookingLabels':labels,'advice':advice(ym),'groups':group_windows(ym),'helpers':[],'zzp':HELPERS[1:2],'daily':daily,'rates':list(rates.items()),'avg':(sum(wages)*2+len(wages))//(2*len(wages)) if wages else None,
            'rate':(q('select surcharge from budget_settings where ym=?',(ym,)).fetchone() or (30,))[0],
            'manual':dict(q('select d,cents from budget_sales where d between ? and ?',(str(first),str(last)))),
            'estimate':estimate}
    payload=[ym,last.day,names,planner_rows(),calendar_avail(first,last),csrf,calendar_labels(first,last),budget]
    return respond(SHEET.replace('__DATA__',json.dumps(payload).replace('<',r'\u003c')))

SHEET=r"""<!doctype html><html lang=nl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Lunchroom · Maandblad</title>
<style>
*{box-sizing:border-box}body{margin:2%;background:#eef4f5;font:14px system-ui;color:#15394a}header,nav,form{display:flex;align-items:center;gap:10px;flex-wrap:wrap}header{background:#12384b;color:white;padding:14px;border-radius:12px;border-bottom:4px solid #ffc367}h2{margin:0 auto 0 0}button,a,input,select{font:inherit;border:1px solid #c0d2d7;border-radius:6px;padding:7px;background:white;color:#12384b;cursor:pointer;text-decoration:none}nav{margin:12px 0}button:hover,a:hover,button:focus-visible{outline:2px solid #168687;z-index:5}#grid{overflow:auto;max-height:73vh;border-radius:9px;background:white}table{border-spacing:0;font-variant-numeric:tabular-nums}th,td{border:solid #dbe5e8;border-width:0 1px 1px 0;padding:2px;text-align:center;white-space:nowrap}th{background:#dcebed;padding:6px;position:sticky;top:0;z-index:2}tbody th,thead th:first-child{left:0;z-index:1}thead th:first-child{z-index:4}td button,th button{border:0;padding:4px 6px;background:transparent}td button{display:block;width:100%;min-width:102px;color:#859ba3}.shift,.active{background:#126864;color:white}.weekend{background:#fff5e0}.away{background:#ffe0de;color:#8f2f28}.lane{position:relative;height:48px;background:repeating-linear-gradient(90deg,#d9e5e9 0 1px,transparent 1px var(--hour));border-bottom:1px solid #dae6ea}.bar{position:absolute;top:4px;bottom:4px;overflow:hidden;white-space:nowrap;padding:3px;touch-action:none;cursor:grab}.axis{position:sticky;top:0;background:#e5eff1;z-index:3;height:32px}.axis span{position:absolute;top:6px}.line{display:grid;grid-template-columns:145px 1fr}.line>b{padding:10px;background:#edf5f6;position:sticky;left:0;z-index:2}dialog{border:none;border-radius:12px;max-width:min(420px,95vw);color:inherit}dialog::backdrop{background:#09263588}form label{width:100%;display:flex;justify-content:space-between;align-items:center}#error{color:#982931}small{font-size:12px;font-weight:400}
</style>
<header><h2>Lunchroom · Maandblad</h2><input id=month type=month min=2000-01 max=2100-12 aria-label=Maand><a id=week>Weekplanner</a><a href="?bezetting=1">Analyse januari 2027</a><a id=export>Google Agenda ↓ .ics</a></header>
<nav><button id=all>Maand</button><button id=prev>‹</button><select id=day aria-label=Dag></select><button id=next>›</button><button class=active id=add>+ Dienst</button><a id=book>Boekingen</a><strong id=sum></strong></nav>
<style>
#finance{background:white;border-radius:10px;padding:12px;margin:10px 0}
#finance summary{cursor:pointer}#finance p{margin:8px 0}
.badge{padding:3px 7px;border-radius:5px;display:inline-block;font-weight:650;color:#183346}
.good{background:#bcebd7}.fair{background:#ffef97}.warn{background:#ffc487}.high{background:#ffb6bc}.na{background:#e8eff2}
#weeks{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}#rate{width:75px}#sales{width:120px}
</style><section id=finance><a id=profiles style="margin-right:12px">Tarieven beheren</a><label style="display:inline-flex;gap:8px;align-items:center;margin-bottom:8px">Rekenen met <select id=wageMode><option value=individual>Individuele uurlonen</option><option value=average>Gemiddeld uurloon</option></select></label><div id=ratio></div><p id=saving aria-live=polite></p><div id=weeks></div>
<details><summary style="margin-top:10px">Financiële norm · berekening en instellingen</summary>
<p><span class="badge good">≤ 30%</span> <span class="badge fair">tot 35%</span> <span class="badge warn">tot 45%</span> <span class="badge high">boven 45%</span></p>
<p id=method></p>
<form id=budgetForm><label>Geschatte werkgeversopslag deze maand (%) <input id=rate type=number min=0 max=100 step=1 required></label>
<label id=daily>Dagomzet excl. btw (€) <input id=sales type=number min=0 max=1000000 step=0.01 placeholder="Automatisch"></label>
<button class=active id=commit>Opslaan</button><span id=feedback role=status></span></form>
<p>Alleen dagen met diensten tellen mee. Weekcijfers omvatten het deel van de week binnen deze maand. Een ontbrekend bedrag maakt het totaal onvolledig. Kies een dag om de omzet te wijzigen. Maak het veld leeg om de eigen invoer te wissen.</p>
</details></section><div id=school style="background:#fff1cf;padding:8px;border-radius:6px"></div><details><summary>Hoe wordt het advies berekend?</summary>Per uur telt de gemiddelde netto-omzet van dezelfde weekdag in dezelfde maand van vorig jaar voor 50% mee. De drie eerdere jaren tellen ieder voor een zesde mee. Het budget van 35% gedeeld door het gemiddelde betaalde uurtarief inclusief opslag geeft het aantal betaalbare krachten, naar beneden afgerond. Het advies is minimaal één bij opening en minimaal twee in het weekend, tijdens de lunch (12–15 u), in schoolvakanties (11–16 u) en in het bekende ontvangstuur van een groep. Een eigen groepsinstelling vervangt de standaard groepsregel. Een streepje betekent onvoldoende gegevens.</details>
<section id=groupPanel hidden><div id=eventText></div><details><summary>Extra bezetting voor een groep</summary><form id=groupForm><label>Van (uur)<input required type=number min=10 max=16 id=gStart></label><label>Tot (uur)<input required type=number min=11 max=17 id=gEnd></label><label>Extra medewerkers<input required type=number min=1 max=10 id=gExtra></label><button>Advies aanpassen</button><button type=button id=gReset>Standaard herstellen</button></form></details><div role=status id=gStatus></div></section><p id=hint></p><div id=grid></div><p>Agenda-export bevat namen en diensten van de hele maand. Importeer één keer in een privéagenda met Nederlandse tijd. Wijzigingen synchroniseren niet automatisch.</p>
<dialog id=edit><form id=form><h2 id=title></h2><label>Medewerker<select id=person required></select></label><label>Datum<input type=date required id=date></label><label>Begin<input type=time step=900 required id=start></label><label>Einde<input type=time step=900 required id=end></label><label style="display:grid;grid-column:1/-1">Reden extra inzet (optioneel, alleen planner)<textarea id=reason rows=2 maxlength=600 style="font:inherit;width:100%" placeholder="Bijv. high tea voor 12 gasten, inwerken of terrasweer"></textarea></label><div id=error role=alert></div><button type=button id=cancel>Annuleren</button><button class=active id=save>Opslaan</button></form>
<button type=button id=removeShift style="color:#932939;margin-top:12px">Dienst verwijderen</button>
<section id=verifyRemoval hidden><p id=original></p><p>Ook eventuele ruilverzoeken en inschrijvingen voor deze dienst vervallen. Andere diensten blijven staan.</p>
<button type=button id=keepShift>Annuleren</button> <button type=button id=confirmShift style="background:#962e40;color:white">Ja, dienst verwijderen</button></section></dialog>
<script>
let [ym,last,names,rows,away,token,holidays,budget]=__DATA__
const $=id=>document.getElementById(id),esc=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),pad=n=>String(n).padStart(2,'0'),iso=n=>ym+'-'+pad(n),dates=Array.from({length:last},(_,i)=>iso(i+1)),label=d=>new Date(d+'T12:00').toLocaleDateString('nl-NL',{weekday:'short',day:'numeric',month:'short'}),q=t=>Number(t.slice(0,2))*4+Number(t.slice(3))/15,clock=v=>pad(Math.floor(v/4))+':'+pad(v%4*15),hours=r=>(r.reduce((s,x)=>s+q(x[4])-q(x[3]),0)/4).toLocaleString('nl-NL')+' u'
let day='',old
$('profiles').href='?tarieven='+iso(1)
$('month').value=ym
$('month').onchange=e=>{if(e.target.value)location.search='?blad='+e.target.value}
$('export').href='?blad='+ym+'&ics=1'
$('person').replaceChildren(...names.map(n=>new Option(n,n)))
$('date').min=iso(1);$('date').max=iso(last)
$('day').replaceChildren(new Option('Kies dag',''),...dates.map(d=>new Option(label(d)+((budget.bookingLabels||{})[d]?' · Boekingen':'')+(holidays[d]?' · '+holidays[d]:''),d)))
function select(d){day=d;$('feedback').textContent='';render();$('grid').scrollTo(0,0)}
$('all').onclick=()=>select('')
$('day').onchange=e=>select(e.target.value)
$('prev').onclick=()=>select(dates[dates.indexOf(day)-1])
$('next').onclick=()=>select(dates[dates.indexOf(day)+1])
$('add').onclick=()=>edit(null,names[0],day||iso(1))
function edit(r,n,d,delta=0){
 old=r||null
 $('reason').value=r?.[5]||''
 removalMode(false)
 $('title').textContent=r?'Dienst wijzigen':'Nieuwe dienst'
 $('person').value=r?r[1]:n;$('date').value=r?r[2]:d
 $('start').value=r?clock(q(r[3])+delta):'10:00'
 $('end').value=r?clock(q(r[4])+delta):'17:00'
 $('error').textContent='';$('edit').showModal()
}
function removalMode(on){
 $('form').hidden=on
 $('form').style.display=on?'none':''
 $('removeShift').hidden=on||!old
 $('verifyRemoval').hidden=!on
}
$('removeShift').onclick=()=>{
 if(!old||$('save').disabled)return
 let [,name,d,a,b]=old
 $('original').textContent='Dienst van '+name+' op '+d.split('-').reverse().join('-')+' van '+a+' tot '+b+' verwijderen?'
 removalMode(true)
 $('keepShift').focus()
}
$('keepShift').onclick=()=>removalMode(false)
$('edit').oncancel=e=>{if($('confirmShift').disabled||$('save').disabled)e.preventDefault()}
$('confirmShift').onclick=async()=>{
 if(!old||$('verifyRemoval').hidden||$('confirmShift').disabled)return
 $('keepShift').disabled=$('confirmShift').disabled=true
 try{
  let res=await fetch('?blad='+ym,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({op:'remove_shift',old,token})})
  if(!res.ok){
   removalMode(false)
   $('error').textContent=res.status===409?await res.text():'Verwijderen mislukt. Vernieuw het maandblad en controleer je aanmelding.'
   return
  }
  rows=await res.json()
  $('edit').close()
  render()
 }catch{
  removalMode(false)
  $('error').textContent='Vernieuw het maandblad om te controleren of de dienst is verwijderd.'
 }finally{$('keepShift').disabled=$('confirmShift').disabled=false}
}
$('cancel').onclick=()=>{if(!$('save').disabled)$('edit').close()}
$('form').onsubmit=async e=>{
 e.preventDefault()
 let row=[old?.[0]||0,$('person').value,$('date').value,$('start').value,$('end').value]
 $('save').disabled=true
 try{
 let res=await fetch('?blad='+ym,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({row,old,token,reason:$('reason').value})})
 if(!res.ok){$('error').textContent=res.status===403?'Log opnieuw in.':await res.text();return}
 rows=await res.json();$('edit').close();if(day)day=row[2];render()
 }catch{$('error').textContent='Controleer de verbinding en vernieuw het maandblad.'}finally{$('save').disabled=false}
}
const eur=c=>c==null?'—':(c/100).toLocaleString('nl-NL',{style:'currency',currency:'EUR'})
const hourlyRates=new Map(budget.rates)
let individual=true
$('wageMode').value='individual'
$('wageMode').onchange=e=>{
 const keepRate=$('rate').value,keepSales=$('sales').value
 individual=e.target.value==='individual'
 render()
 $('rate').value=keepRate;$('sales').value=keepSales
}
function totals(list){
 let ds=[...new Set(list.map(r=>r[2]))],values=ds.map(d=>budget.manual[d]??budget.estimate[d])
 let missing=values.filter(x=>x==null).length
 let revenue=missing||!ds.length?null:values.reduce((a,b)=>a+b,0)
 let quarters=0,weighted=0,fallback=0,contract=0
 for(const [,name,d,a,b] of list){
  const length=q(b)-q(a),rate=Object.hasOwn(budget.daily[d],name)?budget.daily[d][name]:hourlyRates.get(name)
  if(budget.helpers.includes(name))continue
  if(budget.zzp?.includes(name)){contract+=length*rate;continue}
  quarters+=length
  if(rate==null)fallback+=length
  weighted+=length*(rate??budget.avg)
 }
 const loaded=v=>budget.avg==null&&quarters?null:Math.round(v*(100+budget.rate)/400+contract/4)
 const baseline=loaded(quarters*budget.avg),scheduled=loaded(weighted)
 const cost=individual?scheduled:baseline
 let target=revenue==null?null:Math.round(revenue*.35)
 let pct=revenue>0&&cost!=null?100*cost/revenue:null
 let color=pct==null?(revenue===0&&cost>0?'high':'na'):pct<=30?'good':pct<=35?'fair':pct<=45?'warn':'high'
 let text=!ds.length?'Geen diensten':cost==null?'Loon ontbreekt':missing?missing+'× omzet ontbreekt':revenue===0?'€ 0 omzet':pct.toLocaleString('nl-NL',{maximumFractionDigits:2})+'%'
 return {revenue,cost,target,baseline,scheduled,fallback,badge:'<span class="badge '+color+'">'+text+'</span>'}
}
function finance(list){
 let {revenue,cost,target,badge,baseline,scheduled,fallback}=totals(list)
 const delta=baseline-scheduled
 $('saving').hidden=!list.length||baseline==null
 $('saving').textContent=(delta===0?'Individuele tarieven gelijk aan de gemiddelde kosten':(delta>0?'Besparing':'Meerkosten')+' t.o.v. gemiddeld uurloon: '+eur(Math.abs(delta)))+' · '+(individual?'Bij gemiddeld uurloon '+eur(baseline):'Bij individuele uurlonen '+eur(scheduled))+(fallback?' · Tarief ontbreekt voor '+(fallback/4).toLocaleString('nl-NL')+' u, gerekend met het gemiddelde.':'')
 let gap=target==null||cost==null?'': ' · <b>'+eur(Math.abs(target-cost))+(target>=cost?' ruimte':' boven budget')+'</b>'
 $('ratio').innerHTML='<b>Personeel · '+(day?label(day):'maand')+'</b> '+badge+' · Kosten '+eur(cost)+' · Omzet excl. btw '+eur(revenue)+' · Budget 35% '+eur(target)+gap
 let weeks={}
 for(let r of rows){
  let d=new Date(r[2]+'T12:00:00Z');d.setUTCDate(d.getUTCDate()+3-(d.getUTCDay()+6)%7)
  let w=1+Math.floor((d-Date.UTC(d.getUTCFullYear(),0,1))/604800000)
  ;(weeks[w]??=[]).push(r)
 }
 $('weeks').innerHTML=day?'':Object.entries(weeks).sort((a,b)=>a[1][0][2].localeCompare(b[1][0][2])).map(([w,r])=>' <span>Week '+w+' '+totals(r).badge+'</span>').join('')
 $('method').textContent=(individual?'Per dienst geldt het tarief op de werkdag. De tabel bevat al 8% vakantietoeslag. Bij ontbrekend tarief geldt het gemiddelde van ':'Gemiddelde op de eerste dag van de maand: ')+eur(budget.avg)+'. Alle geplande uren tellen mee, inclusief uren buiten openingstijd. Beide berekeningen gebruiken '+budget.rate+'% werkgeversopslag. Voor zzp geldt in beide standen € 20 per uur zonder opslag. '+(ym==='2027-01'?'Automatische omzet is het gemiddelde van dezelfde weekdag in januari 2026, 10–17 uur. ':'Geen automatische omzet voor deze maand. ')+(day?(budget.manual[day]!=null?'Eigen dagomzet gebruikt.':''):'Eigen dagomzetten hebben voorrang. Bevestigde extra omzet wordt alleen bij de automatische schatting opgeteld.')
 $('rate').value=budget.rate;$('daily').hidden=!day
 $('sales').disabled=!day;$('sales').value=budget.manual[day]==null?'':(budget.manual[day]/100).toFixed(2)
}
$('budgetForm').onsubmit=async e=>{
 e.preventDefault()
 let rate=Number($('rate').value),d=day,sales=$('sales').value===''?null:Math.round(Number($('sales').value)*100)
 $('commit').disabled=true
 try{
 let res=await fetch('?blad='+ym,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token,op:'budget',rate,day:d,sales})})
 if(!res.ok||await res.text()!=='OK')throw Error()
 if(rate!==budget.rate){location.reload();return}
 budget.rate=rate
 if(d){if(sales==null)delete budget.manual[d];else budget.manual[d]=sales}
 render();$('feedback').textContent='Opgeslagen'
 }catch{$('feedback').textContent='Opslaan mislukt. Controleer de invoer en je sessie.'}finally{$('commit').disabled=false}
}
async function groupSave(windowRule){
 const d=day
 if(!d)return
 try{
  const res=await fetch('?blad='+ym,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token,op:'group',day:d,window:windowRule})})
  if(!res.ok)throw Error()
  budget.advice[d]=await res.json();budget.groups[d]=windowRule;render()
  if(day===d)$('gStatus').textContent='Advies opgeslagen. De diensten zijn ongewijzigd.'
 }catch{$('gStatus').textContent='Controleer de tijden en probeer opnieuw.'}
}
$('groupForm').onsubmit=e=>{e.preventDefault();groupSave(['gStart','gEnd','gExtra'].map(id=>Number($(id).value)))}
$('gReset').onclick=()=>groupSave(null)
function normInfo(d,compact){
 const a=budget.advice[d]
 if(!a)return ''
 if(compact)return '<br><small>Advies 10–17 u<br>'+a.norm.join(' · ')+(a.check?'<br>Groep: tijd ontbreekt':'')+'</small>'
 const line=(name,values,color)=>'<div class=line><b>'+name+'</b><div class=lane>'+values.map((v,i)=>'<span class=bar style="text-align:center;background:'+color+';color:#203522;left:'+pctNorm(i)+';width:'+pctNorm(1,true)+'">'+(v??'–')+'</span>').join('')+'</div></div>'
 return line('Budget 35%',a.financial,'#e1ebee')+line('Advies',a.norm,'#d7e8d1')
}
let pctNorm
function render(){
 $('book').href='?boekingen='+ym+(day?'&dag='+day:'')
 $('groupPanel').hidden=!day
 $('gStatus').textContent=''
 if(day){
  const a=budget.advice[day],w=budget.groups[day]
  $('eventText').textContent=[a.event,a.check?'Kies een tijd voor de groep.':'',w?w[0]+'–'+w[1]+' u · groep +'+w[2]:''].filter(Boolean).join(' · ')
  ;['gStart','gEnd','gExtra'].forEach((id,i)=>$(id).value=(w||[12,15,1])[i])
 }
 let school=day?holidays[day]:Object.keys(holidays).length
 $('school').hidden=!school
 $('school').textContent=(day?school:Object.keys(holidays).length+' vakantiedagen')+' · Regio Midden · Controleer afwijkende schoolweken en reserveringen. Let vooral op vrijdag en het weekend.'
 $('week').href='?week='+(day||iso(1))
 $('day').value=day;$('prev').disabled=!day||day===iso(1);$('next').disabled=day===iso(last)
 $('all').className=day?'':'active'
 let list=rows.filter(r=>!day||r[2]===day),g=$('grid')
 finance(list)
 $('sum').textContent=list.length+' diensten · '+hours(list)
 if(!day){
 $('hint').textContent='Advies per uur vanaf 10.00 uur. Klik op een datum voor de dagplanning. Klik op een dienst om die te wijzigen of te verwijderen, of op + om iemand in te plannen. Roze betekent verhinderd.'
 let cols=names.slice().sort((a,b)=>Number(rows.some(r=>r[1]===b))-Number(rows.some(r=>r[1]===a)))
 g.innerHTML='<table><thead><tr><th>Dag · uren</th><th>Personeel %</th>'+cols.map(n=>'<th>'+esc(n)+'<br><small>'+hours(rows.filter(r=>r[1]===n))+'</small></th>').join('')+'</tr></thead><tbody>'+dates.map(d=>{
 let shifts=rows.filter(r=>r[2]===d)
 return '<tr class="'+([0,6].includes(new Date(d+'T12:00').getDay())?'weekend':'')+'"><th><button data-day="'+d+'">'+label(d)+' · '+hours(shifts)+(shifts.length?normInfo(d,true):'')+((budget.bookingLabels||{})[d]?'<br><small style="white-space:normal;color:#68471a">'+esc(budget.bookingLabels[d].join(' / '))+'</small>':'')+(holidays[d]?'<br><small style="color:#894209">'+holidays[d]+'</small>':'')+'</button></th><td>'+(shifts.length?totals(shifts).badge:'—')+'</td>'+cols.map((n,i)=>{
 let status=away.find(x=>x[0]===n&&x[1]===d)?.[2],off=status==='Niet beschikbaar'
 return '<td class="'+(off?'away':'')+'">'+(status?'<small>'+esc(status)+'</small>':'')+(shifts.filter(r=>r[1]===n).map(r=>'<button class=shift data-id="'+r[0]+'">'+r[3]+'–'+r[4]+(r[5]?'<br><small style="white-space:normal;overflow-wrap:anywhere">'+esc(r[5])+'</small>':'')+'</button>').join('')||(!off?'<button data-col="'+i+'" data-date="'+d+'">+</button>':''))+'</td>'
 }).join('')+'</tr>'
 }).join('')+'</tbody></table>'
 g.querySelectorAll('[data-day]').forEach(b=>b.onclick=()=>select(b.dataset.day))
 g.querySelectorAll('[data-col]').forEach(b=>b.onclick=()=>edit(null,cols[b.dataset.col],b.dataset.date))
 g.querySelectorAll('[data-id]').forEach(b=>b.onclick=()=>edit(rows.find(r=>r[0]===+b.dataset.id)))
 return
 }
 $('hint').textContent='Sleep een balk naar links of rechts in stappen van 15 minuten. Klik op een balk om de dienst te wijzigen of te verwijderen.'
 let lo=Math.min(36,...list.map(r=>4*Math.floor(q(r[3])/4))),hi=Math.max(72,...list.map(r=>4*Math.ceil(q(r[4])/4))),width=hi-lo,pct=v=>100*v/width+'%'
 pctNorm=(i,size)=>pct(size?4:40+i*4-lo)
 let axis='',counts=''
 for(let i=lo;i<hi;i+=4)axis+='<span style="left:'+pct(i-lo)+'">'+clock(i)+'</span>'
 for(let i=lo;i<hi;){
 let count=t=>list.filter(r=>q(r[3])<=t&&q(r[4])>t).length,j=i+1
 while(j<hi&&count(j)===count(i))j++
 counts+='<button class=bar style="cursor:default;background:#ffe5ac;left:'+pct(i-lo)+';width:'+pct(j-i)+'" title="'+clock(i)+'–'+clock(j)+'">'+count(i)+'</button>';i=j
 }
 g.innerHTML='<div style="min-width:'+(145+width*25)+'px;--hour:'+pct(4)+'"><div class="line axis"><b>Tijd</b><div style="position:relative">'+axis+'</div></div>'+normInfo(day,false)+'<div class=line><b>Tegelijk</b><div class=lane>'+counts+'</div></div>'+list.map((r,i)=>'<div class=line><b>'+esc(r[1])+'<br><small>'+r[3]+'–'+r[4]+(r[5]?' · reden':'')+'</small></b><div class=lane><button class="bar shift" data-index="'+i+'" style="left:'+pct(q(r[3])-lo)+';width:'+pct(q(r[4])-q(r[3]))+'">'+esc(r[1])+' · '+r[3]+'–'+r[4]+'</button></div></div>').join('')+'</div>'
 g.innerHTML+='<details><summary>Uitleg per uur</summary>'+budget.advice[day].why.map((s,i)=>'<div>'+(10+i)+'–'+(11+i)+' u · '+esc(s)+'</div>').join('')+'</details>'
 g.innerHTML+=list.filter(r=>r[5]).map(r=>'<p style="overflow-wrap:anywhere"><b>'+esc(r[1])+' · '+r[3]+'–'+r[4]+'</b> '+esc(r[5])+'</p>').join('')
 g.querySelectorAll('[data-index]').forEach(b=>{
 let r=list[b.dataset.index],x,delta=0
 b.onpointerdown=e=>{x=e.clientX;delta=0;b.setPointerCapture(e.pointerId)}
 b.onpointermove=e=>{if(!b.hasPointerCapture(e.pointerId))return
 delta=Math.max(lo-q(r[3]),Math.min(hi-q(r[4]),95-q(r[4]),Math.round((e.clientX-x)*width/b.parentElement.clientWidth)))
 b.style.left=pct(q(r[3])+delta-lo)}
 b.onpointercancel=()=>render()
 b.onpointerup=()=>{render();edit(r,null,null,delta)}
 b.onclick=e=>{if(e.detail===0)edit(r)}
 })
}
render()
</script></html>"""

import pyotp,subprocess
PUBLIC_HOST='rooster.deverkeerstoren.nl'
with db:
    q('create table if not exists second_factor(id integer primary key, secret text, last_step integer)')
pending={}
def enabled():
    return q('select 1 from second_factor where id=1').fetchone() is not None
def check_code(code,now):
    if not re.fullmatch('[0-9]{6}',code):return False
    row=q('select secret,last_step from second_factor where id=1').fetchone()
    step=int(now//30)
    if not row or step<=row[1] or not pyotp.TOTP(row[0]).verify(code,for_time=int(now)):return False
    with db:
        return q('update second_factor set last_step=? where id=1 and last_step<? and secret=?',(step,step,row[0])).rowcount==1
PASSWORD_ONLY=json.loads((root/'options.json').read_text()).get('planner_alleen_wachtwoord') is True
def public_app(e,start):
    def error(status,message):
        start(status,[('Content-Type','text/html; charset=utf-8'),('Cache-Control','no-store'),('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'")])
        return [('<!doctype html><html lang=nl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Rooster</title><p>'+message+'</p><a href="/">Terug naar inloggen</a></html>').encode()]
    if e.get('REMOTE_ADDR')!='127.0.0.1' or e.get('HTTP_HOST')!=PUBLIC_HOST or not enabled():
        return error('404 Not Found','Deze pagina is niet beschikbaar.')
    if e['REQUEST_METHOD'] not in ('GET','HEAD') and (e['REQUEST_METHOD']!='POST' or e.get('HTTP_ORIGIN')!='https://'+PUBLIC_HOST):
        return error('403 Forbidden','Herkomst van het formulier niet bevestigd. Open de inlogpagina opnieuw in je browser.')
    path=e.get('PATH_INFO')
    if path in assets and e['REQUEST_METHOD'] in ('GET','HEAD'):
        typ,data=assets[path]
        start('200 OK',[('Content-Type',typ),('Cache-Control','public,max-age=3600')])
        return [data]
    if path!='/':return error('404 Not Found','Onbekende pagina')
    e['rooster.external']=True
    return app(e,start)
CADDY="""{
    admin off
    auto_https disable_redirects
    https_port 8443
    servers {
        protocols h1 h2
        timeouts {
            read_body 15s
            read_header 10s
        }
    }
}
https://rooster.deverkeerstoren.nl {
    tls {
        issuer acme {
            disable_http_challenge
        }
    }
    header {
        X-Content-Type-Options nosniff
        Referrer-Policy strict-origin-when-cross-origin
        X-Frame-Options DENY
        -Server
    }
    request_body {
        max_size 16KB
    }
    reverse_proxy 127.0.0.1:8101 {
        header_up Host rooster.deverkeerstoren.nl
    }
}
"""
def gateway():
    cfg=root/'Caddyfile'
    cfg.write_text(CADDY)
    env=dict(os.environ,XDG_DATA_HOME=str(root/'tls'),XDG_CONFIG_HOME=str(root/'cfg'))
    with sqlite3.connect(root/'rooster.db') as conn:
        while True:
            active=conn.execute('select 1 from second_factor where id=1').fetchone()
            if not active:
                time.sleep(3)
                continue
            procs=[]
            try:
                for command in [['gunicorn','--chdir','/app','--workers','1','--bind','127.0.0.1:8101','toren:public_app'],['caddy','run','--config',str(cfg),'--adapter','caddyfile']]:
                    procs.append(subprocess.Popen(command,env=env))
                while all(p.poll() is None for p in procs) and conn.execute('select 1 from second_factor where id=1').fetchone():
                    time.sleep(3)
            finally:
                for p in procs:
                    if p.poll() is None:p.terminate()
                for p in procs:p.wait()
            time.sleep(5)
if __name__=='toren':
    setup_counts()
    if HIST:threading.Thread(target=refresh,daemon=True).start()

from zoneinfo import ZoneInfo
def localminute():
    return datetime.now(ZoneInfo('Europe/Amsterdam')).strftime('%Y-%m-%d %H:%M')
with db:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS offers(id INTEGER PRIMARY KEY AUTOINCREMENT, shift_id INTEGER UNIQUE, owner TEXT, d TEXT, a TEXT, b TEXT);
    CREATE TABLE IF NOT EXISTS applicants(id INTEGER PRIMARY KEY AUTOINCREMENT, offer INTEGER, name TEXT, UNIQUE(offer,name));
    CREATE TABLE IF NOT EXISTS takeovers(shift_id INTEGER PRIMARY KEY, name TEXT);
    CREATE TRIGGER IF NOT EXISTS clean_offer AFTER DELETE ON offers BEGIN
      DELETE FROM applicants WHERE offer=OLD.id;
    END;
    CREATE TRIGGER IF NOT EXISTS cancel_changed AFTER UPDATE ON shifts
    WHEN OLD.name<>NEW.name OR OLD.d<>NEW.d OR OLD.a<>NEW.a OR OLD.b<>NEW.b BEGIN
      DELETE FROM offers WHERE shift_id=OLD.id;
      DELETE FROM takeovers WHERE shift_id=OLD.id AND (OLD.name<>NEW.name OR OLD.d<>NEW.d);
    END;
    CREATE TRIGGER IF NOT EXISTS cancel_deleted AFTER DELETE ON shifts BEGIN
      DELETE FROM offers WHERE shift_id=OLD.id;
      DELETE FROM takeovers WHERE shift_id=OLD.id;
    END;
    """)
with db:
    q("create table if not exists availability(name text,d text,a text,b text,primary key(name,d))")
    q("create table if not exists regular(name text,w integer,primary key(name,w))")
def unavailable(n,d,a,b):
    return q('SELECT 1 from away where name=? and d=?',(n,d)).fetchone() or q('select 1 from availability where name=? and d=? and (a>? or b<?)',(n,d,a,b)).fetchone()
def calendar_avail(first,last):
    out=list(q("select name,d,'Niet beschikbaar' from away where d between ? and ?",(str(first),str(last))))
    out+=list(q("select name,d,case when a='' then 'Beschikbaar' else a||'–'||b end from availability where d between ? and ?",(str(first),str(last))))
    seen={(n,d) for n,d,_ in out}
    for n,w in q('select name,w from regular'):
        for i in range((last-first).days+1):
            t=first+timedelta(days=i)
            if t.weekday()==w and (n,str(t)) not in seen:out.append((n,str(t),'Vaste dag'))
    return [r for r in out if not private_member(r[0])]
def set_avail(user,f):
    today=localminute()[:10]
    q('BEGIN IMMEDIATE')
    if f['op']=='regular':
        q('delete from regular where name=?',(user,))
        days=[i for i in range(7) if 'w'+str(i) in f]
        q_many=[(user,i) for i in days]
        db.executemany('insert into regular values(?,?)',q_many)
        notify_planner('Vaste werkdagen aangepast',user,today,' '.join('ma di wo do vr za zo'.split()[i] for i in days) or 'Geen vaste dagen')
        return
    start=date.fromisoformat(f['start'])
    end=date.fromisoformat(f.get('until',f['start']))
    if str(start)<today or end<start or (end-start).days>365 or end.year>2099:raise ValueError
    mode=f['mode']
    status={'off':'Niet beschikbaar','yes':'Beschikbaar','hours':'Beschikbaar tussen','clear':'Terug naar basis'}[mode]
    a,b='','99:99'
    if mode=='hours':
        a,b=f['a'],f['b']
        if a>=b or not all(re.fullmatch(r'(?:[01][0-9]|2[0-3]):(?:00|15|30|45)',v) for v in (a,b)):raise ValueError
        status+=' '+a+'–'+b
    conflicts=[]
    for i in range((end-start).days+1):
        d=str(start+timedelta(days=i))
        q('delete from away where name=? and d=?',(user,d))
        q('delete from availability where name=? and d=?',(user,d))
        if mode=='off':q('insert into away values(?,?)',(user,d))
        elif mode!='clear':q('insert into availability values(?,?,?,?)',(user,d,a,b))
        if q('select 1 from scheduled where name=? and d=? and (? or a<? or b>?)',(user,d,mode=='off',a,b)).fetchone():conflicts.append(d)
    detail='t/m '+end.strftime('%d-%m-%Y')
    if conflicts:detail+=' · Dienst blijft staan op '+', '.join(conflicts)
    notify_planner(status,user,str(start),detail)
def avail_page(user,ym,form):
    today=localminute()[:10]
    first=date.fromisoformat(ym+'-01')
    last=(first+timedelta(days=32)).replace(day=1)-timedelta(days=1)
    names='Ma Di Wo Do Vr Za Zo'.split()
    fixed={w for w, in q('select w from regular where name=?',(user,))}
    checks=''.join(f'<label><input type=checkbox name=w{i} '+('checked' if i in fixed else '')+'>'+day+'</label>' for i,day in enumerate(names))
    out=f"""<style>.av{{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:5px}}.av>div{{padding:8px;border-radius:8px;background:white;font-size:14px;overflow-wrap:anywhere}}.av .yes{{background:#c9f3de}}.av .off{{background:#ffd6d8}}.av .hours{{background:#ffe5a7}}.av button{{font-size:13px;padding:5px}}@media(max-width:780px){{.av{{grid-template-columns:1fr}}.av>div{{grid-column:1!important}}}}</style>
    <section><h2>Mijn beschikbaarheid</h2><nav><a href="?week={first}">Mijn week</a><a href="?mijn={ym}">Mijn maand</a><a href="?team={ym}">Teamrooster</a><a href="?beschikbaar={ym}">Beschikbaarheid</a></nav>
    <p>Vaste dagen gelden elke week. Geef alleen uitzonderingen door. Bestaande diensten blijven staan. Kun je een dienst niet werken? Bied die in Mijn week ter overname aan en neem contact op met de planner.</p>
    <details><summary>Vaste werkdagen · {' '.join(names[i] for i in sorted(fixed)) or 'nog niet opgegeven'}</summary>"""+form('regular',checks,'Vaste dagen opslaan')+'</details>'
    out+=form('availability',f"""<label>Van<input name=start type=date min="{today}" value="{max(str(first),today)}" required></label>
    <label>Tot en met (leeg voor één dag)<input name=until type=date min="{today}"></label>
    <label>Beschikbaarheid<select name=mode required><option value="">Kies…</option><option value=off>Niet beschikbaar</option><option value=yes>Hele dag beschikbaar</option><option value=hours>Gedeeltelijk beschikbaar</option><option value=clear>Terug naar basis</option></select></label>
    <label>Alleen bij gedeeltelijk · vanaf<input name=a type=time step=900></label><label>Tot<input name=b type=time step=900></label>""",'Periode opslaan')
    out+=f'</section><h2>{first:%m-%Y}</h2><nav><a href="?beschikbaar={str(first-timedelta(days=1))[:7]}">← Vorige</a><a href="?beschikbaar={today[:7]}">Vandaag</a><a href="?beschikbaar={str(last+timedelta(days=1))[:7]}">Volgende →</a></nav><div class=av>'
    info={d:v for n,d,v in calendar_avail(first,last) if n==user}
    for i in range(last.day):
        t=first+timedelta(days=i)
        d=str(t)
        v=info.get(d,'Niet opgegeven')
        color={'Niet opgegeven':'','Vaste dag':'yes','Beschikbaar':'yes','Niet beschikbaar':'off'}.get(v,'hours')
        pos=f' style="grid-column:{first.weekday()+1}"' if i==0 else ''
        out+=f'<div class="{color}"{pos}><b>{names[t.weekday()]} {t.day}</b><p>{v}</p>'
        for a,b in q('select a,b from scheduled where name=? and d=?',(user,d)):
            out+=f'<a href="?week={d}">Dienst {a}–{b}</a>'+(' ⚠ Blijft staan' if unavailable(user,d,a,b) else '')
        if d>=today and v not in ('Niet opgegeven','Vaste dag'):
            out+=form('availability',f'<input type=hidden name=start value="{d}"><input type=hidden name=mode value=clear>','Herstellen')
        out+='</div>'
    return out+'</div>'

def eligible(name,d,a,b):
    return not (private_member(name) or unavailable(name,d,a,b) or
                q('select 1 from scheduled where d=? and name=? and a<? and b>?',(d,name,b,a)).fetchone())
def ranking(k,d,a,b):
    rows=q("""select a.id,a.name,count(s.id) as total from applicants a
    join people p on p.name=a.name and p.admin=0
    left join takeovers t on t.name=a.name
    left join scheduled s on s.id=t.shift_id and s.name=t.name and s.d||' '||s.b<=?
    where a.offer=? group by a.id order by total desc,a.id""",(localminute(),k))
    return [(i,n,total,eligible(n,d,a,b)) for i,n,total in rows]
import ssl,smtplib
from email.message import EmailMessage
def mailsettings():
    config=json.loads((root/'options.json').read_text())
    sender,recipient,password=[config.get(k) or '' for k in ('mail_afzender','mail_planner','mail_wachtwoord')]
    if password and all(re.fullmatch(r'[A-Za-z0-9._+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',x) for x in (sender,recipient)):
        return sender,recipient,password
MAIL=mailsettings()
with db:
    q("create table if not exists notices(id integer primary key autoincrement, recipient text, body text, queued integer, due integer, attempts integer default 0)")
    q("create table if not exists mailstatus(id integer primary key, info text)")
def notify_planner(event,user,d,slot=''):
    if not MAIL:return
    day=date.fromisoformat(d)
    if not slot:
        slot=', '.join(a+'–'+b for a,b in q('select a,b from scheduled where name=? and d=? order by a',(user,d)))
        if slot and event=='Verhinderd':event='Verhinderd · dienst staat nog ingepland'
    body=f'{event} · {user} · {day:%d-%m-%Y} {slot}\nhttps://rooster.deverkeerstoren.nl/?week={day}'
    now=int(time.time())
    q('insert into notices(recipient,body,queued,due) values(?,?,?,?)',(MAIL[1],body,now,now+10))
def mailbatch(conn):
    sender,recipient,password=MAIL
    now=int(time.time())
    with conn:
        conn.execute('delete from notices where recipient<>? or queued<?',(recipient,now-86400))
    batch=conn.execute('select id,body,attempts from notices where due<=? order by id limit 40',(now,)).fetchall()
    if not batch:return
    msg=EmailMessage()
    msg['From']=sender
    msg['To']=recipient
    msg['Subject']='De Verkeerstoren · roostermelding'
    msg.set_content('Wijzigingen voor de planner\n\n'+'\n\n'.join(x[1] for x in batch)+'\n\nControleer het actuele rooster voordat je een dienst toewijst.')
    try:
        with smtplib.SMTP_SSL('send.one.com',465,timeout=18,context=ssl.create_default_context()) as server:
            server.login(sender,password)
            server.send_message(msg)
        status='Geaccepteerd door mailserver'
        with conn:conn.executemany('delete from notices where id=?',[(x[0],) for x in batch])
    except (OSError,smtplib.SMTPException,UnicodeError) as err:
        status='Verzending mislukt ('+type(err).__name__+'). Nieuwe poging volgt binnen een uur, maximaal 24 uur.'
        with conn:conn.executemany('update notices set attempts=attempts+1,due=? where id=?',[(now+min(3600,60*2**min(n,6)),i) for i,_,n in batch])
    with conn:conn.execute('insert or replace into mailstatus values(1,?)',(localminute()+' · '+status,))
def mailworker():
    with sqlite3.connect(root/'rooster.db',timeout=10) as conn:
        while True:
            try:mailbatch(conn)
            except Exception as exc:logging.warning('Mailwachtrij %s',type(exc).__name__)
            time.sleep(20)

def offer_action(op,f,user,admin):
    q('BEGIN IMMEDIATE')
    now=localminute()
    if op=='vacancy' and admin:
        d,a,b=f['d'],f['a'],f['b']
        if date.fromisoformat(d).isoformat()!=d or not all(re.fullmatch(r'(?:[01][0-9]|2[0-3]):(?:00|15|30|45)',v) for v in (a,b)) or a>=b or d+' '+a<=now:raise ValueError
        q('insert into offers(d,a,b) values(?,?,?)',(d,a,b))
        return d
    k=int(f['id'])
    if op=='offer':
        s=q('select name,d,a,b from scheduled where id=?',(k,)).fetchone()
        if not s or private_member(s[0]) or (not admin and s[0]!=user) or s[1]+' '+s[2]<=now:raise ValueError
        q('insert into offers(shift_id,owner,d,a,b) values(?,?,?,?,?)',(k,*s))
        if not admin:notify_planner('Dienst aangeboden',user,s[1],s[2]+'–'+s[3])
        return s[1]
    row=q('select shift_id,owner,d,a,b from offers where id=?',(k,)).fetchone()
    if not row:raise ValueError
    sid,owner,d,a,b=row
    if d+' '+a<=now:raise ValueError
    if op=='close_offer' and (admin or user==owner):
        q('delete from offers where id=?',(k,))
    elif op=='apply' and not admin and user!=owner and eligible(user,d,a,b):
        q('insert into applicants(offer,name) values(?,?)',(k,user))
    elif op=='withdraw' and not admin:
        if not q('delete from applicants where offer=? and name=?',(k,user)).rowcount:raise ValueError
    elif op=='assign' and admin:
        valid=[x for x in ranking(k,d,a,b) if x[3]]
        if not valid or valid[0][0]!=int(f['candidate']):raise ValueError
        name=valid[0][1]
        if sid:
            if q('update shifts set name=? where id=? and name=? and d=? and a=? and b=?',(name,sid,owner,d,a,b)).rowcount!=1:raise ValueError
            q('insert into takeovers values(?,?)',(sid,name))
        else:
            q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(name,d,a,b))
        q('delete from offers where id=?',(k,))
    else:raise ValueError
    if not admin:notify_planner({'apply':'Ingeschreven','withdraw':'Inschrijving ingetrokken','close_offer':'Aanbod ingetrokken'}[op],user,d,a+'–'+b)
    return d
with db:
    q('create table if not exists trades(id integer primary key autoincrement, own integer, other integer, agreed integer default 0, unique(own,other))')
    q('create trigger if not exists clean_trade after delete on offers begin delete from trades where own=old.id or other=old.id; end')
# Separate exercise. No shift IDs, offers, notifications or payroll entries.
q('create table if not exists practice(id integer primary key check(id=1), a text,b text, stage integer, rev text)')

def practice_names():
    return [n for n, in q('select name from people where admin=0 order by name') if not private_member(n)]

def practice_action(user,admin,f):
    q('begin immediate')
    pair=q('select a,b,stage,rev from practice').fetchone()
    action=f['step']
    if not pair:
        a,b=f['left'],f['right']
        names=practice_names()
        if not admin or action!='start' or a==b or a not in names or b not in names:raise ValueError
        q('insert into practice values(1,?,?,0,?)',(a,b,secrets.token_hex(12)))
        return
    a,b,stage,rev=pair
    if rev!=f['rev'] or not (admin or user in (a,b)):raise ValueError
    if action=='stop' and admin:
        q('delete from practice')
        return
    if action=='again' and admin:stage=0
    elif action=='offer' and not admin and stage<3:stage|=1 if user==a else 2
    elif action=='propose' and stage==3 and user==a:stage=4
    elif action=='agree' and stage==4 and user==b:stage=5
    elif action=='confirm' and stage==5 and admin:stage=6
    elif action=='cancel' and stage in (4,5):stage=3
    else:raise ValueError
    q('update practice set stage=?,rev=?',(stage,secrets.token_hex(12)))

def practice_panel(user,admin,form):
    pair=q('select a,b,stage,rev from practice').fetchone()
    if not pair:
        if not admin:return ''
        opts=''.join('<option>'+h(n)+'</option>' for n in practice_names())
        fields='<input type=hidden name=step value=start><label>Stelt voor<select name=left>'+opts+'</select></label><label>Gaat akkoord<select name=right>'+opts+'</select></label>'
        return '<section><details><summary>Ruil oefenen</summary><p>Kies twee accounts. Alleen zij en de planner zien de oefening. Er worden geen mails verstuurd.</p>'+form('practice',fields,'Oefenruil starten')+'</details></section>'
    a,b,stage,rev=pair
    if not admin and user not in (a,b):return ''
    def button(step,title):
        return form('practice',f'<input type=hidden name=rev value="{rev}"><input type=hidden name=step value="{step}">',title)
    x,y=h(a),h(b)
    if stage==6:x,y=y,x
    out='<section style="border:2px solid #bc872d"><h2>Oefenruil</h2><p>Fictieve diensten · Geen gevolgen voor je rooster, betaling of e-mail.</p>'
    out+=f'<p>Zaterdag 10.00–13.00 · <b>{x}</b><br>Zondag 13.00–16.00 · <b>{y}</b></p>'
    if stage<3:
        out+='<p>Nog aanbieden door '+', '.join(n for bit,n in ((1,x),(2,y)) if not stage&bit)+'.</p>'
        if not admin and not stage&(1 if user==a else 2):out+=button('offer','Oefendienst aanbieden')
    elif stage==3:out+=button('propose','Ruil voorstellen') if user==a else f'<p>Wacht op voorstel van {x}.</p>'
    elif stage==4:out+=button('agree','Akkoord met ruil') if user==b else f'<p>Wacht op akkoord van {y}.</p>'
    elif stage==5:out+=button('confirm','Oefenruil bevestigen') if admin else '<p>Wacht op planner.</p>'
    else:out+='<b>Oefenruil geslaagd. De oefendiensten zijn verwisseld.</b>'
    if stage in (4,5):out+=button('cancel','Oefenruil annuleren')
    if admin:out+=button('again','Opnieuw oefenen')+button('stop','Oefening verwijderen')
    return out+'<p><a href="?">Vernieuwen</a></p></section>'

def trade_ok(x,y):
    if not x or not y or not x[1] or not y[1] or x[1]==y[1]:return False
    for target,source in ((x,y),(y,x)):
        _,_,d,a,b=target
        k,n=source[:2]
        if d+' '+a<=localminute() or unavailable(n,d,a,b):return False
        if q('select 1 from scheduled where name=? and d=? and a<? and b>? and id<>?',(n,d,b,a,k)).fetchone():return False
    return True
def trade_action(user,admin,op,f):
    q('BEGIN IMMEDIATE')
    k=int(f['id'])
    if op=='propose' and not admin:
        i,j=k,int(f['other'])
        agreed=0
    else:
        row=q('select own,other,agreed from trades where id=?',(k,)).fetchone()
        if not row:raise ValueError
        i,j,agreed=row
    def read(key):return q('select shift_id,owner,d,a,b from offers where id=?',(key,)).fetchone()
    x,y=read(i),read(j)
    if not x or not y:raise ValueError
    if op=='cancel_trade' and (admin or user in (x[1],y[1])):
        q('delete from trades where id=?',(k,))
        if agreed and not admin:notify_planner('Ruil ingetrokken',user,x[2],y[2])
    elif not trade_ok(x,y):raise ValueError
    elif op=='propose' and user==x[1] and not admin:
        if q('select 1 from trades where own=? and other=?',(j,i)).fetchone():raise ValueError
        q('insert into trades(own,other) values(?,?)',(i,j))
    elif op=='agree' and not admin and user==y[1] and not agreed:
        q('update trades set agreed=1 where id=?',(k,))
        notify_planner('Ruilverzoek akkoord',x[1],x[2],x[3]+'–'+x[4]+' met '+y[1]+' '+y[2]+' '+y[3]+'–'+y[4])
    elif op=='finalize' and admin and agreed:
        for t in (i,j):
            if any(r[3] for r in ranking(t,*read(t)[2:])):raise ValueError
        for dest,src in ((x,y),(y,x)):
            if q('update shifts set name=? where id=? and name=? and d=? and a=? and b=?',(src[1],*dest)).rowcount!=1:raise ValueError
    else:raise ValueError
    return x[2]
def trades_panel(user,admin,form):
    offers=dict((r[0],r[1:]) for r in q("select id,shift_id,owner,d,a,b from offers where shift_id is not null and d||' '||a>?",(localminute(),)))
    def label(r):return h(r[1])+' · '+date.fromisoformat(r[2]).strftime('%d-%m')+' '+r[3]+'–'+r[4]
    body=''
    pairs=set()
    for k,i,j,agreed in q('select id,own,other,agreed from trades'):
        x,y=offers.get(i),offers.get(j)
        if not x or not y or (not admin and user not in (x[1],y[1])):continue
        pairs.add((i,j));pairs.add((j,i))
        field=f'<input type=hidden name=id value="{k}">'
        body+='<p>'+label(x)+' ↔ '+label(y)+'</p>'
        if not trade_ok(x,y):body+='Verhindering of overlap'
        elif not agreed and user==y[1]:body+=form('agree',field,'Akkoord met ruil')
        elif not agreed:body+='Wacht op collega'
        elif admin:
            if any(r[3] for t in (i,j) for r in ranking(t,*offers[t][2:])):body+='Bestaande inschrijvingen hebben voorrang.'
            else:body+=form('finalize',field,'Ruil bevestigen')
        else:body+='Wacht op planner'
        body+=form('cancel_trade',field,'Ruil annuleren')
    if not admin:
        for i,x in offers.items():
            if x[1]!=user:continue
            opts=''.join(f'<option value="{j}">'+label(y)+'</option>' for j,y in offers.items() if (i,j) not in pairs and trade_ok(x,y))
            if opts:body+=form('propose',f'<input type=hidden name=id value="{i}"><label>{label(x)} ruilen met<select name=other>{opts}</select></label>','Ruil voorstellen')
    return '<section><h2>Diensten ruilen</h2><p>Bied allebei je dienst ter overname aan. De diensten blijven open tot de planner bevestigt. Bij annuleren van de ruil blijven de aanbiedingen staan.</p>'+body+'</section>' if body else ''

def offer_panel(user,admin,form):
    now=localminute()
    items=list(q("select id,owner,d,a,b from offers where d||' '||a>? order by d,a,id",(now,)))
    out='<section><h2>Open diensten · '+str(len(items))+'</h2><p>De planner bevestigt de toewijzing. Meeste afgelopen overnames eerst, bij gelijke stand telt de volgorde van inschrijven. Tot bevestiging blijft de originele dienst staan.</p>'
    if admin:
        out+='<details><summary>Nieuwe dienst openstellen</summary>'+form('vacancy',f'<label>Dag<input type=date required name=d min="{now[:10]}"></label><label>Van<input type=time name=a step=900 required value=12:00></label><label>Tot<input type=time name=b step=900 required value=15:00></label>','Openstellen')+'</details>'
    for k,owner,d,a,b in items:
        field=f'<input type=hidden name=id value="{k}">'
        out+=f'<article><b>{d[8:]}-{d[5:7]}-{d[:4]} · {a}–{b}</b><div>'
        if owner:out+='Overname'+(' van '+h(owner) if admin else '')
        else:out+='Nieuwe dienst'
        if admin:
            first=True
            candidates=ranking(k,d,a,b)
            if not candidates:out+='<p>Nog geen inschrijvingen</p>'
            for i,n,count,ok in candidates:
                out+='<p>'+h(n)+f' · {count} overgenomen'+('' if ok else ' · verhinderd of overlap')+'</p>'
                if first and ok:
                    out+=form('assign',field+f'<input type=hidden name=candidate value="{i}">','Toewijzen aan '+h(n))
                    first=False
        if admin or owner==user:out+=form('close_offer',field,'Aanbod intrekken')
        elif q('select 1 from applicants where offer=? and name=?',(k,user)).fetchone():
            out+=('<b> · Ingeschreven</b>' if eligible(user,d,a,b) else ' · Inschrijving geblokkeerd door verhindering of overlap')+form('withdraw',field,'Inschrijving intrekken')
        elif eligible(user,d,a,b):out+=form('apply',field,'Inschrijven')
        else:out+=' · Verhinderd of al ingepland'
        out+='</div></article>'
    return out+'</section>'

import base64,hmac
logo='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'
assets={'/apple-touch-icon.png':('image/png',base64.b64decode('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')),
        '/icon-512.png':('image/png',base64.b64decode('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')),
        '/manifest.webmanifest':('application/manifest+json',json.dumps(dict(
            name='De Verkeerstoren · Rooster',short_name='Rooster',start_url='/',scope='/',
            display='standalone',background_color='#f4f6f1',theme_color='#7b8f73',
            icons=[dict(src='/icon-512.png',sizes='512x512',type='image/png')])).encode())}
q('create table if not exists devices(key text primary key,name text,admin integer,until real,proof blob)')
def key_for(token):
    return hashlib.sha256(token.encode()).hexdigest()
def proof(token,pw):
    return hmac.digest(token.encode(),pw+bytes([PASSWORD_ONLY]),'sha256')
def restore(token,now):
    row=q('select d.name,d.admin,d.until,d.proof,p.pw from devices d join people p on p.name=d.name and p.admin=d.admin where d.key=? and d.until>?',(key_for(token),now)).fetchone()
    if row and secrets.compare_digest(row[3],proof(token,row[4])):return row[:3]
    return '',0,0

theme="""<meta name="theme-color" content="#7b8f73">
<style>
body{background:#f4f6f1;color:#26382d}
body header{background:#52684d;border-bottom:4px solid #f4586e}
header .emblem{width:102px;background:white;padding:5px;border-radius:7px}
header.identity{display:flex;align-items:center;gap:16px;padding:14px}
.identity h2{margin:3px 0;font-size:clamp(17px,4vw,25px)}
.identity small{font-size:11px}
body:has(.signin){max-width:400px;padding-top:6vh}
body:has(.signin) .identity{display:none}
section.signin{padding:26px;border-top:6px solid #7b8f73;box-shadow:0 12px 40px #30402a16}
.signin img{display:block;width:75%;margin:0 auto 24px}
.signin h2{text-align:center}
.signin form{display:grid;gap:17px}
.signin input{box-sizing:border-box;min-width:0;font-size:16px}
.signin .keep{display:flex;align-items:center}
.keep input{width:19px;height:19px;accent-color:#52684d}
.signin button{min-height:48px;font-weight:bold}
nav.dock{display:none}
@media screen and (max-width:760px){
body:has(.dock){padding-bottom:calc(84px + env(safe-area-inset-bottom))}
nav.dock{position:fixed;inset:auto 0 0;z-index:90;background:white;display:flex;flex-wrap:nowrap;gap:0;box-shadow:0 -4px 16px #24302116;padding:0 0 env(safe-area-inset-bottom)}
nav.dock a{display:grid;justify-items:center;gap:4px;flex:1;background:white;color:#43573e;border:0;border-top:3px solid transparent;border-radius:0;font:600 11px system-ui;padding:9px 0;text-decoration:none}
nav.dock a[aria-current]{background:#edf2eb;border-color:#f4586e}
.dock svg{width:22px;height:22px}
input,select{font-size:16px}
}
</style>"""
# Uren houden de originele dienst intact, ook bij wijzigen via het maandblad.
with db:
    db.executescript("""
    CREATE TABLE IF NOT EXISTS worked(sid INTEGER PRIMARY KEY,a TEXT,b TEXT,pause INTEGER,status TEXT,rev INTEGER);
    CREATE TABLE IF NOT EXISTS pay_closed(period TEXT PRIMARY KEY,first TEXT,last TEXT,stamp TEXT);
    CREATE TABLE IF NOT EXISTS sealed(ym TEXT PRIMARY KEY,stamp TEXT);
    CREATE TABLE IF NOT EXISTS hours_log(sid INTEGER,actor TEXT,stamp TEXT,action TEXT,a TEXT,b TEXT,pause INTEGER);
    """)
    for event in ('insert','update','delete'):
        rules=[]
        if event!='insert':rules+=['exists(select 1 from worked where sid=old.id)','exists(select 1 from sealed where ym=substr(old.d,1,7))']
        if event!='delete':rules+=['exists(select 1 from sealed where ym=substr(new.d,1,7))']
        q(f"""create trigger if not exists hours_{event} before {event} on shifts
        when {' or '.join(rules)} begin select raise(abort,'Uren vastgelegd'); end""")

        refs={'insert':['new'],'update':['new','old'],'delete':['old']}[event]
        condition=' or '.join(f'exists(select 1 from pay_closed where {ref}.d between first and last)' for ref in refs)
        q(f"""create trigger if not exists payment_{event} before {event} on shifts
        when {condition} begin select raise(abort,'Betaalperiode afgesloten'); end""")

def pay_locked(d):
    return bool(q('select 1 from pay_closed where ? between first and last',(d,)).fetchone())

def elapsed(a,b):
    def minute(t):return int(t[:2])*60+int(t[3:])
    return minute(b)-minute(a)
def duration(t):return f'{t//60}:{t%60:02}'
def hour_rows(ym,user,admin):
    return [r for r in all_hour_rows(ym,user,admin) if r[1] not in HELPERS]
def all_hour_rows(ym,user,admin):
    return list(q("""select s.id,s.name,s.d,s.a,s.b,w.a,w.b,w.pause,coalesce(w.status,'Open'),coalesce(w.rev,0)
    from scheduled s left join worked w on s.id=w.sid where s.d like ? and (? or s.name=?) order by s.d,s.a,s.name""",(ym+'-%',admin,user)))
def hour_totals(rows):
    totals={}
    for _,n,d,a,b,x,y,p,state,_ in rows:
        t=totals.setdefault(n,[0,0,0])
        t[0]+=elapsed(a,b)
        if state in ('Ingediend','Akkoord'):
            t[1]+=elapsed(x,y)-p
            if state=='Akkoord':t[2]+=elapsed(x,y)-p
    return totals
def payroll(rows,ym):
    import io,xlsxwriter
    buf=io.BytesIO()
    with xlsxwriter.Workbook(buf,{'in_memory':True,'strings_to_formulas':False,'strings_to_urls':False}) as book:
        head=book.add_format({'bold':1,'font_color':'white','bg_color':'#52684d'})
        def sheet(title,labels):
            ws=book.add_worksheet(title)
            ws.set_column(0,len(labels)-1,21)
            ws.freeze_panes(1,1)
            ws.write_row(0,0,labels,head)
            return ws
        totals=sheet(ym,['Medewerker','Gepland (uur)','Akkoord (min)','Uitbetalen (uur)'])
        for i,(name,(plan,_,paid)) in enumerate(sorted(hour_totals(rows).items()),1):
            totals.write_row(i,0,[name,plan/60,paid,paid/60])
        details=sheet('Diensten',['Medewerker','Datum','Gepland van','Gepland tot','Begin','Einde','Pauze (min)','Netto (min)','Status'])
        for i,(_,n,d,a,b,x,y,p,state,_) in enumerate(rows,1):
            details.write_row(i,0,[n,d,a,b,x,y,p,elapsed(x,y)-p,state])
    return buf.getvalue()

def pay_month(d):
    return str(d if d.day<=15 else d.replace(day=1)+timedelta(days=32))[:7]

def pay_report(e,start,reply,params,csrf):
    ym=params['betaling'][0]
    if not re.fullmatch(r'20[0-9]{2}-(0[1-9]|1[0-2])',ym):return reply('Ongeldige periode','400 Bad Request')
    end=date.fromisoformat(ym+'-15')
    begin=(end.replace(day=1)-timedelta(days=1)).replace(day=16)
    period=f'{begin:%d-%m-%Y} t/m {end:%d-%m-%Y}'
    today=localminute()[:10]
    def collect():
        return [r for month in (str(begin)[:7],ym) for r in hour_rows(month,'',1) if str(begin)<=r[2]<=str(end)]
    def locked():return q('select 1 from pay_closed where period=?',(ym,)).fetchone()
    def complete(rows):return today>str(end) and rows and all(r[8]=='Akkoord' for r in rows)
    def version(rows):return hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    if e['REQUEST_METHOD']=='POST':
        try:
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<2048 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f=parse_qs(e['wsgi.input'].read(size).decode())
            if f['csrf']!=[csrf] or f['close']!=[ym]:raise ValueError
            with db:
                q('begin immediate')
                rows=collect()
                if locked() or not complete(rows) or f['version']!=[version(rows)]:raise ValueError
                q('insert into pay_closed values(?,?,?,?)',(ym,str(begin),str(end),localminute()))
            return reply('','303 See Other',[('Location','?betaling='+ym)])
        except (ValueError,KeyError,sqlite3.IntegrityError):
            return reply(f'<a href="?betaling={ym}">Niet afgesloten. Controleer de periode opnieuw.</a>','409 Conflict')
    closed=locked()
    rows=collect()
    if 'excel' in params:
        if not closed:return reply('Sluit eerst de betaalperiode af.','403 Forbidden')
        data=payroll(rows,period.replace('t/m','tm'))
        start('200 OK',[('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'),('Cache-Control','no-store'),('Content-Disposition',f'attachment; filename="Betaling-{begin}-tm-{end}.xlsx"')])
        return [data]
    out=f"""<section><h2>Betaling · {end:%m-%Y}</h2><b>{period}</b>
    <nav><a href="?betaling={begin:%Y-%m}">← Vorige</a><a href="?betaling={pay_month(date.fromisoformat(today))}">Lopende periode</a><a href="?betaling={end+timedelta(days=31):%Y-%m}">Volgende →</a><a href="?uren={ym}">Kalendermaand</a></nav>"""
    if not rows:return reply(out+'<p>Geen diensten in deze periode.</p></section>')
    missing=[r for r in rows if r[8]!='Akkoord']
    totals=hour_totals(rows)
    out+=f'<p><b>{duration(sum(t[2] for t in totals.values()))} uur akkoord</b> · {len(missing)} van {len(rows)} diensten nog te controleren. Uren:minuten, na aftrek van onbetaalde pauzes.</p>'
    for n,(plan,submitted,paid) in sorted(totals.items()):
        count=sum(r[1]==n for r in missing)
        out+=f'<main><b>{h(n)} · {duration(paid)} akkoord</b> · gepland {duration(plan)} · bevestigd {duration(submitted)} · {count} open</main>'
    if closed:
        out+=f'<p>Betaalperiode afgesloten</p><a href="?betaling={ym}&excel=1">Excel voor salarisadministratie ↓</a>'
    elif complete(rows):
        out+=f"""<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=version value="{version(rows)}"><label><input required type=checkbox name=close value="{ym}">Ik heb beide delen van de periode gecontroleerd. Diensten en uren van {period} worden definitief vergrendeld.</label><button>Betaalperiode afsluiten</button></form>"""
    else:
        out+=f'<p>Afsluiten en exporteren kan vanaf {end+timedelta(days=1):%d-%m-%Y} zodra alle diensten akkoord zijn.</p>'
    for r in missing:
        key,n,d,a,b=r[:5]
        out+=f'<main><a href="?uren={d[:7]}#dienst{key}">{d[8:]}-{d[5:7]} · {h(n)} · {a}–{b}</a> {r[8]}</main>'
    return reply(out+'</section>')

def hours_page(e,start,reply,user,admin,csrf,params):
    ym=params['uren'][0]
    if not re.fullmatch(r'20[0-9]{2}-(0[1-9]|1[0-2])',ym):return reply('Ongeldige maand','400 Bad Request')
    first=date.fromisoformat(ym+'-01')
    now=localminute()
    def closed():return bool(q('select 1 from sealed where ym=?',(ym,)).fetchone())
    def ready(rows):return ym<now[:7] and rows and all(r[8]=='Akkoord' for r in rows)
    if e['REQUEST_METHOD']=='POST':
        try:
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<4096 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f={k:v[0] for k,v in parse_qs(e['wsgi.input'].read(size).decode()).items()}
            if f['csrf']!=csrf:return reply('Herlaad de pagina','403 Forbidden')
            with db:
                q('begin immediate')
                if closed():raise ValueError
                rows=hour_rows(ym,user,admin)
                action=f['action']
                if action=='sluit' and admin and ready(rows) and f.get('zeker')=='ja':
                    q('insert into sealed values(?,?)',(ym,now))
                else:
                    key=int(f['id'])
                    _,n,d,a,b,x,y,p,state,rev=next(r for r in rows if r[0]==key)
                    if pay_locked(d) or rev!=int(f['rev']) or d+' '+b>now:raise ValueError
                    if action=='bevestig' and not admin and state!='Akkoord':
                        if f['plan']!=d+a+b:raise ValueError
                        x,y,p=f['a'],f['b'],int(f['pause'])
                        if not all(re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',t) for t in (x,y)):raise ValueError
                        if d+' '+y>now or not (0<=p<elapsed(x,y) or (x==y and p==0)):raise ValueError
                        if x!=y and q("""select 1 from worked w join scheduled s on s.id=w.sid where s.name=? and s.d=? and w.sid<>? and w.a<>w.b and w.a<? and w.b>? and w.status!='Teruggestuurd'""",(n,d,key,y,x)).fetchone():
                            return reply('<p>Deze tijden overlappen een andere registratie.</p><a href="?uren='+ym+'">Terug</a>','409 Conflict')
                        state='Ingediend'
                    elif admin and action=='akkoord' and state=='Ingediend':state='Akkoord'
                    elif admin and action=='terug' and state in ('Ingediend','Akkoord'):state='Teruggestuurd'
                    else:raise ValueError
                    q('insert or replace into worked values(?,?,?,?,?,?)',(key,x,y,p,state,rev+1))
                    q('insert into hours_log values(?,?,?,?,?,?,?)',(key,user,now,state,x,y,p))
            return reply('','303 See Other',[('Location','?uren='+ym+'&ok=1'+('#dienst'+str(key) if action!='sluit' else ''))])
        except (ValueError,KeyError,StopIteration,sqlite3.IntegrityError):
            return reply(f'<p>Niet opgeslagen. Controleer tijden, pauze en de actuele status.</p><a href="?uren={ym}">Terug naar uren</a>','409 Conflict')
    locked=closed()
    rows=hour_rows(ym,user,admin)
    if 'excel' in params:
        if not admin or not locked:return reply('Alleen voor de planner na afsluiting','403 Forbidden')
        data=payroll(rows,ym)
        start('200 OK',[('Content-Type','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'),('Cache-Control','no-store'),('Content-Disposition',f'attachment; filename="Uren-{ym}.xlsx"')])
        return [data]
    def form(action,text,body=''):
        return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=action value="{action}">{body}<button>{text}</button></form>'
    title='Uren controleren' if admin else 'Mijn uren'
    out=f"""<section><h2>{title} · {first:%m-%Y}</h2><nav><a href="?uren={first-timedelta(days=1):%Y-%m}">← Vorige</a><a href="?uren={now[:7]}">Deze maand</a><a href="?uren={first+timedelta(days=32):%Y-%m}">Volgende →</a><a href="?week={now[:10]}">Rooster</a></nav>"""
    if admin:out+=f'<nav><a href="?betaling={ym}">Betaling {first:%m-%Y} · 16 t/m 15</a><a href="?betaling={first+timedelta(days=32):%Y-%m}">Betaling {first+timedelta(days=32):%m-%Y} · 16 t/m 15</a></nav>'
    if 'ok' in params:out+='<p>Opgeslagen</p>'
    if not rows:return reply(out+'<p>Geen diensten in deze maand.</p></section>')
    out+='<p>Uren en minuten · bevestigd en akkoord zijn exclusief onbetaalde pauzes. Akkoord telt mee voor uitbetaling.</p>'
    for n,(plan,submitted,paid) in sorted(hour_totals(rows).items()):
        out+=f'<main><b>{h(n)}</b> · gepland {duration(plan)} · bevestigd {duration(submitted)} · akkoord {duration(paid)}</main>'
    if locked:
        out+='<p>Maand afgesloten</p>'
        if admin:out+=f'<nav><a href="?uren={ym}&excel=1">Excel kalendermaand ↓</a></nav>'
    elif admin:
        if ready(rows):
            out+=form('sluit','Maand afsluiten','<label><input required type=checkbox name=zeker value=ja>Alle uren gecontroleerd. De diensten en uren worden definitief vergrendeld.</label>')
        else:out+='<p>Afsluiten en Excel-export zijn beschikbaar na de maand zodra alle diensten akkoord zijn.</p>'
    else:out+='<p>Bevestig na de dienst je werkelijke tijden. Vul alleen onbetaalde pauzeminuten in. Geen uren gewerkt? Vul dezelfde begin- en eindtijd in en 0 minuten pauze.</p>'
    out+='</section>'
    for key,n,d,a,b,x,y,p,state,rev in rows:
        fields=f'<input type=hidden name=id value={key}><input type=hidden name=rev value={rev}>'
        out+=f'<section id="dienst{key}"><b>{d[8:]}-{d[5:7]} · {h(n)}</b> · {state}<br>Gepland {a}–{b}'
        if x:out+=f'<p>Opgegeven {x}–{y} · pauze {p} min · netto <b>{duration(elapsed(x,y)-p)}</b></p>'
        if pay_locked(d):out+='<p>Betaalperiode afgesloten</p>'
        elif not locked and d+' '+b<=now:
            if not admin and state!='Akkoord':
                out+=form('bevestig','Uren bevestigen' if not x else 'Opnieuw indienen',fields+f"""<input type=hidden name=plan value="{d+a+b}"><label>Begin<input required type=time name=a value="{x or a}"></label><label>Einde<input required type=time name=b value="{y or b}"></label><label>Pauze (min)<input required type=number min=0 max=1439 name=pause value="{p or 0}"></label>""")
            if admin and state=='Ingediend':out+=form('akkoord','Goedkeuren',fields)
            if admin and state in ('Ingediend','Akkoord'):out+='<details><summary>Correctie nodig?</summary>'+form('terug','Terug naar medewerker',fields)+'</details>'
        elif not locked:out+='<p>Beschikbaar na de geplande eindtijd.</p>'
        out+='</section>'
    return reply(out)


def dock(e):
    today=localminute()[:10]
    args=parse_qs(e['QUERY_STRING'])
    active=next((k for k in ('uren','blad','bezetting','team','mijn','beschikbaar') if k in args),'week')
    ym=args.get(active,[today])[0][:7]
    if not re.fullmatch(r'20[0-9]{2}-(0[1-9]|1[0-2])',ym):ym=today[:7]
    planner=e['planner']
    links=[('week','Vandaag','M3 5H21V21H3ZM3 10H21M8 3V7M16 3V7M10 15H14'),
           ('blad' if planner else 'mijn','Maand','M3 4H21V20H3ZM3 9H21M3 14H21M9 9V20M15 9V20')]
    if planner:links.append(('bezetting','Analyse jan','M4 20V12M12 20V4M20 20V8'))
    else:links.extend([('team','Team','M3 20V17Q3 13 9 13T15 17V20M6 7a3 3 0 1 0 6 0a3 3 0 1 0 -6 0M16 5Q21 8 16 11M17 14Q21 14 21 20'),('beschikbaar','Beschikbaar','M3 12L9 18L21 5')])
    s='<nav class="dock" aria-label="Roostermenu">'
    links.append(('uren','Uren','M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0 -20M12 6V12L16 15'))
    for key,label,path in links:
        value={'week':today,'bezetting':'1'}.get(key,ym)
        mark=' aria-current="page"' if key==active else ''
        s+=f'<a href="?{key}={value}"{mark}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="{path}"/></svg>{label}</a>'
    return s+'</nav>'

def app(e,start):
    info=[]
    result=serve(e,lambda status,headers:info.extend([status,headers]))
    status,headers=info
    if status=='200 OK' and dict(headers)['Content-Type'].startswith('text/html'):
        headers=[(k,v+"; img-src 'self' data:; manifest-src 'self'" if k=='Content-Security-Policy' else v) for k,v in headers]
        meta=theme
        if e.get('rooster.external'):
            meta+='<link rel="apple-touch-icon" href="/apple-touch-icon.png"><link rel="manifest" href="/manifest.webmanifest"><meta name="apple-mobile-web-app-title" content="Rooster"><meta name="apple-mobile-web-app-capable" content="yes">'
        img='<img class="emblem" alt="De Verkeerstoren Ypenburg" src="data:image/png;base64,'+logo+'">'
        html=b''.join(result).decode().replace('</style>','</style>'+meta,1)
        if 'class="signin"' in html:html=html.replace('<!--badge-->','',1).replace('<!--badge-->',img,1)
        else:html=html.replace('<header>', '<header>'+img,1).replace('<!--badge-->',img,1)
        if 'planner' in e:
            menu=dock(e)
            if '</body>' in html:html=html.replace('</body>',menu+'</body>',1)
            elif '</html>' in html:html=html.replace('</html>',menu+'</html>',1)
            else:html+=menu
        result=[html.encode()]
    start(status,headers)
    return result

def serve(e,start):
    external=e.get('rooster.external',False)
    cookie='__Host-rooster' if external else 'toren'
    def reply(body='',status='200 OK',extra=None):
        start(status,[('Content-Type','text/html; charset=utf-8'),('Cache-Control','no-store'),('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'self'; base-uri 'none'")]+(extra or []))
        return [(style+body).encode()]
    host=e.get('HTTP_HOST','')
    if not external and e.get('REMOTE_ADDR')!='172.30.32.2':return reply('Ongeldig adres','403 Forbidden')
    if not external and e.get('PATH_INFO')=='/import-lonen':return import_wages(e,start)
    c=SimpleCookie(e.get('HTTP_COOKIE',''))
    sid=c[cookie].value if cookie in c else ''
    user,admin,end=sessions.get(sid,('',0,0))
    now=time.time()
    if external and sid and not user:user,admin,end=restore(sid,now)
    if now>end:user,admin='',0
    if external:
        for k in list(sessions):
            if sessions[k][2]<now:sessions.pop(k,None)
    if user:e["planner"]=bool(admin)
    csrf=hashlib.sha256((globals()['csrf']+sid).encode()).hexdigest() if external and user else globals()['csrf']
    params=parse_qs(e['QUERY_STRING'])
    if user and not admin and private_member(user):
        e.pop('planner',None)
        if e['REQUEST_METHOD'] in ('GET','HEAD'):return reply(personal_help(user,params,csrf))
        params={}
        e['QUERY_STRING']=''
    if 'boekingen' in params:
        if not admin or user!='planner':return reply('Alleen planner','403 Forbidden')
        return booking_page(e,reply,params,csrf)
    if 'tarieven' in params:return rate_page(e,reply,user,admin,csrf,params)
    if 'betaling' in params:
        if not admin or user!='planner':return reply('Alleen planner','403 Forbidden')
        return pay_report(e,start,reply,params,csrf)
    if 'uren' in params and user:return hours_page(e,start,reply,user,admin,csrf,params)
    if 'beschikbaar' in params and user and not admin:
        ym=params['beschikbaar'][0]
        if not re.fullmatch(r'20[0-9]{2}-(?:0[1-9]|1[0-2])',ym):return reply('Ongeldige maand','400 Bad Request')
        if e['REQUEST_METHOD']=='GET':
            def avform(op,fields,button):
                return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=op value="{op}">{fields}<button>{button}</button></form>'
            return reply(('<p>Beschikbaarheid opgeslagen.</p>' if 'ok' in params else '')+avail_page(user,ym,avform))
    if 'team' in params or 'mijn' in params:
        if not user:return reply('<a href="?">Log eerst in</a>','403 Forbidden')
        if e['REQUEST_METHOD'] not in ('GET','HEAD'):return reply('Alleen lezen','405 Method Not Allowed')
        team='team' in params
        ym=params['team' if team else 'mijn'][0]
        if not re.fullmatch(r'20[0-9]{2}-(?:0[1-9]|1[0-2])',ym):return reply('Ongeldige maand','400 Bad Request')
        first=date.fromisoformat(ym+'-01')
        last=(first+timedelta(days=32)).replace(day=1)-timedelta(days=1)
        if 'ics' in params:
            if team:return reply('Alleen eigen agenda beschikbaar','403 Forbidden')
            return month(e,start,{'blad':[ym],'ics':['1']},csrf,personal=user)
        return reply(team_month(user,first,last,team))
    if 'blad' in params:
        if not (user=='planner' and admin):return reply('Log in als planner','403 Forbidden')
        return month(e,start,params,csrf)
    if 'bezetting' in parse_qs(e['QUERY_STRING']):
        def send(body,status='200 OK',mime='text/plain'):
            start(status,[('Content-Type',mime+'; charset=utf-8'),('Cache-Control','no-store'),('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'")])
            return [body.encode()]
        if not (user=='planner' and admin):return send('Log eerst in als planner.','403 Forbidden')
        if e['REQUEST_METHOD']=='POST':
            try:
                size=int(e.get('CONTENT_LENGTH') or 0)
                if not 0<size<=10000:raise ValueError
                p=parse_qs(e['wsgi.input'].read(size).decode(),keep_blank_values=True)
                if p['csrf']!=[csrf] or p['op']!=['notitie']:raise ValueError
                k,v=p['k'][0],p['v'][0]
                if not re.fullmatch(r'(?:[2-9]|[12][0-9]|3[01])-1[0-6]',k) or len(v)>600:raise ValueError
                with db:q('insert or replace into jan27_notes values(?,?)',(k,v))
                return send('OK')
            except (ValueError,KeyError):return send('Ongeldig','400 Bad Request')
        absent={}
        for name,d in q("select name,d from away where d like '2027-01-%'"):
            if not private_member(name):absent.setdefault(d,[]).append(name)
        reasons=[[int(d[-2:]),int(units(a)),int(units(b)),n,v] for d,a,b,n,v in q("select s.d,s.a,s.b,s.name,x.reason from scheduled s join visible_reasons x on x.sid=s.id where s.d like '2027-01-%' order by s.a")]
        jan_rates=month_prices(date(2027,1,1),date(2027,1,31),{n for n, in q('select name from roster_names union select name from scheduled union select name from jan_wages') if not private_member(n)})
        payload=json.dumps({'combined':advice('2027-01'),'daily':jan_rates,'reasons':reasons,'windows':{str(int(d[-2:]))+'-'+n:[int(units(a)),int(units(b))] for n,d,a,b in q("select name,d,a,b from availability where a<>'' and d like '2027-01-%'") if not private_member(n)},'original':{k:v[0] for k,v in SEED.items()},'absent':absent,'override':dict(q("select d,cents from budget_sales where d like '2027-01-%'")),'loadPct':(q("select surcharge from budget_settings where ym='2027-01'").fetchone() or (30,))[0],'school':calendar_labels(date(2027,1,1),date(2027,1,31)),'wages':{n:v for n,v in jan_rates['2027-01-01'].items() if n not in HELPERS},'history':HIST,'stats':comparison(),'events':EVENTS,'notes':dict(q('select k,v from jan27_notes'))}).replace('<',r'\u003c')
        return send(JAN.replace('__CSRF__',csrf).replace('__STATE__',payload).replace('__LIVE__',live(),1),mime='text/html')
    msg=''
    def redirect(token=None,age=None):
        headers=[('Location',('/' if external else '')+'?week='+str(m))]
        if token is not None:headers.append(('Set-Cookie',cookie+'='+token+'; HttpOnly; SameSite=Strict'+('; Secure; Path=/'+('' if age is None else '; Max-Age='+str(age)) if external else '')))
        return reply('','303 See Other',headers)
    try:
        m=date.fromisoformat(parse_qs(e['QUERY_STRING']).get('week',[str(date.fromisoformat(localminute()[:10]))])[0])
        if not 2000<=m.year<=2100:raise ValueError
    except ValueError:m=date.fromisoformat(localminute()[:10])

    m-=timedelta(days=m.weekday())
    if e['REQUEST_METHOD']=='POST':
        if e.get('HTTP_SEC_FETCH_SITE')=='cross-site':return reply('Herkomst geweigerd','403 Forbidden')
        try:
            f={k:v[0] for k,v in parse_qs(e['wsgi.input'].read(min(8192,max(0,int(e.get('CONTENT_LENGTH') or 0)))).decode()).items()}
            if f.get('csrf')!=csrf:return reply('Herlaad het rooster','403 Forbidden')
            op=f['op']
            if private_member(user) and op!='exit':return reply('Alleen lezen','403 Forbidden')
            n=f.get('n','').strip()
            if op=='reset_password' and not user:
                msg=reset_password(n,f,now)
                if not msg:return reply('<section><h2>Wachtwoord gewijzigd</h2><p>Je bent op alle apparaten uitgelogd.</p><a href="?">Opnieuw inloggen</a></section>')
                params['herstel']=['1']
            elif op=='login':
                failures[:]=[t for t in failures if now-t<60]
                if len(failures)>=8:return reply('Wacht een minuut en probeer opnieuw.','429 Too Many Requests')
                row=q('select salt,pw,admin from people where name=?',(n,)).fetchone()
                valid=secrets.compare_digest(row[1] if row else bytes(32),digest(f['p'],row[0] if row else bytes(16)))
                if valid and row and not row[2]:row=activate(n,f,now,row)
                if row and valid and (not external or not row[2] or PASSWORD_ONLY or check_code(f.get('otp',''),now)):
                    token=secrets.token_urlsafe(32)
                    age=None
                    if external:
                        with db:
                            q('delete from devices where until<=? or key=?',(now,key_for(sid)))
                            if f.get('remember')=='on':
                                age=(7 if row[2] else 90)*86400
                                q('insert into devices values(?,?,?,?,?)',(key_for(token),n,row[2],now+age,proof(token,row[1])))
                    if not age:sessions[token]=(n,row[2],now+(3600 if external and row[2] else 28800))
                    return redirect(token,age)
                failures.append(now)
                msg='Controleer naam en wachtwoord. Nieuw account? Vul ook de activatiecode en tweemaal hetzelfde nieuwe wachtwoord in.' if PASSWORD_ONLY or not external else 'Controleer je inloggegevens en eventuele verificatiecode.'
            elif user:
                with db:
                    if not external and admin and user=='planner' and op in ('enroll','confirm','disable'):
                        if op=='enroll' and not enabled():
                            pending[sid]=(pyotp.random_base32(),now+600)
                        elif op=='confirm' and not enabled():
                            secret,until=pending.get(sid,('',0))
                            if until<now or not pyotp.TOTP(secret).verify(f.get('otp','')):
                                msg='Code ongeldig of verlopen. Controleer de code of start opnieuw.'
                            else:
                                q('insert into second_factor values(1,?,?)',(secret,int(now//30)))
                                pending.clear()
                        elif op=='disable':
                            q('delete from second_factor')
                            q('delete from devices')
                            pending.clear()
                        else:raise ValueError
                    elif op=='practice':practice_action(user,admin,f)
                    elif op in ('propose','agree','cancel_trade','finalize'):
                        target=date.fromisoformat(trade_action(user,admin,op,f))
                        m=target-timedelta(days=target.weekday())
                    elif op in ('vacancy','offer','close_offer','apply','withdraw','assign'):
                        target=date.fromisoformat(offer_action(op,f,user,admin))
                        m=target-timedelta(days=target.weekday())
                    elif op=='mail_test' and admin and not external and MAIL:
                        notify_planner('Testbericht','planner',localminute()[:10],'E-mail ingesteld')
                    elif op=='exit':
                        sessions.pop(sid,None)
                        if external:q('delete from devices where key=?',(key_for(sid),))
                        return redirect('',0)
                    elif op=='issue_reset' and admin and user=='planner':
                        code=issue_reset(n,now)
                        return reply(f'<section><h2>Herstelcode voor {h(n)}</h2><p><strong style="font: bold 1.2rem monospace">{code}</strong></p><p>Controleer de identiteit en geef deze code persoonlijk door via een bekend contactadres of telefoonnummer. Geldig voor één keer, 15 minuten en maximaal vijf pogingen. Een nieuwe code vervangt de vorige.</p><a href="?">Terug naar de planner</a></section>')
                    elif op=='renew_code' and admin and user=='planner':
                        q('update activation set code=?,expires=? where name=?',(secrets.token_hex(5),int(now)+14*86400,n))
                    elif op=='add' and admin:add(n,f['p'])
                    elif op=='delete' and admin:q('delete from shifts where id=? and id in (select id from scheduled)',(int(f['id']),))
                    elif op in ('availability','regular') and not admin and 'beschikbaar' in params:
                        set_avail(user,f)
                        dest=f.get('start',ym)[:7]
                        if not re.fullmatch(r'20[0-9]{2}-(?:0[1-9]|1[0-2])',dest):raise ValueError
                        return reply('','303 See Other',[('Location',('/' if external else '')+'?beschikbaar='+dest+'&ok=1')])
                    elif op in ('plan','edit'):
                        d=date.fromisoformat(f['d'])
                        if not 2000<=d.year<=2100:raise ValueError
                        m=d-timedelta(days=d.weekday())
                        if admin:
                            a,b=f['a'],f['b']
                            key=int(f['id']) if op=='edit' else -1
                            if key!=-1 and not q('select 1 from scheduled where id=?',(key,)).fetchone():raise ValueError
                            for t in (a,b):
                                if time.strftime('%H:%M',time.strptime(t,'%H:%M'))!=t:raise ValueError
                            if private_member(n) or a>=b or any(int(t[3:])%15 for t in (a,b)) or not q('select 1 from people where name=? union select 1 from roster_names where name=?',(n,n)).fetchone():raise ValueError
                            if q('select 1 from scheduled where name=? and d=? and a<? and b>? and id<>?',(n,str(d),b,a,key)).fetchone() or unavailable(n,str(d),a,b):
                                msg='Deze medewerker is verhinderd of heeft al een overlappende dienst.'
                            elif key!=-1:q("update shifts set name=?,d=?,a=?,b=?,role='Lunchroom' where id=?",(n,str(d),a,b,key))
                            else:q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(n,str(d),a,b))
                        else:raise ValueError
                    else:raise ValueError
                if not msg:return redirect()
        except (ValueError,KeyError,sqlite3.IntegrityError):msg='Controleer je invoer. Bij een gewijzigde dienst of inschrijving kun je de actuele lijst hieronder bekijken.'
    out='<p>'+msg+'</p>' if msg else ''
    def form(op,fields,button):
        return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=op value="{op}">{fields}<button>{button}</button></form>'
    creds='<label>Naam<input required maxlength=40 name=n></label><label>Wachtwoord · minimaal 12 tekens<input type=password required minlength=12 name=p></label>'
    otp='<label>Authenticatorcode (alleen planner)<input name=otp inputmode=numeric autocomplete=one-time-code pattern="[0-9]{6}"></label>'
    if not user and external and not PASSWORD_ONLY:creds+=otp
    if not user and external:
        creds=creds.replace('name=n','name=n autocomplete=username').replace('name=p','name=p autocomplete=current-password')
        creds+='<label class="keep"><input type=checkbox name=remember>Ingelogd blijven op dit apparaat</label><span>Alleen op je eigen toestel · 90 dagen voor medewerkers, 7 dagen voor de planner.</span>'
    if not user:
        creds+='<details><summary>Eerste keer aanmelden</summary><p>Vul hierboven je voornaam en startwachtwoord in. Kies hieronder een ander wachtwoord van minimaal 12 tekens.</p><label>Persoonlijke activatiecode<input name=code autocomplete=one-time-code autocapitalize=none></label><label>Nieuw wachtwoord<input type=password name=new autocomplete=new-password></label><label>Herhaal wachtwoord<input type=password name=again autocomplete=new-password></label></details>'
    if not user and 'herstel' in params:
        fields='<label>Voornaam<input name=n required maxlength=40 autocomplete=username></label><label>Herstelcode<input name=reset required autocomplete=one-time-code autocapitalize=none spellcheck=false></label><label>Nieuw wachtwoord · minimaal 12 tekens<input type=password name=new required minlength=12 maxlength=256 autocomplete=new-password></label><label>Herhaal nieuw wachtwoord<input type=password name=again required minlength=12 maxlength=256 autocomplete=new-password></label>'
        return reply('<section class="signin"><!--badge--><h2>Wachtwoord vergeten?</h2><p>Vraag de planner persoonlijk om een herstelcode. Je hebt 15 minuten en vijf pogingen. Na het wijzigen log je op al je apparaten opnieuw in.</p>'+out+form('reset_password',fields,'Wachtwoord wijzigen')+'<p><a href="?">Terug naar inloggen</a></p></section>')
    if not user:return reply(out+'<section class="signin"><!--badge--><h2>Inloggen</h2>'+form('login',creds,'Inloggen')+'<p><a href="?herstel=1">Wachtwoord vergeten?</a></p></section>')
    out+=f'<section>{h(user)} · '+('Planner' if admin else 'Mijn diensten')+form('exit','','Uitloggen')+'</section>'
    out+=f'<nav><a href="?uren={localminute()[:7]}">Urenregistratie</a></nav>'
    out+=practice_panel(user,admin,form)
    if admin and user=='planner':out+=tickets(form)
    if admin and not external:
        if MAIL:
            status=(q('select info from mailstatus where id=1').fetchone() or ('Geen verzending geregistreerd',))[0]
            count=q('select count(*) from notices').fetchone()[0]
            out+='<section><b>E-mailmeldingen planner</b><p>'+h(status)+f' · {count} in wachtrij</p>'+form('mail_test','','Testmail versturen')+'</section>'
        else:out+='<section>E-mailmeldingen uit · stel mail_afzender, mail_planner en mail_wachtwoord in bij de appconfiguratie.</section>'
    if not admin:
        ym=str(m+timedelta(days=3))[:7]
        out+=f'<section><nav><a href="#week">Mijn week</a><a href="?mijn={ym}">Mijn maand</a><a href="?team={ym}">Teamrooster</a><a href="?beschikbaar={ym}">Beschikbaarheid</a></nav></section>'
    if admin:out+=f'<nav><a href="?betaling={pay_month(date.fromisoformat(localminute()[:10]))}">Betaling · 16 t/m 15</a></nav>'
    out+=trades_panel(user,admin,form)+offer_panel(user,admin,form)
    if admin and user=='planner' and not external:
        if enabled():
            panel=('<b>Internettoegang ingeschakeld · planner alleen met wachtwoord</b>' if PASSWORD_ONLY else '<b>Internettoegang ingeschakeld · planner met authenticator</b>')+form('disable','','Internettoegang uitschakelen')
        else:
            panel='<b>Internettoegang uit</b>'+form('enroll','','Authenticator koppelen')
            secret,until=pending.get(sid,('',0))
            if until>now:
                panel+='<p>Voeg in je authenticator een tijdgebonden sleutel toe voor Rooster planner. Houd deze sleutel privé. Deel geen screenshot. Geldig voor koppeling gedurende 10 minuten.</p><code>'+secret+'</code>'+form('confirm',otp,'Code bevestigen en HTTPS starten')
        out+='<section>'+panel+'</section>'
    if admin:
        out+='<section><h2>Lunchroom · januari 2027</h2><nav><a href="?blad=2027-01">Maandblad · diensten wijzigen</a><a href="?bezetting=1">Maandoverzicht · bezetting en afwijkingen</a>'
        for first,last in [(2,3),(5,10),(12,17),(19,24),(26,31)]:
            out+=f'<a href="?week=2027-01-{first:02}">{first}–{last} jan</a>'
        out+='</nav><p>Voorlopige diensten · opties tellen niet mee. Wijzigingen worden direct bewaard. De uurbezetting volgt bij opnieuw openen.</p></section>'
        if not SEED:out+='<p>Geen roosterbestand geladen.</p>'
        elif not q("select 1 from imports where source='jan27'").fetchone():out+='<p>Januari niet geïmporteerd wegens bestaande diensten of een gelijknamig account. Controleer de planning.</p>' 
    out+=f'<h2 id="week">Week {m.isocalendar()[1]} · {m:%d-%m-%Y}</h2><nav><a href="?week={m-timedelta(days=7)}">← Vorige</a><a href="?week={date.fromisoformat(localminute()[:10])}">Vandaag</a><a href="?week={m+timedelta(days=7)}">Volgende →</a></nav>'
    if admin:
        opts=''.join('<option>'+h(n)+'</option>' for n, in q('select name from people union select name from roster_names order by name') if not private_member(n))
        out+='<section><details><summary>Account aanmaken · dezelfde naam koppelt bestaande diensten</summary>'+form('add',creds,'Account maken')+'</details></section>'
        out+='<section>'+form('plan',f'<label>Medewerker<select name=n>{opts}</select></label><label>Datum<input required type=date name=d value="{m}"></label><label>Van<input required type=time step=900 name=a value=10:00></label><label>Tot<input required type=time step=900 name=b value=17:00></label><label>Functie<select name=role><option>Lunchroom</select></label>','Inplannen')+'</section>'
    if admin:out+='<details><summary>Adviesnorm per uur</summary>Omzet van hetzelfde uur en dezelfde weekdag in dezelfde maand. Vorig jaar telt voor de helft mee. Budget 35%, minimaal twee tijdens lunch en weekend, in de vakantie 11–16 uur en bij groepsontvangst. Pas groepen aan in de dagplanning.</details>'
    total=0
    weeknorms={k:v for month in {str(m)[:7],str(m+timedelta(days=6))[:7]} for k,v in historical_norms(month).items()} if admin else {}
    for i,day in enumerate('Ma Di Wo Do Vr Za Zo'.split()):
        d=str(m+timedelta(days=i))
        out+=f'<article><b>{day} {d[8:]}-{d[5:7]}</b><div>'
        away=[n for n, in q('select name from away where d=?',(d,)) if not private_member(n) and (admin or n==user)]
        if admin:
            items=[r for r in bookings(d[:7]) if r['d']==d]
            for r in items:out+='<p>'+h(r['a']+'–'+r['b']+' '+r['kind']+' · '+r['guests'])+'</p>'
            if not items and d.startswith('2027-01-') and str(int(d[-2:])) in EVENTS:out+='<p>'+h(EVENTS[str(int(d[-2:]))])+'</p>'
        if away:out+='<p>Verhinderd · '+h(', '.join(away))+'</p>'
        rows=[r for r in q('select id,name,a,b,role from scheduled where d=? order by a',(d,)) if admin or r[1]==user]
        if admin and rows and d in weeknorms:
            out+='<main><b>Advies</b> · '+' · '.join(f'{10+i}u <b>{v}</b>' for i,v in enumerate(weeknorms[d]))+'</main>'
        if not rows:out+='<main>Geen diensten</main>' if admin else '<main>Vrij</main>'
        for key,n,a,b,role in rows:
            total+=int(b[:2])*60+int(b[3:])-int(a[:2])*60-int(a[3:])
            out+=f'<main>{a} – {b} &nbsp; <b>{h(n)}</b> · {h(role)} '+('⚠ Verhinderd ' if unavailable(n,d,a,b) else '')
            if n not in HELPERS and d+' '+b<=localminute():
                out+=f'<a href="?uren={d[:7]}#dienst{key}">Uren</a>'
            if not private_member(n) and d+' '+a>localminute() and not q('select 1 from offers where shift_id=?',(key,)).fetchone():
                out+=form('offer',f'<input type=hidden name=id value="{key}">','Ter overname aanbieden' if admin else 'Aanbieden voor overname of ruil')
            if admin:
                choices=opts.replace('<option>'+h(n)+'</option>','<option selected>'+h(n)+'</option>')
                out+='<details><summary>Dienst wijzigen of overdragen</summary>'+form('edit',f'<input type=hidden name=id value={key}><label>Naam<select name=n>{choices}</select></label><label>Dag<input name=d type=date value="{d}" required></label><label>Van<input type=time step=900 name=a value="{a}" required></label><label>Tot<input type=time step=900 name=b value="{b}" required></label>','Opslaan')+'</details>'
            if admin:out+=f'<details><summary>Verwijderen</summary>'+form('delete',f'<input type=hidden name=id value={key}>','Dienst verwijderen')+'</details>'
            out+='</main>'
        out+='</div></article>'
    return reply(out+f'<b>Ingepland inclusief pauzes · {total//60} uur en {total%60} minuten</b>')
class Quiet(WSGIRequestHandler):
    def log_message(self,*args):pass
if __name__=='__main__':
    import json
    p=json.loads((root/'options.json').read_text())['planner_wachtwoord']
    if len(p)<12:raise SystemExit('Stel in de appconfiguratie een planner_wachtwoord van minimaal 12 tekens in.')
    with db:
        previous=q("select salt,pw from people where name='planner' and admin=1").fetchone()
        if not previous or not secrets.compare_digest(previous[1],digest(p,previous[0])):
            q('delete from devices where admin=1')
            q('delete from people where admin=1')
            add('planner',p,1)
    del p
    provision(json.loads((root/'options.json').read_text()).get('startcode_suffix'))
    try: setup_counts()
    except Exception:logging.warning('Controleer januari_omzet')
    logging.warning("Omzet geladen voor %d verkoopdagen",len(HIST))
    if HIST:threading.Thread(target=refresh,daemon=True).start()
    if MAIL:threading.Thread(target=mailworker,daemon=True).start()
    threading.Thread(target=gateway,daemon=True).start()
    with make_server('0.0.0.0',8099,app,handler_class=Quiet) as server:
        server.serve_forever()
