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
q('create table if not exists away(name text,d text,primary key(name,d))')
q('create table if not exists jan27_notes(k text primary key,v text)')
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
style="""<!doctype html><html lang=nl><meta charset=utf-8><meta name=viewport content="width=device-width, initial-scale=1"><title>De Verkeerstoren · Rooster</title>
<style>body{background:#f3f5f6;color:#153247;font:16px system-ui;margin:auto;max-width:1080px;padding:4vw}header{background:#123349;color:white;padding:22px;border-radius:16px;border-bottom:5px solid #edaa43}small{letter-spacing:2px}section,article{background:white;border-radius:12px;padding:16px;margin:12px 0}form,nav{display:flex;flex-wrap:wrap;gap:8px;align-items:end}input,select,button,a{font:inherit;padding:9px;border-radius:7px;border:1px solid #bccbd1;max-width:100%}button,a{background:#126860;color:white;text-decoration:none;cursor:pointer;border:none}label{display:grid;font-size:14px;gap:4px}p{border-left:4px solid #e6aa48;padding:9px;background:#fff7e7}article{display:grid;grid-template-columns:115px 1fr;gap:10px}div form{display:inline}div button{font-size:13px;background:#82413c;padding:5px}main{padding:7px;border-bottom:1px solid #dae2e6}summary{cursor:pointer} @media(max-width:600px){article{display:block}}@media print{section,form,nav,button,details{display:none}article{break-inside:avoid}}</style>
<header><small>YPENBURG &nbsp; / &nbsp; TEAMROOSTER</small><h2>De Verkeerstoren</h2></header>"""
import json,re
import urllib.request,threading,base64,zlib,statistics,logging
from datetime import datetime
HIST={}
WEATHER={}
def setup_counts():
    global HIST
    raw=json.loads((root/'options.json').read_text()).get('januari_omzet')
    if raw:
        rows=json.loads(zlib.decompressobj().decompress(base64.b64decode(raw),65536))
        assert all(date.fromisoformat(k).month==1 and len(v)==7 and all(type(t)==int for t in v) for k,v in rows.items())
        HIST={k:v for k,v in rows.items() if k.startswith("2026-01-")}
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

JAN='<!doctype html><html lang="nl"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>De Verkeerstoren • Uurbezetting januari 2027</title>\n<style>\n*{box-sizing:border-box}body{margin:auto;padding:2%;max-width:1450px;background:#f3f6f7;color:#17364a;font:15px/1.45 system-ui}header{background:#12354a;color:white;padding:22px;border-radius:15px;border-bottom:5px solid #ffc36b}h1,h2,p{margin:5px 0}header small{letter-spacing:2px}section,aside{background:white;border-radius:12px;padding:14px;margin:12px 0}button,select{cursor:pointer;background:white;font:inherit;color:inherit;border:1px solid #abc0c8;padding:5px;border-radius:6px}button:hover,button:focus{outline:2px solid #126f79}nav{display:flex;flex-wrap:wrap;gap:14px;align-items:center}strong{font-size:19px}#summary{display:flex;gap:20px;flex-wrap:wrap;margin:15px 0 0}#summary span{border-left:3px solid #ffc36b;padding-left:9px}table{width:100%;border-spacing:3px;font-size:14px}th{white-space:nowrap}td,th{padding:4px;text-align:center;border-radius:4px}td{background:#ecf2f4}td:last-child{text-align:left;min-width:215px;font-size:13px;padding-left:9px}th:first-child{position:sticky;left:0;background:#e1ebee;z-index:1}thead th{position:sticky;top:0;background:#e1ebee;z-index:2}tbody button{width:100%;min-width:54px;border:none;font-weight:650;font-size:15px}td:has(button){padding:0;background:white}.ok{background:#d9f1eb;color:#124c44}.plus{background:#ffdfaa;color:#653604}.minus{background:#ffced1;color:#861932}.alt{background:#ddecff;color:#154478}i{font-style:normal;padding:3px 6px;border-radius:4px;display:inline-block}small{font-size:12px}dialog{border:none;border-radius:14px;max-width:min(95vw,620px);color:inherit;padding:22px}dialog::backdrop{background:#102a4299}dialog button{float:right}#grid{overflow:auto;max-height:76vh}input,textarea{font:inherit}textarea{width:100%;display:block}details{margin-top:10px}summary{cursor:pointer} @media print{@page{size:A3 landscape;margin:8mm}body{padding:0;max-width:none;print-color-adjust:exact;-webkit-print-color-adjust:exact}#grid{overflow:visible;max-height:none}nav,dialog,details{display:none}header,section,aside{margin:3px;padding:6px}td,th,tbody button{font-size:12px;padding:2px}table{border-spacing:2px}tr{break-inside:avoid}h1{font-size:20px}}\n.money .other,.money #legend{display:none}.money td:last-child{min-width:102px}.money td span{display:block;text-align:right;padding:2px 6px;font-size:14px;font-weight:500;white-space:nowrap;font-variant-numeric:tabular-nums}.money td span:last-child{font-weight:bold;border-radius:4px}.money th div{font-weight:500;text-align:right;line-height:24px}.money td button{background:white;padding:2px;min-width:94px}.money td{vertical-align:bottom}.money th{min-width:108px}.money #grid{max-height:70vh}@media print{.money #grid{max-height:none;overflow:visible}}</style>\n<header><small>DE VERKEERSTOREN &nbsp; / &nbsp; LUNCHROOM</small><h1>Uurbezetting · januari 2027</h1><div id=mode></div><div id=summary></div></header>\n<section><nav><select id=view aria-label="Vergelijking"><option value=money>Omzet min brutoloon</option><option value=sales>Omzet, loonkosten en weer</option><option value=norm selected>Bezetting t.o.v. norm</option></select><select id=basis aria-label="Historische vergelijking"><option value=date>Zelfde datum en uur</option><option value=weekday selected>Zelfde weekdag en uur</option></select><label class=other>Norm <select id=source><option value=v3 selected>Voorstel V3 · planning en budget</option><option value=v2>Vast voorstel v2</option><option value=advice>Historisch advies · vakantie en weer</option><option value=winter>Winternorm</option><option value=avg>Gemiddelde per weekdag</option></select></label><b id=average></b><label class="other winter">Lunch tot <select id=end><option value=15>15.00</option><option value=16>16.00</option></select></label><label class=other><input id=filter type=checkbox> Alleen dagen boven norm</label><button onclick="print()">Afdrukken / PDF</button><a href="?week=2027-01-02">Naar planner</a><a href="?blad=2027-01">Maandblad · financiële norm</a></nav>\n<p class="other winter">Winternorm op werkdagen vanaf 12.00 uur tijdens de lunch 2, daarbuiten 1. In het weekend 2. Kies bij een weekdag eventueel de hele dag 2.</p><details class="other winter"><summary>Norm per weekdag instellen</summary><div id=norms></div></details>\n<p id=legend><i class=ok>Op norm</i> <i class=plus>Boven norm</i> <i class=minus>Onder norm in één of meer kwartieren</i> <i class=alt>Boven norm met toelichting</i>  &nbsp; 3→2 betekent eerst drie, daarna twee medewerkers. Klik op een uur voor tijden, namen en een eigen toelichting.</p></section>\n<details style="padding:10px;background:white"><summary id=paytitle></summary><table id=paytable></table></details><section id=explain></section><div id=grid><table><thead id=head><tr><th>Januari</th><th>10–11</th><th>11–12</th><th>12–13</th><th>13–14</th><th>14–15</th><th>15–16</th><th>16–17</th><th>Boven norm · afspraken en reden</th></tr></thead><tbody id=rows></tbody></table></div>\n<aside class=other><b>Over de vergelijking</b><p>De laatste kolom vermeldt momenten boven de norm en bekende afspraken. Een reservering bewijst niet dat de extra inzet daarvoor gepland is. Het rooster noemt geen weersreden. Bij ontbrekende informatie blijft de reden open.</p><p>Bronnen zijn het voorlopige januarirooster en voorstel v2. De vergelijking telt alle ingeplande medewerkers per kwartier tussen 10 en 17 uur, zonder opties of pauzeaftrek. Opleidingsstatus is onbekend. Uren vóór 10 en na 17 tellen alleen mee in het maandtotaal. Boven de norm betekent geen automatisch advies om een dienst te schrappen.</p><p>Actueel toont de diensten uit de planner bij openen. Herlaad na wijzigingen. Het voorstel is een vaste vergelijking. Notities worden voor beide weergaven op de Pi bewaard. Normkeuzes zijn tijdelijk.</p><p>Weerdata · KNMI · <a href="https://api.met.no/" target="_blank" rel="noopener">MET Norway</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a></p><p>Lightspeed · registratieuur van artikelen, januari 2026, dezelfde weekdag. Btw teruggerekend per regel. Geen correctie voor prijsstijgingen of reserveringen. Brutoloon per kwartier, zonder pauzeaftrek. Omzet min brutoloon is geen winst. De weervergelijking gebruikt minimaal vijf uren met maximaal 4 °C verschil en dezelfde neerslagklasse (grens 0,1 mm). Alleen bij uurprognoses.</p></aside>\n<dialog id=detail><button onclick="detail.close()">Sluiten</button><div id=body></div><label>Eigen reden of toelichting voor dit uur<textarea maxlength=600 rows=3 id=note placeholder="Bijvoorbeeld borrel, terrasweer, inwerken of groepsbezoek"></textarea></label><button onclick="applyNote()">Opslaan op Pi</button></dialog>\n<script id=state type=application/json>__STATE__</script>\n<script>\nconst data=__LIVE__, days=[\'Zo\',\'Ma\',\'Di\',\'Wo\',\'Do\',\'Vr\',\'Za\'], $=id=>document.getElementById(id), dow=n=>new Date(2027,0,+n).getDay(),time=q=>String(Math.floor(q/4)).padStart(2,\'0\')+\':\'+String(q%4*15).padStart(2,\'0\'),fmt=x=>String(x).replace(\'.\',\',\'), esc=s=>s.replaceAll(\'&\',\'&amp;\').replaceAll(\'<\',\'&lt;\').replaceAll(\'>\',\'&gt;\')\nlet saved=JSON.parse($(\'state\').textContent),notes=saved.notes||{},key\n$(\'source\').value=\'v3\';$(\'end\').value=saved.end||15\n$(\'norms\').innerHTML=[2,3,4,5].map(w=>\'<label><input type=checkbox id=w\'+w+\' \'+(saved.full?.includes(w)?\'checked\':\'\')+\'> \'+days[w]+\' hele dag 2 </label>\').join(\' \')\nfunction staff(n,q){return data[n][0].filter(([name,a,b])=>a<=q&&q<b).map(r=>r[0])}\nfunction reference(){return $(\'source\').selectedOptions[0].text}\nfunction school(n){return saved.school?.[\'2027-01-\'+String(n).padStart(2,\'0\')]||\'\'}\nfunction stamp(n){return days[dow(n)]+\' \'+n+(school(n)?\'<br><small style="color:#894209">\'+school(n)+\'</small>\':\'\')}\nfunction winter(w,q){return w===6||w===0||$(\'w\'+w)?.checked||q>=48&&q<4*+$(\'end\').value?2:1}\nlet forecasts={}\nfunction model(){\n forecasts={}\n if(![\'advice\',\'v3\'].includes($(\'source\').value))return\n let rows=Object.entries(saved.history||{}),levels=[]\n for(let [k,v] of rows){\n  let w=new Date(k+\'T12:00\').getDay()\n  if(w!==1)v.forEach((c,i)=>levels.push(c/winter(w,40+i*4)))\n }\n levels.sort((a,b)=>a-b)\n let threshold=levels[Math.floor(levels.length*.75)]\n for(let n=1;n<=31;n++){\n  let peers=rows.filter(([k])=>new Date(k+\'T12:00\').getDay()===dow(n))\n  if(!peers.length)continue\n  let similar=peers.filter(([k])=>Boolean(school(n))===(+k.slice(-2)<=({2023:8,2024:7,2025:5,2026:4}[k.slice(0,4)]||0)))\n  for(let h=10;h<17;h++){\n   let key=n+\'-\'+h,mean=r=>r.reduce((s,x)=>s+x[1][h-10],0)/r.length\n   let base=mean(peers),target=(similar.reduce((s,x)=>s+x[1][h-10],0)+4*base)/(similar.length+4)\n   let weather=saved.stats?.[key],matched=weather?.[3]!=null&&weather[4]>=5\n   if(matched)target=Math.max(0,target+(weather[3]*100-base)*0.5)\n   let floor=winter(dow(n),h*4)\n   forecasts[key]={base,target,extra:threshold>0&&target>threshold*floor?1:0,desc:\'Januari · \'+(school(n)||\'buiten schoolvakantie\')+\' · \'+similar.length+\' van \'+peers.length+\' vergelijkbare verkoopdagen met dezelfde vakantiestatus. Raming \'+money(Math.round(target))+\' · grens voor extra inzet \'+money(Math.round(threshold*floor))+\' · \'+(matched?\'weer meegewogen\':\'geen betrouwbare weercorrectie\')+\'.\'}\n  }\n }\n}\nlet proposal={}\nfunction planV3(){\n proposal={}\n for(let id of Object.keys(data)){\n  let n=+id, d=\'2027-01-\'+String(n).padStart(2,\'0\'),w=dow(n)\n  let pool=saved.original[id]||data[n][0], group=saved.events?.[id], blocked=saved.absent[d]||[]\n  let sales=saved.override[d]??(forecasts[n+\'-10\']?Math.round([10,11,12,13,14,15,16].reduce((s,h)=>s+forecasts[n+\'-\'+h].base,0)):null)\n  let rate=average*(100+saved.loadPct)/100, budget=sales==null?null:Math.round(sales*.35)\n  let slots=[],reason=\'\',early=Math.min(40,...pool.map(r=>r[1])),late=Math.max(68,...pool.map(r=>r[2]))\n  if(group&&n===2){\n   slots=pool.map(r=>r.slice(1));reason=\'Groep zonder tijdstip. Oorspronkelijke diensten behouden tot bevestiging.\'\n  }else if(group){\n   slots=[[early,60],[40,late]];reason=\'Koffie om 10 uur. Twee tot 15 uur voor ontvangst en lunch, daarna één.\'\n  }else if(w===6||w===0){\n   slots=[[early,late],[40,54],[54,68]];reason=\'Weekend · minimaal twee tegelijk.\'\n  }else{\n   slots=[[early,60],[48,late]];reason=\'Lunch 12–15 uur met twee, daarbuiten één.\'\n  }\n  let duration=()=>slots.reduce((s,[a,b])=>s+(b-a)/4,0)\n  if(!group&&budget!=null&&budget>=(duration()+3)*rate){\n   let best=0,start\n   for(let h=10;h<=14;h++){\n    let sum=[h,h+1,h+2].reduce((s,i)=>s+(forecasts[n+\'-\'+i]?.target||0),0)\n    if(sum>best){best=sum;start=h}\n   }\n   if(start&&best*.35>=rate*9){slots.push([start*4,start*4+12]);reason+=\' Extra kracht in de drukste drie uur binnen budget.\'}\n  }\n  let used=new Set(),shifts=[]\n  for(let [a,b] of slots){\n   let score=r=>100*(Math.max(0,r[1]-a)+Math.max(0,b-r[2]))+Math.abs(a-r[1])+Math.abs(b-r[2])\n   let r=pool.filter(x=>!used.has(x[0])&&!blocked.includes(x[0])&&(saved.windows[n+String.fromCharCode(45)+x[0]]?.[0]??0)<=a&&(saved.windows[n+String.fromCharCode(45)+x[0]]?.[1]??96)>=b).sort((x,y)=>score(x)-score(y))[0]\n   if(r)used.add(r[0])\n   shifts.push([r?.[0]||\'Open dienst\',a,b,!r||a<r[1]||b>r[2]])\n  }\n  let hours=duration(),cost=Math.round(hours*rate)\n  proposal[id]={shifts,hours,cost,budget,sales,reason}\n }\n}\nfunction v3info(n){\n let p=proposal[n]\n if(!p)return \'\'\n let diff=p.budget==null?\'Geen omzetraming\':money(Math.abs(p.cost-p.budget))+(p.cost>p.budget?\' boven budget\':\' ruimte\')\n return \'<details><summary>V3 · \'+fmt(p.hours)+\' u · \'+diff+\'</summary>\'+p.shifts.map(([name,a,b,check])=>time(a)+\'–\'+time(b)+\' \'+esc(name)+(check?\' · beschikbaarheid controleren\':\'\')).join(\'<br>\')+\'<p>\'+p.reason+\'</p>Omzet \'+money(p.sales)+\' · personeel \'+money(p.cost)+\' · budget \'+money(p.budget)+\'</details>\'\n}\nfunction norm(n,q){\nif($(\'source\').value===\'v3\')return proposal[n].shifts.filter(([,a,b])=>a<=q&&q<b).length\nif($(\'source\').value===\'advice\')return winter(dow(n),q)+(forecasts[n+\'-\'+Math.floor(q/4)]?.extra||0)\nif($(\'source\').value===\'v2\')return data[n][1].filter(([,a,b])=>a<=q&&q<b).length\nif($(\'source\').value===\'avg\'){\n let peers=Object.keys(data).filter(x=>dow(x)===dow(n)&&data[x][0].length)\n return peers.reduce((s,x)=>s+staff(x,q).length,0)/(peers.length||1)\n}\nreturn winter(dow(n),q)}\nfunction eventFor(n){return esc((saved.events||{})[n]||String())}\nconst euro=v=>\'€ \'+Number(v).toFixed(2).replace(\'.\',\',\')\nconst wages=new Map(Object.entries(saved.wages||{}))\nconst average=wages.size?Math.round([...wages.values()].reduce((s,c)=>s+c,0)/wages.size):1800\nfunction wagePanel(){\n $(\'average\').textContent=(wages.size?\'Gemiddeld bruto-uurloon \':\'Schatting zonder loonstroken \')+money(average)\n $(\'paytitle\').textContent=\'Berekening · \'+wages.size+\' bekende uurlonen · alleen planner\'\n $(\'paytable\').innerHTML=\'<tr><td colspan=2>Elk bekend uurloon telt één keer mee. Voor alle diensten geldt hetzelfde gemiddelde, ook na een ruil. Exclusief werkgeverslasten.</td></tr>\'+[...wages.keys()].sort().map(n=>\'<tr><th>\'+esc(n)+\'</th><td>\'+money(wages.get(n))+\'</td></tr>\').join(\'\')\n}\nfunction compare(n,h){\nlet w=(saved.stats||{})[n+\'-\'+h],view=$(\'view\').value\nlet desc=\'\',extra=\'\',cls=\'\'\nlet cost=amounts(n,h).cost/100\nif(w){\nlet [base,num,wx,like,matches,climate]=w\nlet ratio=base>0?Math.round(cost/base*100)+\'%\':\'—\'\nlet weather=wx?fmt(wx[0])+\' °C · \'+fmt(wx[1])+\' mm/\'+(wx[2]===6?\'6u\':\'u\'):climate!==null?\'hist. \'+fmt(climate)+\' °C\':\'geen weerdata\'\ndesc+=\'<br>Gemiddelde netto-omzet op \'+num+\' vergelijkbare verkoopdagen in januari 2026: \'+euro(base)+\'<br>Personeel: \'+euro(cost)+\' (\'+ratio+\') · na personeel: \'+euro(base-cost)\ndesc+=\'<br>\'+(wx?(wx[2]===6?\'Zesuursblok vanaf \'+wx[3]+\'.00 uur, temperatuur bij aanvang. \':\'Uurverwachting. \'):\'Geen prognose. Historisch gemiddelde op dit uur. \')+weather\nif(like!==null)desc+=\'<br>Omzet bij vergelijkbaar weer: \'+euro(like)+\' (\'+matches+\' dagen).\'\nif(view===\'sales\'){extra=\'Omzet \'+euro(base)+\'<br>Pers. \'+euro(cost)+\'<br>\'+ratio+\' · \'+weather;cls=cost>base?\'minus\':\'alt\'}\n}else if(view===\'sales\'){extra=\'Geen omzetdata<br>Pers. \'+euro(cost);cls=\'alt\'}\nreturn {desc,cls,extra}}\nfunction money(c){return c==null?\'—\':(c<0?\'−\':\'\')+euro(Math.abs(c)/100)}\nfunction amounts(n,h){\n const dates=Object.keys(saved.history||{}).filter(k=>$(\'basis\').value===\'weekday\'?new Date(k+\'T12:00:00\').getDay()===dow(n):Number(k.slice(-2))===n).sort()\n const revenue=dates.length?Math.round(dates.reduce((s,k)=>s+saved.history[k][h-10],0)/dates.length):null\n const minutes=[0,1,2,3].reduce((s,q)=>s+15*staff(n,h*4+q).length,0)\n const cost=Math.round(minutes*average/60)\n return {dates,revenue,cost,minutes}\n}\nfunction signed(r,c){return r==null?\'—\':(r>c?\'+\':\'\')+money(r==null?null:r-c)}\nfunction triple(r,c){\nreturn \'<span class="\'+(r==null||r==c?\'\':r<c?\'minus\':\'ok\')+\'">\'+signed(r,c)+\'</span>\'\n}\nfunction financial(){\n let html=\'\',income=0,costs=0,complete=true,src=0\n $(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Dag 10–17</th></tr>\'\n for(let n=1;n<=31;n++){\n let day=stamp(n)\n if(!data[n]||!data[n][src].length){html+=\'<tr><th>\'+day+\'</th><td colspan=8>Geen diensten</td></tr>\';continue}\n let r=0,c=0,row=\'\',m=0\n for(let h=10;h<17;h++){\n let v=amounts(n,h);m=v.dates.length;r+=v.revenue||0;c+=v.cost\n row+=\'<td><button onclick="showHour(\'+n+\',\'+h+\')">\'+triple(v.revenue,v.cost)+\'</button></td>\'\n }\n income+=r;costs+=c;if(!m)complete=false\n html+=\'<tr><th>\'+day+\'</th>\'+row+\'<td>\'+triple(m?r:null,c)+\'</td></tr>\'\n if(eventFor(n))html+=\'<tr><td colspan=9>\'+day+\' · \'+eventFor(n)+\'</td></tr>\'\n }\n $(\'rows\').innerHTML=html\n $(\'mode\').textContent=\'Actueel rooster · 10.00–17.00 · \'+($(\'basis\').value===\'weekday\'?\'dezelfde weekdag\':\'dezelfde datum\')+\' in januari 2026\'\n $(\'summary\').innerHTML=[\'Januari 10–17 uur · \'+signed(complete?income:null,costs)].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\n $(\'explain\').textContent=\'Gemiddelde omzet excl. btw min geraamd brutoloon (excl. werkgeverslasten). Groen is positief, rood is negatief. Klik op een uur voor de bedragen uit januari 2026. Alleen dagen met verkoop tellen mee. Een uur zonder verkoop op zo’n dag telt als € 0. De totalen omvatten alleen 10–17 uur. Inkoop, overige kosten en extra reserveringsomzet zijn niet apart meegerekend.\'\n}\nfunction breakdown(n,h){\n let v=amounts(n,h)\n return \'<h3>\'+h+\'.00–\'+(h+1)+\'.00 uur</h3>\'+v.dates.map(k=>\'<div>\'+days[new Date(k+\'T12:00:00\').getDay()]+\' \'+k.split(\'-\').reverse().join(\'-\')+\' · \'+money(saved.history[k][h-10])+\'</div>\').join(\'\')+\'<p>Gemiddelde omzet \'+money(v.revenue)+\'<br>Personeel \'+fmt(v.minutes/60)+\' uur × \'+money(average)+\' = \'+money(v.cost)+\'<br><b>Verschil \'+money(v.revenue==null?null:v.revenue-v.cost)+\'</b></p>\'\n}\nfunction render(){\nmodel()\nlet v3=$(\'source\').value===\'v3\'\nif(v3)planV3()\nwagePanel()\nlet cash=$(\'view\').value===\'money\'\ndocument.body.classList.toggle(\'money\',cash)\n$(\'basis\').hidden=!cash\ndocument.querySelectorAll(\'.winter\').forEach(el=>el.hidden=![\'advice\',\'winter\'].includes($(\'source\').value))\nif(cash){financial();return}\n\nlet view=$(\'view\').value\n$(\'legend\').hidden=view!==\'norm\'\n$(\'explain\').textContent=(view===\'sales\'?\'Roze betekent dat het brutoloon hoger ligt dan de historische omzet excl. btw. Hist. geeft de historische temperatuur aan.\':\'Bovenaan staat de actuele bezetting. Daaronder staat het verschil met de norm per kwartier. Een pijl geeft een verandering aan. \'+($(\'source\').value===\'avg\'?\'Het gemiddelde telt dezelfde weekdagen met diensten in dit januarirooster mee, inclusief de dag zelf. \':\'\'))+\' De afwijkingen van 10 tot 17 uur volgen de gekozen norm (\'+reference()+\').\'\nif($(\'source\').value===\'advice\')$(\'explain\').textContent+=\' Proefadvies per uur. De winternorm blijft het minimum. Bij omzet per medewerker boven het 75e percentiel van januari adviseren we één extra kracht. Dezelfde weekdag en vakantiestatus tellen mee, aangevuld met vier keer het weekdaggemiddelde. Bij minstens vijf weervergelijkingen telt de helft van het weerverschil mee. Zonder historie geldt de winternorm. Controleer groepen en inwerken zelf.\'\nif(v3)$(\'explain\').textContent+=\' V3 is een concept. Groen betekent gelijke bezetting, ook bij budgetoverschrijding. Open V3 rechts voor namen en kosten. Controleer zelfstandigheid, pauzes, reserveringen en gewijzigde tijden. Notities worden niet automatisch ingepland. Budget op basis van dezelfde weekdag in januari 2026. Voor extra diensten telt de drukste periode met vakantie en waar mogelijk weer mee. Eigen omzet gaat voor. Opslag \'+saved.loadPct+\'%.\'\nlet total=0,plus=0,minus=0,count=0,html=\'\',src=0\n$(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Boven norm · afspraken en reden</th></tr>\'\nfor(let n=1;n<=31;n++){\nlet date=stamp(n), row=\'<tr><th>\'+date+\'</th>\'\nif(!data[n]){if(!$(\'filter\').checked)html+=row+\'<td colspan=8>\'+(n===1?\'Gesloten\':\'Geen diensten\')+\'</td></tr>\';continue}\nfor(let [,a,b] of data[n][src])total+=(b-a)/4\nlet over=[],remarks=[],unknown=false\nfor(let h=10;h<17;h++){\nlet deviations=[],nums=[],hi=false,lo=false,txt=notes[n+\'-\'+h]\nfor(let q=h*4;q<h*4+4;q++){\nlet a=staff(n,q).length,d=a-norm(n,q)\nlet delta=(d>0?\'+\':\'\')+fmt(+d.toFixed(2))\nif(deviations.at(-1)!==delta)deviations.push(delta)\nif(nums.at(-1)!==a)nums.push(a)\nif(d>0){hi=true;plus+=d/4;if(!txt)unknown=true;if(over.at(-1)?.[1]===q)over.at(-1)[1]++;else over.push([q,q+1])}\nif(d<0){lo=true;minus-=d/4}\n}\nif(txt)remarks.push(h+\'u · \'+esc(txt))\nlet z=compare(n,h);if(view===\'norm\')z.extra=deviations.join(\'→\');row+=\'<td><button class="\'+(z.cls||(lo?\'minus\':hi?txt?.trim()?\'alt\':\'plus\':\'ok\'))+\'" onclick="showHour(\'+n+\',\'+h+\')">\'+nums.join(\'→\')+(z.extra?\'<br><small>\'+z.extra+\'</small>\':\'\')+\'</button></td>\'\n}\nif(over.length)count++;else if($(\'filter\').checked)continue\nlet ev=eventFor(n);if(staff(n,39).length)ev+=\' · 09.45–10.00 \'+staff(n,39).length+\' aanwezig\';if(staff(n,68).length)ev+=\' 17.00–17.15 één aanwezig\'\nhtml+=row+\'<td>\'+(v3?v3info(n):\'\')+(over.length?\'<b>\'+over.map(([a,b])=>time(a)+\'–\'+time(b)).join(\', \')+\'</b><br>\':\'\')+(ev?ev+\'<br>\':\'\')+remarks.join(\'<br>\')+(unknown?\'<div>\'+(ev?\'Verband met afspraak onbekend\':\'Reden niet vermeld\')+\'</div>\':\'\')+(!v3&&!ev&&!remarks.length&&!over.length?\'—\':\'\')+\'</td></tr>\'\n}\n$(\'rows\').innerHTML=html;$(\'mode\').textContent=\'Actueel rooster vergeleken met \'+reference()+($(\'source\').value===\'winter\'?\' · lunch 12–\'+$(\'end\').value+\' uur\':\'\')\n$(\'summary\').innerHTML=[fmt(total)+\' uur gepland\',count+(count===1?\' dag boven norm\':\' dagen boven norm\'),fmt(+plus.toFixed(2))+\' uur boven norm\',fmt(+minus.toFixed(2))+\' uur onder norm\'].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\nif(v3){\n let plans=Object.values(proposal),hours=plans.reduce((s,p)=>s+p.hours,0),cost=plans.reduce((s,p)=>s+p.cost,0)\n $(\'summary\').innerHTML+=\'<span>V3 · \'+fmt(hours)+\' u · \'+money(cost)+\' · \'+plans.filter(p=>p.budget!=null&&p.cost>p.budget).length+\' dagen boven 35%</span>\'\n}\n}\nfunction showHour(n,h){key=n+\'-\'+h;let x=\'<h2>\'+days[dow(n)]+\' \'+n+\' januari</h2><p>\'+eventFor(n)+\'</p>\'\nif($(\'view\').value!==\'money\'&&$(\'source\').value===\'v3\')x+=v3info(n).replace(\'<details>\',\'<details open>\')\nif(school(n))x+=\'<p>\'+school(n)+\' · regio Midden</p>\'\nif($(\'view\').value!==\'money\'&&$(\'source\').value===\'advice\')x+=\'<p>\'+(forecasts[key]?.desc||\'Geen vergelijkbare omzetdata. Winternorm toegepast.\')+\'</p>\'\nfor(let q=h*4;q<h*4+4;q++){let people=staff(n,q);x+=\'<p><b>\'+time(q)+\'–\'+time(q+1)+\'</b> · \'+people.length+($(\'view\').value===\'money\'?\'\':\' / \'+reference()+\' \'+fmt(+norm(n,q).toFixed(2)))+\'<br>\'+people.map(esc).join(\', \')+\'</p>\'}\n$(\'body\').innerHTML=x+($(\'view\').value===\'money\'?breakdown(n,h):\'<p>\'+compare(n,h).desc+\'</p>\');$(\'note\').value=notes[key]||\'\';$(\'detail\').showModal()}\nasync function applyNote(){\nconst k=key,v=$(\'note\').value.trim()\ntry{\nlet r=await fetch(\'?bezetting=1\',{method:\'POST\',body:new URLSearchParams({csrf:\'__CSRF__\',op:\'notitie\',k,v})})\nif(!r.ok||await r.text()!==\'OK\')throw Error()\nnotes[k]=v;$(\'detail\').close();render()\n}catch{alert(\'Niet opgeslagen. Controleer je verbinding en meld je zo nodig opnieuw aan.\')}\n}\ndocument.querySelectorAll(\'input,select\').forEach(x=>x.onchange=render);render()\n</script></html>\n'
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
    for n,d,a,b in q("select name,d,a,b from shifts where d like '2027-01-%' order by a"):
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
    for name,d,a,b in q('select name,d,a,b from shifts where d between ? and ? order by d,a,b,name',(str(first),str(last))):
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
    names=[n for n, in q('select name from roster_names union select name from people where admin=0 union select name from shifts where d between ? and ? order by name',(str(first),str(last)))]
    def rows():return list(q('select id,name,d,a,b from shifts where d between ? and ? order by d,a,name',(str(first),str(last))))
    if e['REQUEST_METHOD']=='POST':
        try:
            size=int(e.get('CONTENT_LENGTH') or 0)
            if not 0<size<8192 or e.get('HTTP_SEC_FETCH_SITE')=='cross-site':raise ValueError
            f=json.loads(e['wsgi.input'].read(size))
            if f['token']!=csrf:raise ValueError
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
            if n not in names or not first<=date.fromisoformat(d)<=last or str(date.fromisoformat(d))!=d:raise ValueError
            if a>=b or not all(re.fullmatch(r'(?:[01]\d|2[0-3]):(?:00|15|30|45)',t,re.ASCII) for t in (a,b)):raise ValueError
            with db:
                if key and (not isinstance(key,int) or [tuple(f['old'])]!=[r for r in rows() if r[0]==key]):return respond('Dienst is gewijzigd. Vernieuw het maandblad.','409 Conflict')
                if unavailable(n,d,a,b):return respond('Medewerker is verhinderd.','409 Conflict')
                if q('select 1 from shifts where name=? and d=? and a<? and b>? and id<>?',(n,d,b,a,key or -1)).fetchone():return respond('Deze medewerker heeft al een dienst op dit tijdstip.','409 Conflict')
                if key:q('update shifts set name=?,d=?,a=?,b=? where id=?',(n,d,a,b,key))
                else:q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(n,d,a,b))
            return respond(json.dumps(rows()),typ='application/json')
        except (ValueError,TypeError,KeyError,OverflowError):return respond('Controleer datum en tijden. Gebruik kwartieren.','400 Bad Request')
    if 'ics' in params:
        lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Verkeerstoren//Lunchroom//NL','CALSCALE:GREGORIAN']
        stamp=time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
        for key,n,d,a,b in rows():
            if personal is not None and n!=personal:continue
            title=n.replace(chr(92),chr(92)*2).replace(';',r'\;').replace(',',r'\,').replace('\r',' ').replace('\n',' ')
            t=d.replace('-','')+'T'
            lines+=['BEGIN:VEVENT',f'UID:lunchroom-{key}@toren.local','DTSTAMP:'+stamp,'DTSTART:'+t+a.replace(':','')+'00','DTEND:'+t+b.replace(':','')+'00','SUMMARY:'+title+' · Lunchroom','CLASS:PRIVATE','END:VEVENT']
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
    wages=[v for v, in q('select cents from jan_wages')]
    estimate={}
    if ym=='2027-01':
        for i in range(last.day):
            d=first+timedelta(days=i)
            peers=[sum(v) for k,v in HIST.items() if date.fromisoformat(k).weekday()==d.weekday()]
            if peers:estimate[str(d)]=round(statistics.mean(peers))
    budget={'avg':(sum(wages)*2+len(wages))//(2*len(wages)) if wages else None,
            'rate':(q('select surcharge from budget_settings where ym=?',(ym,)).fetchone() or (30,))[0],
            'manual':dict(q('select d,cents from budget_sales where d between ? and ?',(str(first),str(last)))),
            'estimate':estimate}
    payload=[ym,last.day,names,rows(),calendar_avail(first,last),csrf,calendar_labels(first,last),budget]
    return respond(SHEET.replace('__DATA__',json.dumps(payload).replace('<',r'\u003c')))

SHEET=r"""<!doctype html><html lang=nl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Lunchroom · Maandblad</title>
<style>
*{box-sizing:border-box}body{margin:2%;background:#eef4f5;font:14px system-ui;color:#15394a}header,nav,form{display:flex;align-items:center;gap:10px;flex-wrap:wrap}header{background:#12384b;color:white;padding:14px;border-radius:12px;border-bottom:4px solid #ffc367}h2{margin:0 auto 0 0}button,a,input,select{font:inherit;border:1px solid #c0d2d7;border-radius:6px;padding:7px;background:white;color:#12384b;cursor:pointer;text-decoration:none}nav{margin:12px 0}button:hover,a:hover,button:focus-visible{outline:2px solid #168687;z-index:5}#grid{overflow:auto;max-height:73vh;border-radius:9px;background:white}table{border-spacing:0;font-variant-numeric:tabular-nums}th,td{border:solid #dbe5e8;border-width:0 1px 1px 0;padding:2px;text-align:center;white-space:nowrap}th{background:#dcebed;padding:6px;position:sticky;top:0;z-index:2}tbody th,thead th:first-child{left:0;z-index:1}thead th:first-child{z-index:4}td button,th button{border:0;padding:4px 6px;background:transparent}td button{display:block;width:100%;min-width:102px;color:#859ba3}.shift,.active{background:#126864;color:white}.weekend{background:#fff5e0}.away{background:#ffe0de;color:#8f2f28}.lane{position:relative;height:48px;background:repeating-linear-gradient(90deg,#d9e5e9 0 1px,transparent 1px var(--hour));border-bottom:1px solid #dae6ea}.bar{position:absolute;top:4px;bottom:4px;overflow:hidden;white-space:nowrap;padding:3px;touch-action:none;cursor:grab}.axis{position:sticky;top:0;background:#e5eff1;z-index:3;height:32px}.axis span{position:absolute;top:6px}.line{display:grid;grid-template-columns:145px 1fr}.line>b{padding:10px;background:#edf5f6;position:sticky;left:0;z-index:2}dialog{border:none;border-radius:12px;max-width:min(420px,95vw);color:inherit}dialog::backdrop{background:#09263588}form label{width:100%;display:flex;justify-content:space-between;align-items:center}#error{color:#982931}small{font-size:12px;font-weight:400}
</style>
<header><h2>Lunchroom · Maandblad</h2><input id=month type=month min=2000-01 max=2100-12 aria-label=Maand><a id=week>Weekplanner</a><a href="?bezetting=1">Analyse januari 2027</a><a id=export>Google Agenda ↓ .ics</a></header>
<nav><button id=all>Maand</button><button id=prev>‹</button><select id=day aria-label=Dag></select><button id=next>›</button><button class=active id=add>+ Dienst</button><strong id=sum></strong></nav>
<style>
#finance{background:white;border-radius:10px;padding:12px;margin:10px 0}
#finance summary{cursor:pointer}#finance p{margin:8px 0}
.badge{padding:3px 7px;border-radius:5px;display:inline-block;font-weight:650;color:#183346}
.good{background:#bcebd7}.fair{background:#ffef97}.warn{background:#ffc487}.high{background:#ffb6bc}.na{background:#e8eff2}
#weeks{display:flex;flex-wrap:wrap;gap:8px;margin-top:8px}#rate{width:75px}#sales{width:120px}
</style><section id=finance><div id=ratio></div><div id=weeks></div>
<details><summary style="margin-top:10px">Financiële norm · berekening en instellingen</summary>
<p><span class="badge good">≤ 30%</span> <span class="badge fair">tot 35%</span> <span class="badge warn">tot 45%</span> <span class="badge high">boven 45%</span></p>
<p id=method></p>
<form id=budgetForm><label>Geschatte werkgeversopslag deze maand (%) <input id=rate type=number min=0 max=100 step=1 required></label>
<label id=daily>Dagomzet excl. btw (€) <input id=sales type=number min=0 max=1000000 step=0.01 placeholder="Automatisch"></label>
<button class=active id=commit>Opslaan</button><span id=feedback role=status></span></form>
<p>Alleen dagen met diensten tellen mee. Weekcijfers omvatten het deel van de week binnen deze maand. Een ontbrekend bedrag maakt het totaal onvolledig. Kies een dag om de omzet te wijzigen. Maak het veld leeg om de eigen invoer te wissen.</p>
</details></section><div id=school style="background:#fff1cf;padding:8px;border-radius:6px"></div><p id=hint></p><div id=grid></div><p>Agenda-export bevat namen en diensten van de hele maand. Importeer één keer in een privéagenda met Nederlandse tijd. Wijzigingen synchroniseren niet automatisch.</p>
<dialog id=edit><form id=form><h2 id=title></h2><label>Medewerker<select id=person required></select></label><label>Datum<input type=date required id=date></label><label>Begin<input type=time step=900 required id=start></label><label>Einde<input type=time step=900 required id=end></label><div id=error role=alert></div><button type=button id=cancel>Annuleren</button><button class=active id=save>Opslaan</button></form></dialog>
<script>
let [ym,last,names,rows,away,token,holidays,budget]=__DATA__
const $=id=>document.getElementById(id),esc=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),pad=n=>String(n).padStart(2,'0'),iso=n=>ym+'-'+pad(n),dates=Array.from({length:last},(_,i)=>iso(i+1)),label=d=>new Date(d+'T12:00').toLocaleDateString('nl-NL',{weekday:'short',day:'numeric',month:'short'}),q=t=>Number(t.slice(0,2))*4+Number(t.slice(3))/15,clock=v=>pad(Math.floor(v/4))+':'+pad(v%4*15),hours=r=>(r.reduce((s,x)=>s+q(x[4])-q(x[3]),0)/4).toLocaleString('nl-NL')+' u'
let day='',old
$('month').value=ym
$('month').onchange=e=>{if(e.target.value)location.search='?blad='+e.target.value}
$('export').href='?blad='+ym+'&ics=1'
$('person').replaceChildren(...names.map(n=>new Option(n,n)))
$('date').min=iso(1);$('date').max=iso(last)
$('day').replaceChildren(new Option('Kies dag',''),...dates.map(d=>new Option(label(d)+(holidays[d]?' · '+holidays[d]:''),d)))
function select(d){day=d;$('feedback').textContent='';render();$('grid').scrollTo(0,0)}
$('all').onclick=()=>select('')
$('day').onchange=e=>select(e.target.value)
$('prev').onclick=()=>select(dates[dates.indexOf(day)-1])
$('next').onclick=()=>select(dates[dates.indexOf(day)+1])
$('add').onclick=()=>edit(null,names[0],day||iso(1))
function edit(r,n,d,delta=0){
 old=r||null
 $('title').textContent=r?'Dienst wijzigen':'Nieuwe dienst'
 $('person').value=r?r[1]:n;$('date').value=r?r[2]:d
 $('start').value=r?clock(q(r[3])+delta):'10:00'
 $('end').value=r?clock(q(r[4])+delta):'17:00'
 $('error').textContent='';$('edit').showModal()
}
$('cancel').onclick=()=>$('edit').close()
$('form').onsubmit=async e=>{
 e.preventDefault()
 let row=[old?.[0]||0,$('person').value,$('date').value,$('start').value,$('end').value]
 $('save').disabled=true
 try{
 let res=await fetch('?blad='+ym,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({row,old,token})})
 if(!res.ok){$('error').textContent=res.status===403?'Log opnieuw in.':await res.text();return}
 rows=await res.json();$('edit').close();if(day)day=row[2];render()
 }catch{$('error').textContent='Controleer de verbinding en vernieuw het maandblad.'}finally{$('save').disabled=false}
}
const eur=c=>c==null?'—':(c/100).toLocaleString('nl-NL',{style:'currency',currency:'EUR'})
function totals(list){
 let ds=[...new Set(list.map(r=>r[2]))],values=ds.map(d=>budget.manual[d]??budget.estimate[d])
 let missing=values.filter(x=>x==null).length
 let revenue=missing||!ds.length?null:values.reduce((a,b)=>a+b,0)
 let quarters=list.reduce((s,r)=>s+q(r[4])-q(r[3]),0)
 let cost=budget.avg==null?null:Math.round(quarters*budget.avg*(100+budget.rate)/400)
 let target=revenue==null?null:Math.round(revenue*.35)
 let pct=revenue>0&&cost!=null?100*cost/revenue:null
 let color=pct==null?(revenue===0&&cost>0?'high':'na'):pct<=30?'good':pct<=35?'fair':pct<=45?'warn':'high'
 let text=!ds.length?'Geen diensten':cost==null?'Loon ontbreekt':missing?missing+'× omzet ontbreekt':revenue===0?'€ 0 omzet':pct.toLocaleString('nl-NL',{maximumFractionDigits:2})+'%'
 return {revenue,cost,target,badge:'<span class="badge '+color+'">'+text+'</span>'}
}
function finance(list){
 let {revenue,cost,target,badge}=totals(list)
 let gap=target==null||cost==null?'': ' · <b>'+eur(Math.abs(target-cost))+(target>=cost?' ruimte':' boven budget')+'</b>'
 $('ratio').innerHTML='<b>Personeel · '+(day?label(day):'maand')+'</b> '+badge+' · Kosten '+eur(cost)+' · Omzet excl. btw '+eur(revenue)+' · Budget 35% '+eur(target)+gap
 let weeks={}
 for(let r of rows){
  let d=new Date(r[2]+'T12:00:00Z');d.setUTCDate(d.getUTCDate()+3-(d.getUTCDay()+6)%7)
  let w=1+Math.floor((d-Date.UTC(d.getUTCFullYear(),0,1))/604800000)
  ;(weeks[w]??=[]).push(r)
 }
 $('weeks').innerHTML=day?'':Object.entries(weeks).sort((a,b)=>a[1][0][2].localeCompare(b[1][0][2])).map(([w,r])=>' <span>Week '+w+' '+totals(r).badge+'</span>').join('')
 $('method').textContent='Gemiddeld bruto-uurloon '+eur(budget.avg)+' voor alle geplande uren, ook buiten de openingstijden. Inclusief '+budget.rate+'% opslag komt dat op '+eur(budget.avg==null?null:Math.round(budget.avg*(100+budget.rate)/100))+' per uur. '+(ym==='2027-01'?'Automatische omzet is het gemiddelde van dezelfde weekdag in januari 2026, 10–17 uur. ':'Geen automatische omzet voor deze maand. ')+(day?(budget.manual[day]!=null?'Eigen dagomzet gebruikt.':''):'Eigen dagomzetten hebben voorrang.')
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
 budget.rate=rate
 if(d){if(sales==null)delete budget.manual[d];else budget.manual[d]=sales}
 render();$('feedback').textContent='Opgeslagen'
 }catch{$('feedback').textContent='Opslaan mislukt. Controleer de invoer en je sessie.'}finally{$('commit').disabled=false}
}
function render(){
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
 $('hint').textContent='Klik op een datum voor de dagplanning. Klik op een dienst om die te wijzigen of op + om iemand in te plannen. Roze betekent verhinderd.'
 let cols=names.slice().sort((a,b)=>Number(rows.some(r=>r[1]===b))-Number(rows.some(r=>r[1]===a)))
 g.innerHTML='<table><thead><tr><th>Dag · uren</th><th>Personeel %</th>'+cols.map(n=>'<th>'+esc(n)+'<br><small>'+hours(rows.filter(r=>r[1]===n))+'</small></th>').join('')+'</tr></thead><tbody>'+dates.map(d=>{
 let shifts=rows.filter(r=>r[2]===d)
 return '<tr class="'+([0,6].includes(new Date(d+'T12:00').getDay())?'weekend':'')+'"><th><button data-day="'+d+'">'+label(d)+' · '+hours(shifts)+(holidays[d]?'<br><small style="color:#894209">'+holidays[d]+'</small>':'')+'</button></th><td>'+(shifts.length?totals(shifts).badge:'—')+'</td>'+cols.map((n,i)=>{
 let status=away.find(x=>x[0]===n&&x[1]===d)?.[2],off=status==='Niet beschikbaar'
 return '<td class="'+(off?'away':'')+'">'+(status?'<small>'+esc(status)+'</small>':'')+(shifts.filter(r=>r[1]===n).map(r=>'<button class=shift data-id="'+r[0]+'">'+r[3]+'–'+r[4]+'</button>').join('')||(!off?'<button data-col="'+i+'" data-date="'+d+'">+</button>':''))+'</td>'
 }).join('')+'</tr>'
 }).join('')+'</tbody></table>'
 g.querySelectorAll('[data-day]').forEach(b=>b.onclick=()=>select(b.dataset.day))
 g.querySelectorAll('[data-col]').forEach(b=>b.onclick=()=>edit(null,cols[b.dataset.col],b.dataset.date))
 g.querySelectorAll('[data-id]').forEach(b=>b.onclick=()=>edit(rows.find(r=>r[0]===+b.dataset.id)))
 return
 }
 $('hint').textContent='Sleep een balk naar links of rechts in stappen van 15 minuten. Klik voor begin, einde of een andere medewerker. Controleer en sla daarna op.'
 let lo=Math.min(36,...list.map(r=>4*Math.floor(q(r[3])/4))),hi=Math.max(72,...list.map(r=>4*Math.ceil(q(r[4])/4))),width=hi-lo,pct=v=>100*v/width+'%'
 let axis='',counts=''
 for(let i=lo;i<hi;i+=4)axis+='<span style="left:'+pct(i-lo)+'">'+clock(i)+'</span>'
 for(let i=lo;i<hi;){
 let count=t=>list.filter(r=>q(r[3])<=t&&q(r[4])>t).length,j=i+1
 while(j<hi&&count(j)===count(i))j++
 counts+='<button class=bar style="cursor:default;background:#ffe5ac;left:'+pct(i-lo)+';width:'+pct(j-i)+'" title="'+clock(i)+'–'+clock(j)+'">'+count(i)+'</button>';i=j
 }
 g.innerHTML='<div style="min-width:'+(145+width*25)+'px;--hour:'+pct(4)+'"><div class="line axis"><b>Tijd</b><div style="position:relative">'+axis+'</div></div><div class=line><b>Tegelijk</b><div class=lane>'+counts+'</div></div>'+list.map((r,i)=>'<div class=line><b>'+esc(r[1])+'<br><small>'+r[3]+'–'+r[4]+'</small></b><div class=lane><button class="bar shift" data-index="'+i+'" style="left:'+pct(q(r[3])-lo)+';width:'+pct(q(r[4])-q(r[3]))+'">'+esc(r[1])+' · '+r[3]+'–'+r[4]+'</button></div></div>').join('')+'</div>'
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
    if e.get('REMOTE_ADDR')!='127.0.0.1' or e.get('HTTP_HOST')!=PUBLIC_HOST or e.get('PATH_INFO')!='/' or not enabled():
        return error('404 Not Found','Deze pagina is niet beschikbaar.')
    if e['REQUEST_METHOD'] not in ('GET','HEAD') and (e['REQUEST_METHOD']!='POST' or e.get('HTTP_ORIGIN')!='https://'+PUBLIC_HOST):
        return error('403 Forbidden','Herkomst van het formulier niet bevestigd. Open de inlogpagina opnieuw in je browser.')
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
    return out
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
        if q('select 1 from shifts where name=? and d=? and (? or a<? or b>?)',(user,d,mode=='off',a,b)).fetchone():conflicts.append(d)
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
        for a,b in q('select a,b from shifts where name=? and d=?',(user,d)):
            out+=f'<a href="?week={d}">Dienst {a}–{b}</a>'+(' ⚠ Blijft staan' if unavailable(user,d,a,b) else '')
        if d>=today and v not in ('Niet opgegeven','Vaste dag'):
            out+=form('availability',f'<input type=hidden name=start value="{d}"><input type=hidden name=mode value=clear>','Herstellen')
        out+='</div>'
    return out+'</div>'

def eligible(name,d,a,b):
    return not (unavailable(name,d,a,b) or
                q('select 1 from shifts where d=? and name=? and a<? and b>?',(d,name,b,a)).fetchone())
def ranking(k,d,a,b):
    rows=q("""select a.id,a.name,count(s.id) as total from applicants a
    join people p on p.name=a.name and p.admin=0
    left join takeovers t on t.name=a.name
    left join shifts s on s.id=t.shift_id and s.name=t.name and s.d||' '||s.b<=?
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
        slot=', '.join(a+'–'+b for a,b in q('select a,b from shifts where name=? and d=? order by a',(user,d)))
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
        s=q('select name,d,a,b from shifts where id=?',(k,)).fetchone()
        if not s or (not admin and s[0]!=user) or s[1]+' '+s[2]<=now:raise ValueError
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
def trade_ok(x,y):
    if not x or not y or not x[1] or not y[1] or x[1]==y[1]:return False
    for target,source in ((x,y),(y,x)):
        _,_,d,a,b=target
        k,n=source[:2]
        if d+' '+a<=localminute() or unavailable(n,d,a,b):return False
        if q('select 1 from shifts where name=? and d=? and a<? and b>? and id<>?',(n,d,b,a,k)).fetchone():return False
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

def app(e,start):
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
    if now>end:user,admin='',0
    if external:
        for k in list(sessions):
            if sessions[k][2]<now:sessions.pop(k,None)
    csrf=hashlib.sha256((globals()['csrf']+sid).encode()).hexdigest() if external and user else globals()['csrf']
    params=parse_qs(e['QUERY_STRING'])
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
        for name,d in q("select name,d from away where d like '2027-01-%'"):absent.setdefault(d,[]).append(name)
        payload=json.dumps({'windows':{str(int(d[-2:]))+'-'+n:[int(units(a)),int(units(b))] for n,d,a,b in q("select name,d,a,b from availability where a<>'' and d like '2027-01-%'")},'original':{k:v[0] for k,v in SEED.items()},'absent':absent,'override':dict(q("select d,cents from budget_sales where d like '2027-01-%'")),'loadPct':(q("select surcharge from budget_settings where ym='2027-01'").fetchone() or (30,))[0],'school':calendar_labels(date(2027,1,1),date(2027,1,31)),'wages':dict(q('select name,cents from jan_wages')),'history':HIST,'stats':comparison(),'events':EVENTS,'notes':dict(q('select k,v from jan27_notes'))}).replace('<',r'\u003c')
        return send(JAN.replace('__CSRF__',csrf).replace('__STATE__',payload).replace('__LIVE__',live(),1),mime='text/html')
    msg=''
    def redirect(token=None):
        headers=[('Location',('/' if external else '')+'?week='+str(m))]
        if token is not None:headers.append(('Set-Cookie',cookie+'='+token+'; HttpOnly; SameSite=Strict'+('; Secure; Path=/' if external else '')))
        return reply('','303 See Other',headers)
    try:
        m=date.fromisoformat(parse_qs(e['QUERY_STRING']).get('week',[str(date.today())])[0])
        if not 2000<=m.year<=2100:raise ValueError
    except ValueError:m=date.today()
    if admin and 'week' not in parse_qs(e['QUERY_STRING']):m=date(2027,1,2)
    m-=timedelta(days=m.weekday())
    if e['REQUEST_METHOD']=='POST':
        if e.get('HTTP_SEC_FETCH_SITE')=='cross-site':return reply('Herkomst geweigerd','403 Forbidden')
        try:
            f={k:v[0] for k,v in parse_qs(e['wsgi.input'].read(min(8192,max(0,int(e.get('CONTENT_LENGTH') or 0)))).decode()).items()}
            if f.get('csrf')!=csrf:return reply('Herlaad het rooster','403 Forbidden')
            op=f['op']
            n=f.get('n','').strip()
            if op=='login':
                failures[:]=[t for t in failures if now-t<60]
                if len(failures)>=8:return reply('Wacht een minuut en probeer opnieuw.','429 Too Many Requests')
                row=q('select salt,pw,admin from people where name=?',(n,)).fetchone()
                valid=secrets.compare_digest(row[1] if row else bytes(32),digest(f['p'],row[0] if row else bytes(16)))
                if row and valid and (not external or not row[2] or PASSWORD_ONLY or check_code(f.get('otp',''),now)):
                    token=secrets.token_urlsafe(32)
                    sessions[token]=(n,row[2],now+(3600 if external and row[2] else 28800))
                    if row[2]:m=date(2026,12,28)
                    return redirect(token)
                failures.append(now)
                msg='Controleer naam en wachtwoord.' if PASSWORD_ONLY or not external else 'Controleer je inloggegevens en eventuele verificatiecode.'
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
                            pending.clear()
                        else:raise ValueError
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
                        return redirect('')
                    elif op=='add' and admin:add(n,f['p'])
                    elif op=='delete' and admin:q('delete from shifts where id=?',(int(f['id']),))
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
                            if key!=-1 and not q('select 1 from shifts where id=?',(key,)).fetchone():raise ValueError
                            for t in (a,b):
                                if time.strftime('%H:%M',time.strptime(t,'%H:%M'))!=t:raise ValueError
                            if a>=b or any(int(t[3:])%15 for t in (a,b)) or not q('select 1 from people where name=? union select 1 from roster_names where name=?',(n,n)).fetchone():raise ValueError
                            if q('select 1 from shifts where name=? and d=? and a<? and b>? and id<>?',(n,str(d),b,a,key)).fetchone() or unavailable(n,str(d),a,b):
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
    if not user:return reply(out+'<section><h2>Inloggen</h2>'+form('login',creds,'Inloggen')+'</section>')
    out+=f'<section>{h(user)} · '+('Planner' if admin else 'Mijn diensten')+form('exit','','Uitloggen')+'</section>'
    if admin and not external:
        if MAIL:
            status=(q('select info from mailstatus where id=1').fetchone() or ('Geen verzending geregistreerd',))[0]
            count=q('select count(*) from notices').fetchone()[0]
            out+='<section><b>E-mailmeldingen planner</b><p>'+h(status)+f' · {count} in wachtrij</p>'+form('mail_test','','Testmail versturen')+'</section>'
        else:out+='<section>E-mailmeldingen uit · stel mail_afzender, mail_planner en mail_wachtwoord in bij de appconfiguratie.</section>'
    if not admin:
        ym=str(m+timedelta(days=3))[:7]
        out+=f'<section><nav><a href="#week">Mijn week</a><a href="?mijn={ym}">Mijn maand</a><a href="?team={ym}">Teamrooster</a><a href="?beschikbaar={ym}">Beschikbaarheid</a></nav></section>'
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
    out+=f'<h2 id="week">Week {m.isocalendar()[1]} · {m:%d-%m-%Y}</h2><nav><a href="?week={m-timedelta(days=7)}">← Vorige</a><a href="?week={date.today()}">Vandaag</a><a href="?week={m+timedelta(days=7)}">Volgende →</a></nav>'
    if admin:
        opts=''.join('<option>'+h(n)+'</option>' for n, in q('select name from people union select name from roster_names order by name'))
        out+='<section><details><summary>Account aanmaken · dezelfde naam koppelt bestaande diensten</summary>'+form('add',creds,'Account maken')+'</details></section>'
        out+='<section>'+form('plan',f'<label>Medewerker<select name=n>{opts}</select></label><label>Datum<input required type=date name=d value="{m}"></label><label>Van<input required type=time step=900 name=a value=10:00></label><label>Tot<input required type=time step=900 name=b value=17:00></label><label>Functie<select name=role><option>Lunchroom</select></label>','Inplannen')+'</section>'
    total=0
    for i,day in enumerate('Ma Di Wo Do Vr Za Zo'.split()):
        d=str(m+timedelta(days=i))
        out+=f'<article><b>{day} {d[8:]}-{d[5:7]}</b><div>'
        away=[n for n, in q('select name from away where d=?',(d,)) if admin or n==user]
        if admin and d.startswith('2027-01-') and str(int(d[-2:])) in EVENTS:out+='<p>'+h(EVENTS[str(int(d[-2:]))])+'</p>'
        if away:out+='<p>Verhinderd · '+h(', '.join(away))+'</p>'
        rows=[r for r in q('select id,name,a,b,role from shifts where d=? order by a',(d,)) if admin or r[1]==user]
        if not rows:out+='<main>Geen diensten</main>' if admin else '<main>Vrij</main>'
        for key,n,a,b,role in rows:
            total+=int(b[:2])*60+int(b[3:])-int(a[:2])*60-int(a[3:])
            out+=f'<main>{a} – {b} &nbsp; <b>{h(n)}</b> · {h(role)} '+('⚠ Verhinderd ' if unavailable(n,d,a,b) else '')
            if d+' '+a>localminute() and not q('select 1 from offers where shift_id=?',(key,)).fetchone():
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
        q('delete from people where admin=1')
        add('planner',p,1)
    del p
    try: setup_counts()
    except Exception:logging.warning('Controleer januari_omzet')
    logging.warning("Omzet geladen voor %d verkoopdagen",len(HIST))
    if HIST:threading.Thread(target=refresh,daemon=True).start()
    if MAIL:threading.Thread(target=mailworker,daemon=True).start()
    threading.Thread(target=gateway,daemon=True).start()
    with make_server('0.0.0.0',8099,app,handler_class=Quiet) as server:
        server.serve_forever()
