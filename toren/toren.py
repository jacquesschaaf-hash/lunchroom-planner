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
        HIST=rows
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
    for y in range(2023,2027):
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

JAN='<!doctype html><html lang="nl"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>De Verkeerstoren • Uurbezetting januari 2027</title>\n<style>\n*{box-sizing:border-box}body{margin:auto;padding:2%;max-width:1450px;background:#f3f6f7;color:#17364a;font:15px/1.45 system-ui}header{background:#12354a;color:white;padding:22px;border-radius:15px;border-bottom:5px solid #ffc36b}h1,h2,p{margin:5px 0}header small{letter-spacing:2px}section,aside{background:white;border-radius:12px;padding:14px;margin:12px 0}button,select{cursor:pointer;background:white;font:inherit;color:inherit;border:1px solid #abc0c8;padding:5px;border-radius:6px}button:hover,button:focus{outline:2px solid #126f79}nav{display:flex;flex-wrap:wrap;gap:14px;align-items:center}strong{font-size:19px}#summary{display:flex;gap:20px;flex-wrap:wrap;margin:15px 0 0}#summary span{border-left:3px solid #ffc36b;padding-left:9px}table{width:100%;border-spacing:3px;font-size:14px}th{white-space:nowrap}td,th{padding:4px;text-align:center;border-radius:4px}td{background:#ecf2f4}td:last-child{text-align:left;min-width:215px;font-size:13px;padding-left:9px}th:first-child{position:sticky;left:0;background:#e1ebee;z-index:1}thead th{position:sticky;top:0;background:#e1ebee;z-index:2}tbody button{width:100%;min-width:54px;border:none;font-weight:650;font-size:15px}td:has(button){padding:0;background:white}.ok{background:#d9f1eb;color:#124c44}.plus{background:#ffdfaa;color:#653604}.minus{background:#ffced1;color:#861932}.alt{background:#ddecff;color:#154478}i{font-style:normal;padding:3px 6px;border-radius:4px;display:inline-block}small{font-size:12px}dialog{border:none;border-radius:14px;max-width:min(95vw,620px);color:inherit;padding:22px}dialog::backdrop{background:#102a4299}dialog button{float:right}#grid{overflow:auto;max-height:76vh}input,textarea{font:inherit}textarea{width:100%;display:block}details{margin-top:10px}summary{cursor:pointer} @media print{@page{size:A3 landscape;margin:8mm}body{padding:0;max-width:none;print-color-adjust:exact;-webkit-print-color-adjust:exact}#grid{overflow:visible;max-height:none}nav,dialog,details{display:none}header,section,aside{margin:3px;padding:6px}td,th,tbody button{font-size:12px;padding:2px}table{border-spacing:2px}tr{break-inside:avoid}h1{font-size:20px}}\n.money .other,.money #legend{display:none}.money td:last-child{min-width:102px}.money td span{display:block;text-align:right;padding:2px 6px;font-size:14px;font-weight:500;white-space:nowrap;font-variant-numeric:tabular-nums}.money td span:last-child{font-weight:bold;border-radius:4px}.money th div{font-weight:500;text-align:right;line-height:24px}.money td button{background:white;padding:2px;min-width:94px}.money td{vertical-align:bottom}.money th{min-width:108px}.money #grid{max-height:70vh}@media print{.money #grid{max-height:none;overflow:visible}}</style>\n<header><small>DE VERKEERSTOREN &nbsp; / &nbsp; LUNCHROOM</small><h1>Uurbezetting · januari 2027</h1><div id=mode></div><div id=summary></div></header>\n<section><nav><select id=view aria-label="Vergelijking"><option value=money>Omzet min brutoloon</option><option value=sales>Omzet, loonkosten en weer</option><option value=avg>Afwijking van gemiddelde</option><option value=norm>Winternorm</option></select><select id=basis aria-label="Historische vergelijking"><option value=date>Zelfde datum en uur</option><option value=weekday>Zelfde weekdag en uur</option></select><select id=source aria-label=Rooster><option>Actueel rooster</option><option>Vast voorstel v2</option></select><label>Schatting bij ontbrekend loon € <input id=rate type=number min=0 step=0.5 value=18 style="width:76px"></label><label class=other>Lunch tot <select id=end><option value=15>15.00</option><option value=16>16.00</option></select></label><label class=other><input id=filter type=checkbox> Alleen dagen boven winternorm</label><button onclick="print()">Afdrukken / PDF</button><a href="?week=2027-01-02">Naar planner</a></nav>\n<p class=other>Winternorm op werkdagen vanaf 12.00 uur tijdens de lunch 2, daarbuiten 1. In het weekend 2. Kies bij een weekdag eventueel de hele dag 2.</p><details class=other><summary>Norm per weekdag instellen</summary><div id=norms></div></details>\n<p id=legend><i class=ok>Op norm</i> <i class=plus>Boven norm</i> <i class=minus>Onder norm</i> <i class=alt>Beide</i> &nbsp; 3→2 betekent eerst drie, daarna twee medewerkers. Klik op een uur voor tijden, namen en een eigen toelichting.</p></section>\n<details style="padding:10px;background:white"><summary id=paytitle></summary><table id=paytable></table></details><section id=explain></section><div id=grid><table><thead id=head><tr><th>Januari</th><th>10–11</th><th>11–12</th><th>12–13</th><th>13–14</th><th>14–15</th><th>15–16</th><th>16–17</th><th>Boven norm · afspraken en reden</th></tr></thead><tbody id=rows></tbody></table></div>\n<aside class=other><b>Over de winternorm</b><p>De laatste kolom vermeldt momenten boven de norm en bekende afspraken. Een reservering bewijst niet dat de extra inzet daarvoor gepland is. Het rooster noemt geen weersreden. Bij ontbrekende informatie blijft de reden open.</p><p>Bronnen zijn het voorlopige januarirooster en voorstel v2. De vergelijking telt alle ingeplande medewerkers per kwartier tussen 10 en 17 uur, zonder opties of pauzeaftrek. Opleidingsstatus is onbekend. Uren vóór 10 en na 17 tellen alleen mee in het maandtotaal. Boven de norm betekent geen automatisch advies om een dienst te schrappen.</p><p>Actueel toont de diensten uit de planner bij openen. Herlaad na wijzigingen. Het voorstel is een vaste vergelijking. Notities worden voor beide weergaven op de Pi bewaard. Normkeuzes zijn tijdelijk.</p><p>Weerdata · KNMI · <a href="https://api.met.no/" target="_blank" rel="noopener">MET Norway</a> · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a></p><p>Lightspeed · registratieuur van artikelen, januari 2023–2026, dezelfde weekdag. Btw teruggerekend per regel. Geen correctie voor prijsstijgingen of reserveringen. Brutoloon per kwartier, zonder pauzeaftrek. Omzet min brutoloon is geen winst. De weervergelijking gebruikt minimaal vijf uren met maximaal 4 °C verschil en dezelfde neerslagklasse (grens 0,1 mm). Alleen bij uurprognoses.</p></aside>\n<dialog id=detail><button onclick="detail.close()">Sluiten</button><div id=body></div><label>Eigen reden of toelichting voor dit uur<textarea maxlength=600 rows=3 id=note placeholder="Bijvoorbeeld borrel, terrasweer, inwerken of groepsbezoek"></textarea></label><button onclick="applyNote()">Opslaan op Pi</button></dialog>\n<script id=state type=application/json>__STATE__</script>\n<script>\nconst data=__LIVE__, days=[\'Zo\',\'Ma\',\'Di\',\'Wo\',\'Do\',\'Vr\',\'Za\'], $=id=>document.getElementById(id), dow=n=>new Date(2027,0,+n).getDay(),time=q=>String(Math.floor(q/4)).padStart(2,\'0\')+\':\'+String(q%4*15).padStart(2,\'0\'),fmt=x=>String(x).replace(\'.\',\',\'), esc=s=>s.replaceAll(\'&\',\'&amp;\').replaceAll(\'<\',\'&lt;\').replaceAll(\'>\',\'&gt;\')\nlet saved=JSON.parse($(\'state\').textContent),notes=saved.notes||{},key\n$(\'source\').selectedIndex=saved.src||0;$(\'end\').value=saved.end||15\n$(\'norms\').innerHTML=[2,3,4,5].map(w=>\'<label><input type=checkbox id=w\'+w+\' \'+(saved.full?.includes(w)?\'checked\':\'\')+\'> \'+days[w]+\' hele dag 2 </label>\').join(\' \')\nfunction staff(n,q){return data[n][$(\'source\').selectedIndex].filter(([name,a,b])=>a<=q&&q<b).map(r=>r[0])}\nfunction norm(n,q){let w=dow(n);return w===6||w===0||$(\'w\'+w)?.checked||q>=48&&q<4*+$(\'end\').value?2:1}\nfunction eventFor(n){return esc((saved.events||{})[n]||String())}\nconst euro=v=>\'€ \'+Number(v).toFixed(2).replace(\'.\',\',\'),price=()=>Math.max(0,Number($(\'rate\').value)||0)\nconst wages=new Map(Object.entries(saved.wages||{}))\nfunction pay(n){return wages.has(n)?wages.get(n):Math.round(price()*100)}\nfunction wagePanel(){\n let names=[...new Set(Object.values(data).flat(2).map(row=>row[0]))].sort()\n let missing=names.filter(n=>!wages.has(n))\n $(\'paytitle\').textContent=\'Bruto-uurlonen · alleen planner · \'+(missing.length?\'schatting voor \'+missing.join(\', \'):\'alle tarieven bekend\')\n $(\'paytable\').innerHTML=names.map(n=>\'<tr><th>\'+esc(n)+\'</th><td>\'+money(pay(n))+\'</td><td>\'+(wages.has(n)?\'Strook december 2026\':\'Schatting\')+\'</td></tr>\').join(\'\')\n}\nfunction compare(n,h){\nlet peers=Object.keys(data).filter(x=>dow(x)==dow(n)&&data[x][$(\'source\').selectedIndex].length)\nlet mean=x=>[0,1,2,3].reduce((s,q)=>s+staff(x,h*4+q).length/4,0)\nlet avg=peers.reduce((s,x)=>s+mean(x),0)/(peers.length||1)\nlet diff=mean(n)-avg,w=(saved.stats||{})[n+\'-\'+h],view=$(\'view\').value\nlet desc=\'Gemiddeld \'+fmt(+avg.toFixed(2))+\' medewerkers op \'+peers.length+\' vergelijkbare dagen in dit rooster.\'\nlet extra=\'\',cls=\'\'\nif(view===\'avg\'){extra=(diff>0?\'+\':\'\')+fmt(+diff.toFixed(2));cls=diff>0?\'plus\':diff<0?\'minus\':\'ok\'}\nlet cost=amounts(n,h).cost/100\nif(w){\nlet [base,num,wx,like,matches,climate]=w\nlet ratio=base>0?Math.round(cost/base*100)+\'%\':\'—\'\nlet weather=wx?fmt(wx[0])+\' °C · \'+fmt(wx[1])+\' mm/\'+(wx[2]===6?\'6u\':\'u\'):climate!==null?\'hist. \'+fmt(climate)+\' °C\':\'geen weerdata\'\ndesc+=\'<br>Gemiddelde netto-omzet op \'+num+\' vergelijkbare verkoopdagen in januari 2023–2026: \'+euro(base)+\'<br>Personeel: \'+euro(cost)+\' (\'+ratio+\') · na personeel: \'+euro(base-cost)\ndesc+=\'<br>\'+(wx?(wx[2]===6?\'Zesuursblok vanaf \'+wx[3]+\'.00 uur, temperatuur bij aanvang. \':\'Uurverwachting. \'):\'Geen prognose. Historisch gemiddelde op dit uur. \')+weather\nif(like!==null)desc+=\'<br>Omzet bij vergelijkbaar weer: \'+euro(like)+\' (\'+matches+\' dagen).\'\nif(view===\'sales\'){extra=\'Omzet \'+euro(base)+\'<br>Pers. \'+euro(cost)+\'<br>\'+ratio+\' · \'+weather;cls=cost>base?\'minus\':\'alt\'}\n}else if(view===\'sales\'){extra=\'Geen omzetdata<br>Pers. \'+euro(cost);cls=\'alt\'}\nreturn {desc,cls,extra}}\nfunction money(c){return c==null?\'—\':(c<0?\'−\':\'\')+euro(Math.abs(c)/100)}\nfunction amounts(n,h){\n const dates=Object.keys(saved.history||{}).filter(k=>$(\'basis\').value===\'weekday\'?new Date(k+\'T12:00:00\').getDay()===dow(n):Number(k.slice(-2))===n).sort()\n const revenue=dates.length?Math.round(dates.reduce((s,k)=>s+saved.history[k][h-10],0)/dates.length):null\n const minutes=[0,1,2,3].reduce((s,q)=>s+15*staff(n,h*4+q).length,0)\n const cost=Math.round([0,1,2,3].reduce((sum,q)=>sum+staff(n,h*4+q).reduce((v,name)=>v+pay(name),0),0)/4)\n return {dates,revenue,cost,minutes}\n}\nfunction signed(r,c){return r==null?\'—\':(r>c?\'+\':\'\')+money(r==null?null:r-c)}\nfunction triple(r,c){\nreturn \'<span class="\'+(r==null||r==c?\'\':r<c?\'minus\':\'ok\')+\'">\'+signed(r,c)+\'</span>\'\n}\nfunction financial(){\n let html=\'\',income=0,costs=0,complete=true,src=$(\'source\').selectedIndex\n $(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Dag 10–17</th></tr>\'\n for(let n=1;n<=31;n++){\n let day=days[dow(n)]+\' \'+n\n if(!data[n]||!data[n][src].length){html+=\'<tr><th>\'+day+\'</th><td colspan=8>Geen diensten</td></tr>\';continue}\n let r=0,c=0,row=\'\',m=0\n for(let h=10;h<17;h++){\n let v=amounts(n,h);m=v.dates.length;r+=v.revenue||0;c+=v.cost\n row+=\'<td><button onclick="showHour(\'+n+\',\'+h+\')">\'+triple(v.revenue,v.cost)+\'</button></td>\'\n }\n income+=r;costs+=c;if(!m)complete=false\n html+=\'<tr><th>\'+day+\'</th>\'+row+\'<td>\'+triple(m?r:null,c)+\'</td></tr>\'\n if(eventFor(n))html+=\'<tr><td colspan=9>\'+day+\' · \'+eventFor(n)+\'</td></tr>\'\n }\n $(\'rows\').innerHTML=html\n $(\'mode\').textContent=$(\'source\').selectedOptions[0].text+\' · 10.00–17.00 · \'+($(\'basis\').value===\'weekday\'?\'dezelfde weekdag\':\'dezelfde datum\')+\' in januari 2023–2026\'\n $(\'summary\').innerHTML=[\'Januari 10–17 uur · \'+signed(complete?income:null,costs)].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\n $(\'explain\').textContent=\'Gemiddelde omzet excl. btw min gepland brutoloon (excl. werkgeverslasten). Groen is positief, rood is negatief. Klik op een uur voor de bedragen per jaar. Alleen dagen met verkoop tellen mee. Een uur zonder verkoop op zo’n dag telt als € 0. De totalen omvatten alleen 10–17 uur. Inkoop, overige kosten en extra reserveringsomzet zijn niet apart meegerekend.\'\n}\nfunction breakdown(n,h){\n let v=amounts(n,h)\n return \'<h3>\'+h+\'.00–\'+(h+1)+\'.00 uur</h3>\'+v.dates.map(k=>\'<div>\'+days[new Date(k+\'T12:00:00\').getDay()]+\' \'+k.split(\'-\').reverse().join(\'-\')+\' · \'+money(saved.history[k][h-10])+\'</div>\').join(\'\')+\'<p>Gemiddelde omzet \'+money(v.revenue)+\'<br>Personeel \'+fmt(v.minutes/60)+\' uur samen = \'+money(v.cost)+\'<br><b>Verschil \'+money(v.revenue==null?null:v.revenue-v.cost)+\'</b></p>\'\n}\nfunction render(){\nwagePanel()\nlet cash=$(\'view\').value===\'money\'\ndocument.body.classList.toggle(\'money\',cash)\n$(\'basis\').hidden=!cash\nif(cash){financial();return}\n\nlet view=$(\'view\').value\n$(\'legend\').hidden=view!==\'norm\'\n$(\'explain\').textContent=(view===\'avg\'?\'Bovenaan het aantal mensen, daaronder het verschil met het gemiddelde van dezelfde weekdag en hetzelfde uur in dit januarirooster. Per kwartier gewogen, inclusief de dag zelf. Oranje is hoger, roze lager, groen gelijk.\':view===\'sales\'?\'Per uur zie je de bezetting, historische omzet excl. btw, gepland brutoloon (excl. werkgeverslasten) en het percentage van die omzet. Roze betekent kosten hoger dan omzet. Hist. is de historische temperatuur, geen voorspelling. Klik voor details.\':\'Kleuren volgen de ingestelde minimumbezetting.\')+\' De totalen en rechterkolom blijven op de winternorm gebaseerd.\'\n\nlet total=0,plus=0,minus=0,count=0,html=\'\',src=$(\'source\').selectedIndex\n$(\'head\').innerHTML=\'<tr><th>Januari</th>\'+[10,11,12,13,14,15,16].map(h=>\'<th>\'+h+\'–\'+(h+1)+\'</th>\').join(\'\')+\'<th>Boven norm · afspraken en reden</th></tr>\'\nfor(let n=1;n<=31;n++){\nlet date=days[dow(n)]+\' \'+n, row=\'<tr><th>\'+date+\'</th>\'\nif(!data[n]){if(!$(\'filter\').checked)html+=row+\'<td colspan=8>\'+(n===1?\'Gesloten\':\'Geen diensten\')+\'</td></tr>\';continue}\nfor(let [,a,b] of data[n][src])total+=(b-a)/4\nlet over=[],remarks=[],unknown=false\nfor(let h=10;h<17;h++){\nlet nums=[],hi=false,lo=false,txt=notes[n+\'-\'+h]\nfor(let q=h*4;q<h*4+4;q++){\nlet a=staff(n,q).length,d=a-norm(n,q)\nif(nums.at(-1)!==a)nums.push(a)\nif(d>0){hi=true;plus+=d/4;if(!txt)unknown=true;if(over.at(-1)?.[1]===q)over.at(-1)[1]++;else over.push([q,q+1])}\nif(d<0){lo=true;minus-=d/4}\n}\nif(txt)remarks.push(h+\'u · \'+esc(txt))\nlet z=compare(n,h);row+=\'<td><button class="\'+(z.cls||(hi?lo?\'alt\':\'plus\':lo?\'minus\':\'ok\'))+\'" onclick="showHour(\'+n+\',\'+h+\')">\'+nums.join(\'→\')+(z.extra?\'<br><small>\'+z.extra+\'</small>\':\'\')+\'</button></td>\'\n}\nif(over.length)count++;else if($(\'filter\').checked)continue\nlet ev=eventFor(n);if(staff(n,39).length)ev+=\' · 09.45–10.00 \'+staff(n,39).length+\' aanwezig\';if(staff(n,68).length)ev+=\' 17.00–17.15 één aanwezig\'\nhtml+=row+\'<td>\'+(over.length?\'<b>\'+over.map(([a,b])=>time(a)+\'–\'+time(b)).join(\', \')+\'</b><br>\':\'\')+(ev?ev+\'<br>\':\'\')+remarks.join(\'<br>\')+(unknown?\'<div>\'+(ev?\'Verband met afspraak onbekend\':\'Reden niet vermeld\')+\'</div>\':\'\')+(!ev&&!remarks.length&&!over.length?\'—\':\'\')+\'</td></tr>\'\n}\n$(\'rows\').innerHTML=html;$(\'mode\').textContent=$(\'source\').selectedOptions[0].text+\' · hele maand · lunch 12–\'+$(\'end\').value+\' uur\'\n$(\'summary\').innerHTML=[fmt(total)+\' uur gepland\',count+\' dagen boven norm\',fmt(plus)+\' uur boven norm\',fmt(minus)+\' uur onder norm\'].map(v=>\'<span><strong>\'+v+\'</strong></span>\').join(\'\')\n}\nfunction showHour(n,h){key=n+\'-\'+h;let x=\'<h2>\'+days[dow(n)]+\' \'+n+\' januari</h2><p>\'+eventFor(n)+\'</p>\'\nfor(let q=h*4;q<h*4+4;q++){let people=staff(n,q);x+=\'<p><b>\'+time(q)+\'–\'+time(q+1)+\'</b> · \'+people.length+\' / norm \'+norm(n,q)+\'<br>\'+people.map(n=>esc(n)+\' (\'+money(pay(n))+\'/u\'+(wages.has(n)?\'\':\', schatting\')+\')\').join(\', \')+\'</p>\'}\n$(\'body\').innerHTML=x+($(\'view\').value===\'money\'?breakdown(n,h):\'<p>\'+compare(n,h).desc+\'</p>\');$(\'note\').value=notes[key]||\'\';$(\'detail\').showModal()}\nasync function applyNote(){\nconst k=key,v=$(\'note\').value.trim()\ntry{\nlet r=await fetch(\'?bezetting=1\',{method:\'POST\',body:new URLSearchParams({csrf:\'__CSRF__\',op:\'notitie\',k,v})})\nif(!r.ok||await r.text()!==\'OK\')throw Error()\nnotes[k]=v;$(\'detail\').close();render()\n}catch{alert(\'Niet opgeslagen. Controleer je verbinding en meld je zo nodig opnieuw aan.\')}\n}\n$(\'rate\').oninput=render;document.querySelectorAll(\'input,select\').forEach(x=>x.onchange=render);render()\n</script></html>\n'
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
def app(e,start):
    def reply(body='',status='200 OK',extra=None):
        start(status,[('Content-Type','text/html; charset=utf-8'),('Cache-Control','no-store'),('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; form-action 'self'; base-uri 'none'")]+(extra or []))
        return [(style+body).encode()]
    host=e.get('HTTP_HOST','')
    if e.get('REMOTE_ADDR')!='172.30.32.2':return reply('Ongeldig adres','403 Forbidden')
    if e.get('PATH_INFO')=='/import-lonen':return import_wages(e,start)
    c=SimpleCookie(e.get('HTTP_COOKIE',''))
    sid=c['toren'].value if 'toren' in c else ''
    user,admin,end=sessions.get(sid,('',0,0))
    now=time.time()
    if now>end:user,admin='',0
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
        payload=json.dumps({'wages':dict(q('select name,cents from jan_wages')),'history':HIST,'stats':comparison(),'events':EVENTS,'notes':dict(q('select k,v from jan27_notes'))}).replace('<',r'\u003c')
        return send(JAN.replace('__CSRF__',csrf).replace('__STATE__',payload).replace('__LIVE__',live(),1),mime='text/html')
    msg=''
    def redirect(token=None):
        headers=[('Location','?week='+str(m))]
        if token is not None:headers.append(('Set-Cookie','toren='+token+'; HttpOnly; SameSite=Strict'))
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
                if row and secrets.compare_digest(row[1],digest(f['p'],row[0])):
                    token=secrets.token_urlsafe(32)
                    sessions[token]=(n,row[2],now+28800)
                    if row[2]:m=date(2026,12,28)
                    return redirect(token)
                failures.append(now)
                msg='Naam of wachtwoord klopt niet.'
            elif user:
                with db:
                    if op=='exit':
                        sessions.pop(sid,None)
                        return redirect('')
                    elif op=='add' and admin:add(n,f['p'])
                    elif op=='delete' and admin:q('delete from shifts where id=?',(int(f['id']),))
                    elif op in ('away','free','plan','edit'):
                        d=date.fromisoformat(f['d'])
                        if not 2000<=d.year<=2100:raise ValueError
                        m=d-timedelta(days=d.weekday())
                        if op=='away':q('insert or ignore into away values(?,?)',(user,str(d)))
                        elif op=='free':q('delete from away where name=? and d=?',(user,str(d)))
                        elif admin:
                            a,b=f['a'],f['b']
                            key=int(f['id']) if op=='edit' else -1
                            if key!=-1 and not q('select 1 from shifts where id=?',(key,)).fetchone():raise ValueError
                            for t in (a,b):
                                if time.strftime('%H:%M',time.strptime(t,'%H:%M'))!=t:raise ValueError
                            if a>=b or any(int(t[3:])%15 for t in (a,b)) or not q('select 1 from people where name=? union select 1 from roster_names where name=?',(n,n)).fetchone():raise ValueError
                            if q('select 1 from shifts where name=? and d=? and a<? and b>? and id<>?',(n,str(d),b,a,key)).fetchone() or q('select 1 from away where name=? and d=?',(n,str(d))).fetchone():
                                msg='Deze medewerker is verhinderd of heeft al een overlappende dienst.'
                            elif key!=-1:q("update shifts set name=?,d=?,a=?,b=?,role='Lunchroom' where id=?",(n,str(d),a,b,key))
                            else:q("insert into shifts(name,d,a,b,role) values(?,?,?,?,'Lunchroom')",(n,str(d),a,b))
                        else:raise ValueError
                    else:raise ValueError
                if not msg:return redirect()
        except (ValueError,KeyError,sqlite3.IntegrityError):msg='Controleer de invoer, tijden en eventuele dubbele naam.'
    out='<p>'+msg+'</p>' if msg else ''
    def form(op,fields,button):
        return f'<form method=post><input type=hidden name=csrf value="{csrf}"><input type=hidden name=op value="{op}">{fields}<button>{button}</button></form>'
    creds='<label>Naam<input required maxlength=40 name=n></label><label>Wachtwoord · minimaal 12 tekens<input type=password required minlength=12 name=p></label>'
    if not user:return reply(out+'<section><h2>Inloggen</h2>'+form('login',creds,'Inloggen')+'</section>')
    out+=f'<section>{h(user)} · '+('Planner' if admin else 'Mijn diensten')+form('exit','','Uitloggen')+'</section>'
    if admin:
        out+='<section><h2>Lunchroom · januari 2027</h2><nav><a href="?bezetting=1">Maandoverzicht · bezetting en afwijkingen</a>'
        for first,last in [(2,3),(5,10),(12,17),(19,24),(26,31)]:
            out+=f'<a href="?week=2027-01-{first:02}">{first}–{last} jan</a>'
        out+='</nav><p>Voorlopige diensten · opties tellen niet mee. Wijzigingen worden direct bewaard. De uurbezetting volgt bij opnieuw openen.</p></section>'
        if not SEED:out+='<p>Geen roosterbestand geladen.</p>'
        elif not q("select 1 from imports where source='jan27'").fetchone():out+='<p>Januari niet geïmporteerd wegens bestaande diensten of een gelijknamig account. Controleer de planning.</p>' 
    out+=f'<h2>Week {m.isocalendar()[1]} · {m:%d-%m-%Y}</h2><nav><a href="?week={m-timedelta(days=7)}">← Vorige</a><a href="?week={date.today()}">Vandaag</a><a href="?week={m+timedelta(days=7)}">Volgende →</a></nav>'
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
        if not rows:out+='<main>Geen diensten</main>'
        for key,n,a,b,role in rows:
            total+=int(b[:2])*60+int(b[3:])-int(a[:2])*60-int(a[3:])
            out+=f'<main>{a} – {b} &nbsp; <b>{h(n)}</b> · {h(role)} '+('⚠ Verhinderd ' if n in away else '')
            if admin:
                choices=opts.replace('<option>'+h(n)+'</option>','<option selected>'+h(n)+'</option>')
                out+='<details><summary>Dienst wijzigen of overdragen</summary>'+form('edit',f'<input type=hidden name=id value={key}><label>Naam<select name=n>{choices}</select></label><label>Dag<input name=d type=date value="{d}" required></label><label>Van<input type=time step=900 name=a value="{a}" required></label><label>Tot<input type=time step=900 name=b value="{b}" required></label>','Opslaan')+'</details>'
            if admin:out+=f'<details><summary>Verwijderen</summary>'+form('delete',f'<input type=hidden name=id value={key}>','Dienst verwijderen')+'</details>'
            out+='</main>'
        out+=form('free' if user in away else 'away',f'<input type=hidden name=d value={d}>','Verhindering intrekken' if user in away else 'Ik kan deze dag niet')+'</div></article>'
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
    with make_server('0.0.0.0',8099,app,handler_class=Quiet) as server:
        server.serve_forever()
