// Browser retains the original file. Only the local Rust service evaluates expressions.
let sourceBlob, generation=0, revision=0, debounce, groups=[], fields=[], draftTree;
const cache=new Map(), applied={}, recent=[];
const activeScopes=()=>['global',listing?'packets':'overview'];
const scopeKey=()=>$('scope').value==='global'?'global':activeScopes()[1];
const localQuery=m=>m.query||(m.proto?'protocol == '+m.proto:'');
const labels={global:'Все',packets:'Пакеты',overview:'Обзор'};
function demoPcap(data){
 const bytes=new Uint8Array(24+data.reduce((n,r)=>n+16+r[7],0)),v=new DataView(bytes.buffer);
 const put=(i,x)=>v.setUint32(i,x,true);
 put(0,0xa1b23c4d);put(4,0x40002);put(16,65535);put(20,1);
 let i=24;
 for(const r of data){
  put(i,Math.floor(r[0]));put(i+4,Math.floor((r[0]%1)*1e9));put(i+8,r[7]);put(i+12,r[6]);
  bytes.set(sampleFrame(r),i+16);i+=16+r[7]
 }
 return new Blob([bytes])
}
function resetSource(){
 generation++;cache.clear();sourceBlob=captureFile;
 for(const k of Object.keys(applied))delete applied[k];
 range=null;syncEditor();filter()
}
async function evaluateQuery(q){
 if(cache.get(q)?.error)cache.delete(q);
 if(cache.has(q))return cache.get(q);
 const epoch=generation;
 sourceBlob??=demoPcap(rows);
 const data=sourceBlob,header=JSON.stringify(q)+'\n';
 const promise=(async()=>{
  if(data.size>8*1024*1024)await request('/filter',header);
  return request('/filter',new Blob([header,data]))
 })().then(({tree,ids})=>{
  const mask=new Uint8Array(rows.length+1);
  for(const id of ids)mask[id]=1;
  return {tree,mask,q}
 });
 cache.set(q,promise);
 try{
  const result=await promise;
  if(epoch===generation){
   cache.set(q,result);
   for(const [key,value] of cache){
    if(cache.size<=32)break;
    if(value.mask&&!items.some(m=>localQuery(m)===key))cache.delete(key)
   }
  }
  return result
 }catch(e){if(epoch===generation)cache.delete(q);throw e}
}
function widgetData(m){
 const q=localQuery(m);
 if(!q)return selected;
 const hit=cache.get(q);
 if(hit?.mask)return selected.filter(r=>hit.mask[r.id]);
 if(!hit){
  const epoch=generation;
  evaluateQuery(q).then(()=>{if(epoch===generation&&!listing)render()}).catch(e=>{
   if(epoch===generation){cache.set(q,{error:true});notice('Фильтр виджета «'+m.title+'» — '+e.message)}
  })
 }
 return []
}
function clearFilters(){
 for(const key of activeScopes())delete applied[key];
 range=null;syncEditor();filter()
}
function switchTab(next){listing=next;syncEditor();filter()}
function feedback(msg='',error=false){
 const el=$('feedback');el.hidden=!msg;el.textContent=msg;el.classList.toggle('danger',error);
 $('query').setAttribute('aria-invalid',String(error))
}
function syncEditor(){
 revision++;clearTimeout(debounce);
 const current=applied[scopeKey()];
 $('query').value=current?.q||'';$('suggest').hidden=true;
 highlight();feedback();setTree(current?.tree)
}
function setQuery(q){$('query').value=q;submitQuery(true)}
async function submitQuery(apply,fromBuilder=false){
 highlight();
 clearTimeout(debounce);
 const id=++revision,q=$('query').value.trim(),key=scopeKey();
 $('suggest').hidden=true;
 try{
  if(q&&apply)feedback('Поиск…');
  const result=!q?null:apply?await evaluateQuery(q):await request('/filter',JSON.stringify(q)+'\n');
  if(id!==revision)return;
  if(apply&&$('inspect').open)$('inspect').close();
  if(!fromBuilder)setTree(result?.tree);
  feedback(!apply&&q!==(applied[key]?.q||'')?'Запрос изменён · нажмите Enter или «Применить»':'');
  if(!apply)return;
  applied[key]=result;
  if(q&&recent[0]!==q){
   if(recent.includes(q))recent.splice(recent.indexOf(q),1);
   recent.unshift(q);recent.splice(12);
   if(state.keepHistory)preferences({history:[...recent]});
   if(!$('shelf').hidden)library()
  }
  filter()
 }catch(e){if(id===revision)feedback(e.message,true)}
}
function editQuery(fromBuilder=false){
 highlight();
 revision++;clearTimeout(debounce);
 feedback('Запрос изменён');
 debounce=setTimeout(()=>submitQuery($('auto').checked,fromBuilder),350)
}
function printNode(n){
 if(n.children)return n.children.map(x=>x.children?'('+printNode(x)+')':printNode(x)).join(n.op==='and'?' && ':' || ');
 if(n.child)return '!('+printNode(n.child)+')';
 return n.op==='exists'?'exists '+n.field:n.field+' '+n.op+' '+n.value
}
function button(label,fn,title=''){
 const el=document.createElement('button');el.type='button';el.textContent=label;el.onclick=fn;el.title=title;return el
}
function paintChips(){
 const root=$('chips');root.replaceChildren();
 for(const k of activeScopes()){
  const tree=applied[k]?.tree;if(!tree)continue;
  const nodes=tree.op==='and'?tree.children:[tree];
  nodes.forEach((node,i)=>{
   const q=printNode(node);
   const chip=button(labels[k]+' · '+q+'  ×',()=>{
    $('scope').value=k==='global'?'global':'tab';
    setQuery(nodes.filter((_,j)=>i!==j).map(n=>'('+printNode(n)+')').join(' && '))
   },'Убрать условие «'+q+'»');
   root.append(chip)
  })
 }
}
function setTree(t){
 draftTree=structuredClone(t?.children?t:{op:'and',children:t?[t]:[]});
 if(!$('builder').hidden)drawBuilder()
}
function drawBuilder(){
 const root=$('builder');root.replaceChildren();
 function select(values,current,change,label){
  const el=document.createElement('select');el.setAttribute('aria-label',label);
  for(const [v,l] of Object.entries(values))el.add(new Option(l,v,false,current===v));
  el.onchange=()=>{change(el.value);update(true)};return el
 }
 function update(redraw){
  $('query').value=printNode(draftTree);editQuery(true);if(redraw)drawBuilder()
 }
 function groupView(g,depth){
  const box=document.createElement('div');box.className='qgroup';
  const actions=document.createElement('div');actions.className='qline';
  const condition=()=>({field:'protocol',op:'==',value:'TCP'});
  actions.append(select({and:'И · все условия',or:'ИЛИ · любое'},g.op,x=>g.op=x,'Логика группы'),
   button('+ Условие',()=>{g.children.push(condition());update(true)}));
  if(depth<8)actions.append(button('+ Группа',()=>{g.children.push({op:'or',children:[condition()]});update(true)}));
  box.append(actions);
  g.children.forEach((item,i)=>{
   while(item.child?.child){item=item.child.child;g.children[i]=item}
   const n=item.child||item,row=document.createElement('div');row.className='qline';
   const neg=button('НЕ',()=>{g.children[i]=item.child?n:{op:'not',child:n};update(true)},'Отрицание');
   neg.setAttribute('aria-pressed',String(!!item.child));row.append(neg);
   if(n.children)row.append(groupView(n,depth+1));
   else{
    const kind=groups.findIndex(list=>list.includes(n.field));
    const ops=kind===3?['exists']:['==','!=','in','exists',...(kind===0?['>','>=','<','<=','between']:kind===2?['contains','matches']:[])];
    row.append(select(Object.fromEntries(fields.map(f=>[f,f])),n.field,x=>{
     n.field=x;const type=groups.findIndex(a=>a.includes(x));
     n.op=type===3?'exists':'==';n.value=['0','192.168.1.1',x==='protocol'?'TCP':'""',''][type]
    },'Поле'),select(Object.fromEntries(ops.map(o=>[o,o])),n.op,x=>{
     n.op=x;if(x!=='in'&&n.value.startsWith('['))n.value=n.value.slice(1,-1).split(',')[0];
     if(x!=='between'&&kind===0)n.value=n.value.split('..')[0];
     if(!n.value)n.value=['0','192.168.1.1','TCP'][kind];
     if(x==='in')n.value='['+n.value+']';if(x==='between')n.value='0..1500'
    },'Оператор'));
    if(n.op!=='exists'){
     const v=document.createElement('input');v.value=n.value;v.placeholder='Значение';v.setAttribute('aria-label','Значение');
     v.oninput=()=>{n.value=v.value;update(false)};row.append(v)
    }
   }
   row.append(button('×',()=>{g.children.splice(i,1);prune(draftTree);update(true)},'Удалить условие'));box.append(row)
  });
  return box
 }
 function prune(g){g.children=g.children.filter(item=>{const n=item.child||item;if(!n.children)return true;prune(n);return n.children.length})}
 root.append(groupView(draftTree,0));
 const hint=document.createElement('small');hint.textContent='Список [80, 443]  ·  Сеть 192.168.1.0/24  ·  Диапазон 100..1500  ·  Текст "NetScope demo"  ·  Время в секундах Unix';root.append(hint)
}
function highlight(){
 const input=$('query'),line=$('syntax');
 line.replaceChildren();
 for(const token of input.value.match(/"(?:\\.|[^"\\])*"?|[\w.:/]+|\s+|./gu)||[]){
  const span=document.createElement('span');
  const word=token.toLowerCase();
  span.className=fields.includes(word)?'qfield':/^(and|or|not|between|contains|in|matches|exists|[!&|<>=])$/.test(word)?'qop':'';
  span.textContent=token;line.append(span)
 }
 line.scrollLeft=input.scrollLeft
}
function suggest(){
 const input=$('query'),prefix=input.value.slice(0,input.selectionStart),s=$('suggest');
 const word=prefix.match(/[a-z][a-z0-9._]*$/i)?.[0]||'';
 const choices=fields.filter(f=>f.startsWith(word.toLowerCase())&&f!==word).slice(0,7);
 s.hidden=!word||!choices.length||prefix.split('"').length%2===0;
 s.replaceChildren(...choices.map(f=>button(f,()=>{
  input.setRangeText(f+' ',prefix.length-word.length,prefix.length,'end');input.focus();s.hidden=true;editQuery()
 })))
}
async function preferences(changes){
 try{await persist({...state,...changes});if(!$('shelf').hidden)library()}catch(e){notice(e.message)}
}
function library(){
 const root=$('shelf'),saved=state.favorites||{};
 const name=document.createElement('input');name.placeholder='Название фильтра';name.maxLength=42;
 const save=button('★ Сохранить',async()=>{
  const key=name.value.trim(),q=$('query').value.trim();
  if(!key||!q)return notice('Введите запрос и название');
  if(Object.hasOwn(saved,key))return notice('Такое название уже есть');
  try{await request('/filter',JSON.stringify(q)+'\n');await preferences({favorites:{...saved,[key]:q}})}catch(e){feedback(e.message,true)}
 });
 root.replaceChildren(name,save);
 function section(label,entries,remove=false){
  const line=document.createElement('div');line.className='qline';line.append(label);
  for(const [title,q] of Object.entries(entries)){
   line.append(button(title,()=>{root.hidden=true;setQuery(q)},q));
   if(remove)line.append(button('×',()=>{const copy={...saved};delete copy[title];preferences({favorites:copy})},'Удалить '+title))
  }
  root.append(line)
 }
 if(Object.keys(saved).length)section('Избранное',saved,true);
 section('Примеры',{'TCP · начало соединения':'tcp.flags.syn == 1 && tcp.flags.ack == 0','Крупные кадры':'frame.len > 1000','Порты 80 и 443':'tcp.port in [80, 443]','Усечённые':'frame.truncated == 1','Текст демо':'payload contains "NetScope"'});
 const remember=document.createElement('label'),check=document.createElement('input');
 remember.className='qline';check.type='checkbox';check.checked=!!state.keepHistory;
 check.onchange=()=>preferences({keepHistory:check.checked,history:check.checked?[...recent]:[]});
 remember.append(check,'Хранить последние 12 запросов в SQLite, включая текст поиска');root.append(remember);
 if(recent.length){
  section(state.keepHistory?'История':'История этой сессии',Object.fromEntries(recent.map(q=>[q,q])));
  root.append(button('Очистить историю',()=>{recent.splice(0);if(state.keepHistory)preferences({history:[]});else library()}))
 }
}
async function initFilters(){
 groups=(await request('/fields')).map(g=>g.split(' '));fields=groups.flat();
 $('fields').replaceChildren(...fields.map(f=>new Option(f,f)));
 if(state.keepHistory&&Array.isArray(state.history))recent.push(...state.history.filter(q=>typeof q==='string').slice(0,12));
 $('auto').checked=state.auto!==false;
 $('auto').onchange=()=>{preferences({auto:$('auto').checked});editQuery()};
 $('scope').onchange=syncEditor;
 $('query').onscroll=()=>{$('syntax').scrollLeft=$('query').scrollLeft};
 $('query').oninput=()=>{suggest();editQuery()};
 $('query').onkeydown=e=>{
  if(e.key==='Enter'){e.preventDefault();submitQuery(true)}
  if(e.key==='Escape')$('suggest').hidden=true;
  if(e.key==='Tab'&&!$('suggest').hidden){e.preventDefault();$('suggest').firstChild.click()}
 };
 $('apply').onclick=()=>submitQuery(true);
 $('build').onclick=()=>{
  const el=$('builder');el.hidden=!el.hidden;
  $('build').setAttribute('aria-expanded',String(!el.hidden));
  if(!el.hidden){drawBuilder();submitQuery($('auto').checked)}
 };
 $('library').onclick=()=>{library();$('shelf').hidden=!$('shelf').hidden};
 document.addEventListener('pointerdown',e=>{if(!e.target.closest('#editor'))$('suggest').hidden=true})
}

function flowQuery(r){
 if(!r?.flow)return '';
 const endpoint=(i,side)=>'ip.'+side+' == '+r[i]+(r[i+2]!=null?' && '+side+'port == '+r[i+2]:'');
 return 'protocol == '+r[1]+' && (('+endpoint(2,'src')+' && '+endpoint(3,'dst')+') || ('+endpoint(3,'src')+' && '+endpoint(2,'dst')+'))'
}
let menu;
function menuFor(e,choices,r){
 if(!choices.length&&!flowQuery(r))return;
 e.preventDefault();e.stopPropagation();menu?.remove();
 const panel=$('inspect'),parent=panel.open?panel:document.body;
 menu=document.createElement('div');menu.id='filterMenu';
 const run=q=>{menu.remove();if(panel.open)panel.close();setQuery(q)};
 const copy=async value=>{try{await navigator.clipboard.writeText(value);menu.remove()}catch{menu.textContent='Копирование недоступно'}};
 const select=document.createElement('select');select.setAttribute('aria-label','Условие фильтра');
 for(const [label,q] of choices)select.add(new Option(label+' · '+q,q));
 const prior=applied[scopeKey()]?.q;
 if(choices.length){
  menu.append(select,button('Применить · '+labels[scopeKey()],()=>run(select.value)),
   button('Исключить',()=>run((prior?'('+prior+') && ':'')+'!('+select.value+')')));
  if(prior)for(const op of ['AND','OR'])menu.append(button('Добавить через '+op,()=>run('('+prior+') '+op+' ('+select.value+')')));
  menu.append(button('Копировать значение',()=>copy(choices[select.selectedIndex][2]??select.value.split(' == ').at(-1))),
   button('Копировать запрос',()=>copy(select.value)))
 }
 if(flowQuery(r))menu.append(button('Показать поток ↔',()=>run(flowQuery(r))));
 parent.append(menu);
 const rect=menu.getBoundingClientRect();
 menu.style.left=Math.max(4,Math.min(innerWidth-rect.width-8,e.clientX))+'px';
 menu.style.top=Math.max(4,Math.min(innerHeight-rect.height-8,e.clientY))+'px';
 menu.querySelector('select,button').focus()
}
function inspectMenu(e,l,j,b,r){
 const name=l.name.toLowerCase(),f=l.fields[j],field=f?.name;
 const type=name.startsWith('ethernet')?'eth':name.includes('vlan')?'vlan':name;
 const choices=[];
 const add=(key,value)=>choices.push([key,key+' == '+value,String(value)]);
 if(f&&f.value!=='Неполное поле'){
  const prefix=type==='ipv4'?'ip':type==='icmpv6'?'icmp':type;
  const suffix={'MAC отправителя':'src','MAC получателя':'dst','IP отправителя':'src','IP получателя':'dst','Источник':'src','Назначение':'dst','Порт источника':'srcport','Порт назначения':'dstport','Номер последовательности':'seq','Подтверждение':'ack','Окно':'window','Длина UDP':'length','Тип':'type','Код':'code','Операция':'opcode','TTL':'ttl','Длина пакета':'len','Идентификатор':'id','Смещение фрагмента':'frag_offset','Длина заголовка':'hdr_len','Длина данных':'plen','Следующий заголовок':'next','Протокол':'proto','VLAN ID':'id','Приоритет':'priority','EtherType / длина':'type','Лимит переходов':'hlim'}[field];
  const key=prefix+'.'+suffix;
  if(fields.includes(key)){
   let value=f.value;
   if(key==='arp.opcode')value=b[f.start]*256+b[f.start+1];
   if(['ip.proto','ipv6.next'].includes(key))value=b[f.start];
   add(key,String(value).replace(' Б',''))
  }
  if(field==='Флаги'&&type==='tcp'){
   add('tcp.flags',b[f.start]);
   ['fin','syn','rst','psh','ack','urg','ece','cwr'].forEach((flag,i)=>add('tcp.flags.'+flag,(b[f.start]>>i)&1))
  }
  if(field==='Флаги'&&type==='ipv4'){add('ip.flags.df',(b[f.start]>>6)&1);add('ip.flags.mf',(b[f.start]>>5)&1)}
 }
 if(groups[3].includes(type))choices.push(['Слой','exists '+type,type]);
 if(name==='полезная нагрузка'||name==='данные icmp'){
  add('payload.len',l.end-l.start);
  const bytes=Array.from(b.slice(l.start,Math.min(l.end,l.start+12)),v=>v.toString(16).padStart(2,'0')).join(' ');
  choices.push(['Начало данных','payload.hex contains "'+bytes+'"',bytes])
 }
 add('frame.number',r.id);menuFor(e,choices,r)
}
if(typeof document!=='undefined'){
 document.addEventListener('contextmenu',e=>{
  const target=e.target.closest('[data-record], [data-proto], [data-ip]');if(!target)return;
  const tr=target.closest('[data-record]'),r=tr?rows[+tr.dataset.record-1]:null;
  const choices=[],add=(k,v)=>choices.push([k,k+' == '+v,String(v)]);
  if(target.dataset.proto)add('protocol',target.dataset.proto);
  if(target.dataset.ip){
   const ip=target.dataset.ip;add('ip.addr',ip);
   if(r){
    const src=target.cellIndex===(tr.dataset.frame?2:0),port=r[src?4:5];
    add(src?'ip.src':'ip.dst',ip);
    if(port!=null){add('port',port);add(src?'srcport':'dstport',port)}
   }
  }
  if(r){
   if(tr.dataset.frame){
    const col=e.target.closest('td')?.cellIndex;
    if(col===5)add('frame.cap_len',r[7]);
    if(col===6)add('frame.len',r[6]);
    add('frame.number',r.id)
   }
   if(!target.dataset.proto)add('protocol',r[1])
  }
  menuFor(e,choices,r)
 });
 document.addEventListener('pointerdown',e=>{if(menu&&!menu.contains(e.target))menu.remove()});
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&menu?.isConnected){menu.remove();e.preventDefault()}},true)
}
if(typeof module!=='undefined')module.exports={printNode,flowQuery,demoPcap};
