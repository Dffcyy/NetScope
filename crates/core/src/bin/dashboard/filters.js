// Browser retains the original file. Only the local Rust service evaluates expressions.
let sourceBlob, generation=0, revision=0, debounce, groups=[], fields=[], draftTree;
const cache=new Map(), applied={}, recent=[];
const activeScopes=()=>['global',listing?'packets':'overview'];
const scopeKey=()=>$('scope').value==='global'?'global':activeScopes()[1];
const localQuery=m=>m.query||(m.proto?'protocol == '+m.proto:'');
const labels={global:'Все',packets:'Пакеты',overview:'Обзор'};
function resetSource(){
 generation++;cache.clear();sourceBlob=captureFile;
 for(const k of Object.keys(applied))delete applied[k];
 range=null;syncEditor();filter()
}
async function evaluateQuery(q){
 if(cache.get(q)?.error)cache.delete(q);
 if(cache.has(q))return cache.get(q);
 const epoch=generation;
 if(!sourceBlob)throw Error("Откройте запись");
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
 $('query').value=current?.q||'';closeSuggestions();
 highlight();feedback();setTree(current?.tree)
}
function setQuery(q){closeSuggestions();$('query').value=q;submitQuery(true)}
async function submitQuery(apply,fromBuilder=false){
 highlight();
 clearTimeout(debounce);
 const id=++revision,q=$('query').value.trim(),key=scopeKey();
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
const foldedGroups=new WeakSet();
function conditionCount(node){
 if(node.child)return conditionCount(node.child);
 return node.children?node.children.reduce((sum,n)=>sum+conditionCount(n),0):1
}
function setTree(t){
 if(draftTree&&printNode(draftTree)===printNode(t||{children:[]}))return;
 const folded=new Set();
 function visit(n,fn){
  if(n.child)return visit(n.child,fn);
  if(n.children){fn(n);n.children.forEach(child=>visit(child,fn))}
 }
 if(draftTree)visit(draftTree,n=>{if(foldedGroups.has(n))folded.add(printNode(n))});
 draftTree=structuredClone(t?.children?t:{op:'and',children:t?[t]:[]});
 if(folded.size)visit(draftTree,n=>{if(folded.has(printNode(n)))foldedGroups.add(n)});
 if(!$('builder').hidden)drawBuilder()
}
const fieldNames={
 'frame.protocol':'Протокол в таблице','dns.id':'DNS · ID транзакции','dns.response':'DNS · ответ','dns.opcode':'DNS · операция','dns.rcode':'DNS · код ответа','dns.query':'DNS · запрошенное имя','dns.questions':'DNS · число вопросов','dns.answers':'DNS · число ответов','dns.qtype':'DNS · код типа запроса','dns.qtype_name':'DNS · тип запроса','dns.name':'DNS · имя записи','dns.type':'DNS · тип записи','dns.ttl':'DNS · TTL, с','dns.a':'DNS · адрес IPv4','dns.aaaa':'DNS · адрес IPv6',
 'http.method':'HTTP · метод','http.uri':'HTTP · URI','http.version':'HTTP · версия','http.status':'HTTP · код ответа','http.host':'HTTP · узел','http.content_type':'HTTP · тип содержимого','http.content_length':'HTTP · длина тела','http.user_agent':'HTTP · User-Agent',
 'tls.sni':'TLS · имя сервера (SNI)','tls.version':'TLS · версия в Hello','tls.cipher':'TLS · набор шифров','tls.alpn':'TLS · ALPN','tls.record.type':'TLS · тип записи','tls.record.version':'TLS · версия записи','tls.record.length':'TLS · длина записи','tls.handshake.type':'TLS · тип рукопожатия',
 'dhcp.hostname':'DHCP · имя узла','dhcp.yiaddr':'DHCP · адрес клиента','dhcp.type':'DHCP · тип сообщения','dhcp.server':'DHCP · сервер','ntp.mode':'NTP · режим','ssh.banner':'SSH · идентификатор','quic.version':'QUIC · версия',
 'ip.flags.df':'IPv4 · флаг DF','ip.flags.mf':'IPv4 · флаг MF',
 protocol:'Протокол',port:'Любой порт',srcport:'Порт источника',dstport:'Порт назначения',
 'frame.number':'Номер кадра','frame.len':'Размер кадра, Б','frame.cap_len':'Сохранено, Б','frame.time':'Время Unix, с','frame.truncated':'Кадр усечён',
 'ip.src':'IP источника','ip.dst':'IP назначения','ip.addr':'Любой IP','ip.version':'Версия IP','ip.ttl':'TTL','ip.proto':'Протокол IP','ip.len':'Размер пакета, Б','ip.id':'Идентификатор','ip.hdr_len':'Заголовок, Б','ip.frag_offset':'Смещение фрагмента',
 'eth.src':'MAC источника','eth.dst':'MAC назначения','eth.addr':'Любой MAC','eth.type':'EtherType',
 'vlan.id':'Номер VLAN','vlan.priority':'Приоритет VLAN','ipv6.hlim':'Лимит переходов','ipv6.plen':'Длина данных','ipv6.next':'Следующий заголовок',
 'tcp.seq':'Номер последовательности','tcp.ack':'Подтверждение','tcp.window':'Окно TCP','tcp.flags':'Флаги TCP','udp.length':'Длина UDP',
 'icmp.type':'Тип ICMP','icmp.code':'Код ICMP','arp.opcode':'Операция ARP',
 payload:'Текст нагрузки','payload.hex':'Байты нагрузки','payload.len':'Размер нагрузки, Б'
};
const opNames={'==':'равно','!=':'не равно','>':'больше','<':'меньше','>=':'не меньше','<=':'не больше',in:'в списке / сети',between:'в диапазоне',exists:'присутствует',contains:'содержит',matches:'по регулярному выражению'};
function fieldTitle(f){
 const [prefix,key,flag]=f.split('.');
 if(fieldNames[f])return fieldNames[f];
 if(flag)return prefix.toUpperCase()+' · флаг '+flag.toUpperCase();
 if(!key)return prefix.toUpperCase();
 return fieldNames[f]||prefix.toUpperCase()+' · '+(fieldNames[key]||{src:'Источник',dst:'Назначение',addr:'Любой адрес'}[key]||key)
}
function drawBuilder(){
 const root=$('builder'),scroll=root.scrollTop;root.replaceChildren();
 function el(tag,cls,text){
  const node=document.createElement(tag);node.className=cls;if(text)node.textContent=text;return node
 }
 function update(redraw=true){
  $('query').value=printNode(draftTree);editQuery(true);if(redraw)drawBuilder()
 }
 function fieldPicker(n,kind){
  const pick=el('select','qfieldpick');pick.setAttribute('aria-label','Поле');pick.title=n.field;
  const common=['protocol','ip.src','ip.dst','ip.addr','port','srcport','dstport','frame.len','payload'];
  const sections=new Map();
  for(const key of [...new Set([...common,...fields])]){
   const section=common.includes(key)?'Основные':groups[3].includes(key)?'Наличие слоя':({frame:'Кадр',eth:'Ethernet',payload:'Полезная нагрузка'})[key.split('.')[0]]||key.split('.')[0].toUpperCase();
   if(!sections.has(section)){
    const group=document.createElement('optgroup');group.label=section;pick.append(group);sections.set(section,group)
   }
   sections.get(section).append(new Option(fieldTitle(key),key,false,key===n.field))
  }
  pick.onchange=()=>{
   const key=pick.value,type=groups.findIndex(a=>a.includes(key));
   if(type!==kind||type===2){
    n.op=type===3?'exists':key==='payload'||key==='payload.hex'?'contains':'==';
    n.value=['0','192.168.1.1',key==='protocol'?'TCP':'""',''][type]
   }
   n.field=key;update()
  };
  return pick
 }
 function conditionView(n){
  const row=el('div','qcondition'),kind=groups.findIndex(list=>list.includes(n.field));
  const ops=kind===3?['exists']:['==','!=','in','exists',...(kind===0?['>','>=','<','<=','between']:kind===2?['contains','matches']:[])];
  const op=el('select','qoperator');op.setAttribute('aria-label','Сравнение');
  for(const key of ops)op.add(new Option(key==='in'&&kind!==1?'в списке':opNames[key],key,false,n.op===key));
  op.onchange=()=>{
   const x=op.value;
   if(n.op==='in'&&n.value.startsWith('['))n.value=n.value.slice(1,-1).split(',')[0];
   if(n.op==='between')n.value=n.value.split('..')[0];
   if(!n.value)n.value=['0','192.168.1.1',n.field==='protocol'?'TCP':'""'][kind];
   if(x==='in')n.value='['+n.value+']';
   if(x==='between')n.value='0..1500';
   n.op=x;update()
  };
  row.append(fieldPicker(n,kind),op);
  if(n.op==='exists'){op.disabled=kind===3;return row}
  const value=el('div','qvalue'),input=el('input','');
  input.setAttribute('aria-label','Значение');input.value=n.value;
  input.oninput=()=>{n.value=input.value;update(false)};
  value.append(input);
  const hint=n.op==='in'?(kind===1?'[192.168.1.1, 10.0.0.2] или 192.168.1.0/24':'Список в квадратных скобках, например [80, 443]'):
   n.op==='between'?'От и до включительно, например 100..1500':
   n.field==='payload.hex'?'Например "4e 65 74"':n.field==='payload'?'Текст в кавычках, например "NetScope"':
   n.field.includes('.flags.')||n.field==='frame.truncated'?'1 — да, 0 — нет':'';
  if(hint)value.append(el('small','',hint));
  row.append(value);return row
 }
 function groupView(g,path,controls){
  const box=el('section','qgroup');
  const head=el('div','qhead'),logic=el('div','qlogic');
  const body=el('div','qbody'),foot=el('div','qfoot');
  if(path){
   const toggle=button('Группа '+path,()=>fold(!foldedGroups.has(g)));
   toggle.className='qfold';
   toggle.append(el('span','qcount',String(conditionCount(g))));
   body.id='conditions-'+path;foot.id='actions-'+path;
   toggle.setAttribute('aria-controls',body.id+' '+foot.id);
   function fold(closed){
    if(closed)foldedGroups.add(g);else foldedGroups.delete(g);
    body.hidden=foot.hidden=closed;
    box.classList.toggle('qclosed',closed);
    toggle.setAttribute('aria-expanded',String(!closed));
    toggle.title=(closed?'Развернуть':'Свернуть')+' группу '+path+' · условий '+conditionCount(g);
    toggle.setAttribute('aria-label',toggle.title)
   }
   fold(foldedGroups.has(g));head.append(toggle)
  }else head.append(el('strong','','Показывать пакеты, где'));
  for(const [op,title] of [['and','Все условия'],['or','Хотя бы одно']]){
   const b=button(title,()=>{g.op=op;update()});
   b.setAttribute('aria-pressed',String(g.op===op));logic.append(b)
  }
  head.append(logic);if(controls)head.append(controls);box.append(head);
  box.append(body);
  if(!g.children.length){
   const start=el('div','qstart');
   start.append(el('span','','Начните с поля'));
   for(const [field,value] of [['protocol','TCP'],['ip.src','192.168.1.1'],['port','443'],['frame.len','1000']]){
    start.append(button(fieldTitle(field),()=>{g.children.push({field,op:field==='frame.len'?'>':'==',value});update()}))
   }
   body.append(start)
  }
  let subgroup=0;
  g.children.forEach((item,i)=>{
   while(item.child?.child){item=item.child.child;g.children[i]=item}
   const n=item.child||item;
   if(i)body.append(el('div','qjoin',g.op==='and'?'И':'ИЛИ'));
   const actions=el('div','qactions'),label=el('label','qexclude'),check=el('input','');
   check.type='checkbox';check.checked=!!item.child;
   check.onchange=()=>{g.children[i]=item.child?n:{op:'not',child:n};update()};
   label.append(check,'Исключить');
   const title=n.children?'Удалить группу':'Удалить условие';
   const remove=button('×',()=>{g.children.splice(i,1);prune(draftTree);update()},title);
   remove.setAttribute('aria-label',title);
   actions.append(label,remove);
   const row=n.children?groupView(n,(path?path+'.':'')+(++subgroup),actions):conditionView(n);
   if(!n.children)row.append(actions);
   if(item.child)row.classList.add('qexcluded');
   body.append(row)
  });
  const condition=()=>({field:'protocol',op:'==',value:'TCP'});
  foot.append(button('+ Условие',()=>{g.children.push(condition());update()}));
  if(!path||path.split('.').length<8)foot.append(button('+ Группа',()=>{g.children.push({op:'or',children:[condition()]});update()}));
  box.append(foot);return box
 }
 function prune(g){g.children=g.children.filter(item=>{const n=item.child||item;if(!n.children)return true;prune(n);return n.children.length})}
 root.append(groupView(draftTree,''));root.scrollTop=scroll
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
function fieldSuggestions(text,caret,available){
 const prefix=text.slice(0,caret);
 const word=prefix.match(/[a-z][a-z0-9._]*$/i)?.[0]||'';
 const start=caret-word.length,before=prefix.slice(0,start);
 // Only a field can follow a logical boundary. Never complete inside a quoted value.
 if(!word||!/(?:^|&&|\|\||!|\(|\b(?:and|or|not|exists)\s+)\s*$/i.test(before))return null;
 if(/"(?:\\.|[^"\\])*$/.test(before.replace(/"(?:\\.|[^"\\])*"/g,'')))return null;
 const end=caret+text.slice(caret).match(/^[a-z0-9._]*/i)[0].length;
 const key=word.toLowerCase(),choices=available.filter(f=>f.startsWith(key));
 if(!choices.length||(choices.length===1&&choices[0]===key&&end===caret))return null;
 return {start,end,choices,exact:choices.includes(key)}
}
let activeSuggestion=-1;
function closeSuggestions(){
 const input=$('query');
 $('suggest').hidden=true;activeSuggestion=-1;
 input.setAttribute('aria-expanded','false');input.removeAttribute('aria-activedescendant')
}
function selectSuggestion(i){
 const list=$('suggest'),items=list.children;
 activeSuggestion=(i+items.length)%items.length;
 for(const item of items)item.setAttribute('aria-selected',String(item===items[activeSuggestion]));
 const current=items[activeSuggestion];
 $('query').setAttribute('aria-activedescendant',current.id);
 if(current.offsetTop<list.scrollTop)list.scrollTop=current.offsetTop;
 else if(current.offsetTop+current.offsetHeight>list.scrollTop+list.clientHeight)list.scrollTop=current.offsetTop+current.offsetHeight-list.clientHeight
}
function suggest(){
 const input=$('query'),list=$('suggest');
 closeSuggestions();
 if(input.selectionStart!==input.selectionEnd)return;
 const match=fieldSuggestions(input.value,input.selectionStart,fields);
 if(!match)return;
 const {start,end,choices,exact}=match;
 list.replaceChildren(...choices.map((field,i)=>{
  const item=button(field,()=>{
   const space=end===input.value.length?' ':'';
   input.setRangeText(field+space,start,end,'end');
   input.focus();closeSuggestions();editQuery()
  });
  const title=document.createElement('small');title.textContent=fieldTitle(field);item.append(title);
  item.id='suggestion-'+i;item.tabIndex=-1;item.setAttribute('role','option');item.setAttribute('aria-selected','false');
  return item
 }));
 list.hidden=false;list.scrollTop=0;input.setAttribute('aria-expanded','true');
 if(!exact)selectSuggestion(0)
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
 section('Анализ протоколов',{'DNS':'dns','HTTP':'http','TLS · SNI':'exists tls.sni','DHCP':'dhcp','SSH':'ssh','QUIC':'quic'});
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
 for(const name of groups[3])if(!protocols.includes(name.toUpperCase()))protocols.push(name.toUpperCase());
 $('fields').replaceChildren(...fields.map(f=>new Option(f,f)));
 if(state.keepHistory&&Array.isArray(state.history))recent.push(...state.history.filter(q=>typeof q==='string').slice(0,12));
 $('auto').checked=state.auto!==false;
 $('auto').onchange=()=>{preferences({auto:$('auto').checked});editQuery()};
 $('scope').onchange=syncEditor;
 $('query').onscroll=()=>{$('syntax').scrollLeft=$('query').scrollLeft};
 $('query').oninput=()=>{suggest();editQuery()};
 $('suggest').onmousedown=e=>e.preventDefault();
 $('query').onblur=closeSuggestions;
 $('query').onclick=suggest;
 $('query').onkeyup=e=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(e.key))suggest()};
 $('query').onkeydown=e=>{
  if(e.isComposing)return;
  const list=$('suggest');
  if(list.hidden&&e.key==='ArrowDown'){
   suggest();
   if(!list.hidden){e.preventDefault();selectSuggestion(0);return}
  }
  if(!list.hidden){
   if(e.key==='Escape'){e.preventDefault();closeSuggestions();return}
   if(e.key==='ArrowDown'||e.key==='ArrowUp'){
    e.preventDefault();
    selectSuggestion(e.key==='ArrowDown'?activeSuggestion+1:activeSuggestion<0?-1:activeSuggestion-1);return
   }
   if((e.key==='Tab'&&!e.shiftKey)||(e.key==='Enter'&&activeSuggestion>=0)){
    e.preventDefault();list.children[Math.max(0,activeSuggestion)].click();return
   }
  }
  if(e.key==='Enter'){e.preventDefault();closeSuggestions();submitQuery(true)}
 };
 $('apply').onclick=()=>submitQuery(true);
 $('build').onclick=()=>{
  const el=$('builder');el.hidden=!el.hidden;
  $('build').setAttribute('aria-expanded',String(!el.hidden));
  if(!el.hidden){drawBuilder();submitQuery($('auto').checked)}
 };
 $('library').onclick=()=>{library();$('shelf').hidden=!$('shelf').hidden};
 document.addEventListener('pointerdown',e=>{if(!e.target.closest('#editor'))closeSuggestions()})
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
 if(f&&fields.includes(field)){
  const value=groups[2].includes(field)?JSON.stringify(f.value):f.value;
  choices.push([field,field+' == '+value,f.value])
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
  if(target.dataset.proto)add(target.closest('tr[data-record]:not([data-frame])')?'protocol':'frame.protocol',target.dataset.proto);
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
   if(!target.dataset.proto)add('protocol',r[1]);
   if(r[11]&&!target.dataset.proto)add('frame.protocol',r[11])
  }
  menuFor(e,choices,r)
 });
 document.addEventListener('pointerdown',e=>{if(menu&&!menu.contains(e.target))menu.remove()});
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&menu?.isConnected){menu.remove();e.preventDefault()}},true)
}
if(typeof module!=='undefined')module.exports={printNode,flowQuery,conditionCount,fieldSuggestions};
