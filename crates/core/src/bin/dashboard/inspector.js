// Byte offsets are relative to the first Ethernet byte, never to the PCAP header.
const hex=(n,width=2)=>n.toString(16).padStart(width,'0').toUpperCase();
function dissect(bytes){
 const layers=[],view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
 const u16=i=>view.getUint16(i),u32=i=>view.getUint32(i);
 const mac=i=>Array.from(bytes.slice(i,i+6),x=>hex(x)).join(':');
 const ip4=i=>bytes.slice(i,i+4).join('.');
 const ip6=i=>Array.from({length:8},(_,j)=>u16(i+j*2).toString(16)).join(':');
 const code=i=>'0x'+hex(u16(i),4);
 let layer,limit=bytes.length;
 const block=(name,start,length)=>{
  layer={name,start,end:Math.min(start+length,limit),fields:[]};
  layers.push(layer)
 };
 const field=(name,start,length,read)=>{
  if(start>=layer.end)return;
  const end=Math.min(start+length,layer.end);
  layer.fields.push({name,start,end,value:end-start===length?read(start):'Неполное поле'})
 };
 const note=text=>layer.note=text;
 function rest(start,name='Полезная нагрузка'){
  if(start<limit)block(name,start,limit-start)
 }
 block('Ethernet II',0,14);
 field('MAC получателя',0,6,mac);field('MAC отправителя',6,6,mac);
 field('EtherType / длина',12,2,code);
 if(limit<14){note('Неполный заголовок Ethernet');return layers}
 let type=u16(12),i=14;
 while(type===0x8100||type===0x88a8){
  if(i>74){rest(i,'Другие метки VLAN');return layers}
  block('802.1Q · VLAN',i,4);
  field('Приоритет',i,2,x=>u16(x)>>13);field('VLAN ID',i,2,x=>u16(x)&4095);
  field('EtherType',i+2,2,code);
  if(i+4>limit){note('Неполная метка VLAN');return layers}
  type=u16(i+2);i+=4
 }
 let proto,fragment=false;
 if(type===0x0806){
  block('ARP',i,8);
  field('Тип канала',i,2,u16);field('Тип протокола',i+2,2,code);
  field('Длина MAC',i+4,1,x=>bytes[x]);field('Длина IP',i+5,1,x=>bytes[x]);
  field('Операция',i+6,2,x=>({1:'Запрос',2:'Ответ'}[u16(x)]||u16(x)));
  if(i+8>limit){note('Неполный заголовок ARP');return layers}
  if(bytes[i+4]===6&&bytes[i+5]===4&&u16(i+2)===2048){
   layer.end=Math.min(i+28,limit);
   field('MAC отправителя',i+8,6,mac);field('IP отправителя',i+14,4,ip4);
   field('MAC получателя',i+18,6,mac);field('IP получателя',i+24,4,ip4);
   if(i+28>limit)note('Неполные адреса ARP');
   rest(i+28,'Дополнение кадра')
  }else rest(i+8,'Данные ARP');
  return layers
 }
 if(type!==0x800&&type!==0x86dd){rest(i,'Неразобранные данные');return layers}
 const v4=type===0x800,base=v4?20:40;
 let len=v4?(bytes[i]&15)*4:40;
 block(v4?'IPv4':'IPv6',i,Math.max(base,len));
 field('Версия',i,1,x=>bytes[x]>>4);
 const protocolName=x=>({1:'ICMP',6:'TCP',17:'UDP',58:'ICMPv6'}[bytes[x]]||'Протокол')+' ('+bytes[x]+')';
 if(v4){
  field('Длина заголовка',i,1,()=>len+' Б');field('DSCP / ECN',i+1,1,x=>hex(bytes[x]));
  field('Длина пакета',i+2,2,u16);field('Идентификатор',i+4,2,code);
  field('Флаги',i+6,1,x=>[bytes[x]&64?'DF':'',bytes[x]&32?'MF':''].join(' ').trim()||'—');
  field('Смещение фрагмента',i+6,2,x=>(u16(x)&8191)*8+' Б');
  field('TTL',i+8,1,x=>bytes[x]);field('Протокол',i+9,1,protocolName);
  field('Контрольная сумма',i+10,2,code);field('Источник',i+12,4,ip4);field('Назначение',i+16,4,ip4);
  if(len>20)field('Опции',i+20,len-20,()=>len-20+' Б')
 }else{
  field('Класс трафика',i,2,x=>(u16(x)>>4)&255);field('Метка потока',i,4,x=>u32(x)&0xfffff);
  field('Длина данных',i+4,2,u16);field('Следующий заголовок',i+6,1,protocolName);
  field('Лимит переходов',i+7,1,x=>bytes[x]);field('Источник',i+8,16,ip6);field('Назначение',i+24,16,ip6)
 }
 if(i+base>limit||len<base||i+len>limit||bytes[i]>>4!==(v4?4:6)){
  note('Неполный или некорректный заголовок IP');return layers
 }
 const ipEnd=i+(v4?u16(i+2):40+u16(i+4));
 if(ipEnd<i+len){note('Длина IP меньше заголовка');return layers}
 if(ipEnd>limit)note('Часть IP-пакета отсутствует');
 limit=Math.min(limit,ipEnd);
 proto=bytes[i+(v4?9:6)];fragment=v4&&!!(u16(i+6)&0x3fff);i+=len;
 while(!v4&&[0,43,44,60].includes(proto)&&!fragment&&i<limit){
  if(layers.length>30||i+2>limit){rest(i,'Неразобранные расширения');return layers}
  const length=proto===44?8:(bytes[i+1]+1)*8;
  block('Расширение IPv6 · '+proto,i,length);
  field('Следующий заголовок',i,1,protocolName);
  if(i+length>limit){note('Неполный заголовок');return layers}
  if(proto===44){field('Фрагментация',i+2,2,code);fragment=!!(u16(i+2)&0xfff9)}
  proto=bytes[i];i+=length
 }
 if(fragment)rest(i,'Фрагмент IP · без сборки');
 else if(proto===6||proto===17){
  const tcp=proto===6,min=tcp?20:8,h=tcp?(bytes[i+12]>>4)*4:8;
  block(tcp?'TCP':'UDP',i,Math.max(min,h));
  field('Порт источника',i,2,u16);field('Порт назначения',i+2,2,u16);
  if(tcp){
   field('Номер последовательности',i+4,4,u32);field('Подтверждение',i+8,4,u32);
   field('Длина заголовка',i+12,1,()=>h+' Б');
   field('Флаги',i+13,1,x=>['FIN','SYN','RST','PSH','ACK','URG','ECE','CWR'].filter((_,j)=>bytes[x]&(1<<j)).join(' · ')||'—');
   field('Окно',i+14,2,u16);field('Контрольная сумма',i+16,2,code);field('Срочный указатель',i+18,2,u16);
   if(h>20)field('Опции',i+20,h-20,()=>h-20+' Б')
  }else{
   field('Длина UDP',i+4,2,u16);field('Контрольная сумма',i+6,2,code)
  }
  if(h<min||i+h>limit)note('Неполный или некорректный заголовок');
  else if(tcp)rest(i+h);
  else{
   const end=i+u16(i+4),ipLimit=limit;
   if(end<i+8||end>ipEnd)note('Некорректная длина UDP');
   else{limit=Math.min(end,limit);rest(i+h);limit=ipLimit;rest(end,'Остаток IP-пакета')}
  }
 }else if(proto===1||proto===58){
  const echo=(proto===1?[0,8]:[128,129]).includes(bytes[i]);
  block(proto===1?'ICMP':'ICMPv6',i,echo?8:4);
  field('Тип',i,1,x=>bytes[x]);field('Код',i+1,1,x=>bytes[x]);field('Контрольная сумма',i+2,2,code);
  if(echo){field('Идентификатор',i+4,2,u16);field('Номер',i+6,2,u16)}
  rest(layer.end,'Данные ICMP')
 }else rest(i,'Данные IP · протокол '+proto);
 limit=bytes.length;
 rest(ipEnd,'Дополнение кадра');
 return layers.filter(l=>l.start<l.end)
}

// Build illustrative frames only for synthetic rows. Imported frames always use File.slice.
function sampleFrame(r){
 const b=new Uint8Array(r[7]),v=new DataView(b.buffer),set=(i,n)=>v.setUint16(i,n);
 const proto=r[1],v6=proto==='ICMPV6',ip=14,t=v6?54:34;
 const addr=s=>v6?[32,1,13,184,...Array(11).fill(0),Number(s.at(-1))]:s.split('.').map(Number);
 b.set([2,0,0,0,0,2,2,0,0,0,0,1]);
 if(proto==='ARP'){
  b.fill(255,0,6);set(12,2054);b.set([0,1,8,0,6,4,0,1,2,0,0,0,0,1,192,168,1,10,0,0,0,0,0,0,192,168,1,1],14);return b
 }
 function checksum(start,end,sum=0){
  for(let i=start;i<end;i+=2)sum+=b[i]*256+(b[i+1]||0);
  while(sum>65535)sum=(sum&65535)+(sum>>>16);
  return 65535-sum
 }
 const number={TCP:6,UDP:17,ICMP:1,ICMPV6:58}[proto],length=b.length-t;
 set(12,v6?0x86dd:2048);
 if(v6){b.set([96,0,0,0,0,0,58,64,...addr(r[2]),...addr(r[3])],ip);set(ip+4,length)}
 else{
  b.set([69,0,0,0,0,0,64,0,64,number,0,0,...addr(r[2]),...addr(r[3])],ip);
  set(ip+2,b.length-ip);set(ip+4,r.id);set(ip+10,checksum(ip,t))
 }
 if(proto==='TCP'||proto==='UDP'){
  set(t,r[4]);set(t+2,r[5]);
  if(proto==='TCP'){v.setUint32(t+4,r.id*1000);v.setUint32(t+8,1);b.set([80,24,32,0],t+12)}
  else set(t+4,length)
 }else{b[t]=v6?128:8;set(t+4,1);set(t+6,r.id)}
 const msg=new TextEncoder().encode('NetScope demo frame '+r.id+' | ');
 const first=t+(proto==='TCP'?20:8);
 for(let i=first;i<b.length;i++)b[i]=msg[(i-first)%msg.length];
 const pseudo=proto==='ICMP'?0:65535-checksum(v6?22:26,t)+length+number;
 set(t+(proto==='TCP'?16:proto==='UDP'?6:2),checksum(t,b.length,pseudo)||65535);
 return b
}

function previewText(bytes,layer,mode){
 const chunk=bytes.subarray(layer.start,layer.end);
 return mode==='HEX'
  ?Array.from(chunk,b=>hex(b)).join(' ')
  :Array.from(chunk,b=>b>=32&&b<=126?String.fromCharCode(b):'·').join('')
}
const packetHeight=42;
function packetWindow(length,top,height){
 const first=Math.max(0,Math.floor(top/packetHeight)-16);
 const end=Math.min(length,Math.ceil((top+height)/packetHeight)+16);
 return {first,end}
}
const rowHeight=25;
function dumpWindow(length,cols,top,height){
 const rows=Math.ceil(length/cols);
 // Keep a small buffer on both sides of the viewport, even for 1 MiB frames.
 const first=Math.max(0,Math.floor(top/rowHeight)-12);
 const last=Math.min(rows,Math.ceil((top+height)/rowHeight)+12);
 return {start:first*cols,end:Math.min(length,last*cols),y:first*rowHeight,height:rows*rowHeight}
}
function setupInspector(){
 const panel=$('inspect');
 let index=0,version=0,bytes,layers,field,cols=16,observer;

 const close=()=>panel.close();
 const showOffset=o=>hex(o,4);
 function paintDump(){
  const dump=$('dump'),space=$('dumpSpace'),rows=$('dumpRows');
  if(!bytes||!dump)return;
  const viewport=dumpWindow(bytes.length,cols,dump.scrollTop,dump.clientHeight);
  space.style.height=viewport.height+'px';
  rows.style.top=viewport.y+'px';
  const key=[cols,viewport.start,viewport.end,field.start,field.end].join(':');
  if(rows.dataset.window===key)return;
  rows.dataset.window=key;
  let html='';
  const end=viewport.end;
  for(let i=viewport.start;i<end;i+=cols){
   let digits='',ascii='';
   for(let j=i;j<Math.min(i+cols,end);j++){
    const c=bytes[j],mark=j>=field.start&&j<field.end?' class="marked"':'';
    digits+='<span data-byte="'+j+'"'+mark+'>'+hex(c)+'</span>';
    ascii+='<span data-byte="'+j+'"'+mark+'>'+(c>=32&&c<=126?esc(String.fromCharCode(c)):'·')+'</span>'
   }
   html+='<div class="byteLine"><em>'+showOffset(i)+'</em><div style="width:'+cols*3+'ch">'+digits+'</div><div>'+ascii+'</div></div>'
  }
  rows.innerHTML=html||'Байты отсутствуют'
 }
 function scrollToByte(offset,context=0){
  $('dump').scrollTop=Math.max(0,Math.floor(offset/cols)-context)*rowHeight;
  paintDump()
 }
 function fitDump(){
  const dump=$('dump');
  if(!dump)return;
  const offset=Math.floor(dump.scrollTop/rowHeight)*cols;
  cols=dump.clientWidth<600?8:16;
  paintDump();
  scrollToByte(offset)
 }
 function choose(l,f,scroll=true){
  field=f===undefined?layers[l]:layers[l].fields[f];
  const el=$('layers').querySelector('[data-part="'+l+(f===undefined?'':':'+f)+'"]');
  for(const n of $('layers').querySelectorAll('[data-part]'))n.classList.toggle('picked',n===el);
  if(f!==undefined)el.closest('details').open=true;
  $('selection').textContent=field.name+' · '+field.start+'–'+(field.end-1)+' · '+(field.end-field.start)+' Б';
  if(scroll)paintDump();else scrollToByte(field.start,1);
  if(scroll)el.scrollIntoView({block:'nearest'})
 }
 function attachPreview(details,i){
  const layer=layers[i];
  if(layer.fields.length||layer.end<=layer.start)return;
  const box=document.createElement('div');
  box.className='payload';
  box.innerHTML='<div class="row"><small></small><button>ASCII</button><button>HEX</button></div><pre tabindex="0"></pre>';
  details.append(box);
  const [ascii,raw]=box.querySelectorAll('button');
  const preview=box.querySelector('pre');
  preview.setAttribute('aria-label',layer.name);
  box.querySelector('small').textContent='Байты '+layer.start+'–'+(layer.end-1);
  let mode='',width=0;
  function update(next){
   if(next===mode)return;
   const top=mode?Math.floor(preview.scrollTop/20)*width:0;
   const bottom=preview.scrollTop>0&&preview.scrollHeight-preview.clientHeight-preview.scrollTop<=1;
   mode=next;
   ascii.setAttribute('aria-pressed',mode==='ASCII');
   raw.setAttribute('aria-pressed',mode==='HEX');
   const ruler=document.createElement('span');
   ruler.textContent='0000000000';
   preview.replaceChildren(ruler);
   const charWidth=ruler.getBoundingClientRect().width/10;
   width=Math.max(1,Math.floor((preview.clientWidth-21)/charWidth/(mode==='HEX'?3:1)));
   const text=previewText(bytes,layer,mode);
   const stride=width*(mode==='HEX'?3:1),rows=[];
   for(let j=0;j<text.length;j+=stride)rows.push(text.slice(j,j+stride-(mode==='HEX'?1:0)));
   preview.textContent=rows.join('\n');
   preview.scrollTop=bottom?preview.scrollHeight:Math.floor(top/width)*20
  }
  function reveal(){
   const container=$('layers');
   const rect=details.getBoundingClientRect(),bounds=container.getBoundingClientRect();
   if(rect.bottom>bounds.bottom)container.scrollTop+=Math.min(rect.top-bounds.top,rect.bottom-bounds.bottom+8)
  }
  ascii.onclick=()=>update('ASCII');
  raw.onclick=()=>{update('HEX');reveal()};
  details.ontoggle=()=>{if(details.open&&details.isConnected){update(mode||'ASCII');reveal()}};
  preview.onscroll=()=>{
   if(!details.open||field!==layer||!width)return;
   const last=preview.scrollTop>0&&preview.scrollHeight-preview.clientHeight-preview.scrollTop<=1;
   const offset=last?layer.end-1:layer.start+Math.floor(preview.scrollTop/20)*width;
   scrollToByte(offset)
  }
 }
 function draw(r){
  const sec=r[10]??Math.floor(r[0]),nanos=r[9]??Math.floor((r[0]-sec)*1e9);
  const date=new Date(sec*1000).toISOString().slice(0,19).replace('T',' ')+'.'+String(nanos).padStart(9,'0');
  layers=dissect(bytes);
  panel.oncontextmenu=e=>{
   const part=e.target.closest('[data-part]');
   if(!part)return;
   const [i,j]=part.dataset.part.split(':').map(Number);
   inspectMenu(e,layers[i],j,bytes,r)
  };
  panel.innerHTML=`<div class="insTop row"><h2 id="insTitle">Кадр №${r.id}</h2><span class="badge" style="color:${color(r[1])}">${r[1]}</span>
    <button class="push" id="earlier" aria-label="Предыдущий кадр" ${index?'':'disabled'}>←</button><button id="later" aria-label="Следующий кадр" ${index+1<selected.length?'':'disabled'}>→</button><button class="plain" id="exitFrame" aria-label="Закрыть">✕</button></div>
    <div class="insMeta">${captureFile?'PCAP · смещение '+r[8]:'Демо · синтетический кадр'} &nbsp; · &nbsp; ${date} UTC &nbsp; · &nbsp; ${r[7]} из ${r[6]} Б
    ${r[6]>r[7]?'<strong>Усечён · отсутствует '+(r[6]-r[7])+' Б</strong>':''}</div>
    <div class="insGrid"><div id="layers" class="scroll">${layers.map((l,i)=>`<details ${i===0||l.name==='TCP'||l.name==='UDP'?'open':''}>
      <summary data-part="${i}">${l.name} <small>${l.end-l.start} Б</small></summary>
      ${l.fields.map((f,j)=>`<button data-part="${i}:${j}"><span>${f.name}</span><b>${esc(f.value)}</b></button>`).join('')}
      ${l.note?'<strong>'+l.note+'</strong>':''}</details>`).join('')}</div>
    <div class="byteSide"><div class="byteTitle">HEX <span> / </span> ASCII <small id="selection"></small></div>
    <div id="dump" class="scroll" tabindex="0" aria-label="Байты кадра в HEX и ASCII"><div id="dumpSpace"><div id="dumpRows"></div></div></div></div></div>`;
  $('layers').querySelectorAll('details').forEach(attachPreview);
  $('exitFrame').onclick=close;
  $('earlier').onclick=()=>move(-1);$('later').onclick=()=>move(1);
  $('layers').onclick=e=>{
   const part=e.target.closest('[data-part]');if(!part)return;
   const [l,f]=part.dataset.part.split(':').map(Number);
   choose(l,f,false)
  };
  $('dump').onclick=e=>{
   if(!e.target.hasAttribute('data-byte'))return;
   const n=+e.target.dataset.byte,inside=f=>n>=f.start&&n<f.end;
   const l=layers.findIndex(inside);
   if(l<0)return;
   const f=layers[l].fields.findIndex(inside);
   choose(l,f<0?undefined:f)
  };
  observer?.disconnect();
  field={start:0,end:0};
  fitDump();
  $('dump').onscroll=paintDump;
  observer=new ResizeObserver(fitDump);
  observer.observe($('dump'));
  if(bytes.length)choose(0,undefined,false);

 }
 async function view(){
  const r=selected[index],id=++version;
  if(!panel.open)panel.showModal();
  try{
   const data=captureFile?new Uint8Array(await captureFile.slice(r[8],r[8]+r[7]).arrayBuffer()):sampleFrame(r);
   if(version!==id||!panel.open)return;
   if(data.length!==r[7])throw Error('Файл изменился');
   bytes=data;draw(r)
  }catch(err){close();notice('Не удалось прочитать кадр. Откройте файл заново. '+err.message)}
 }
 function move(step){if(selected[index+step]){index+=step;view()}}
 panel.onkeydown=e=>{
  if(['ArrowRight','ArrowLeft'].includes(e.key)){e.preventDefault();move(e.key==='ArrowRight'?1:-1)}
 };
 panel.onclose=()=>{
  observer?.disconnect();panel.oncontextmenu=null;version++;bytes=null;layers=null;field=null;panel.replaceChildren();
  if(!selected[index])return;
  focusPacket(index)
 };
 document.addEventListener('keydown',e=>{
  if(e.target.matches('tr[data-frame]')&&['Enter',' '].includes(e.key)){
   e.preventDefault();openFrame(+e.target.dataset.frame)
  }
 });
 return id=>{index=selected.findIndex(r=>r.id===id);if(index>=0)view()}
}
const openFrame=typeof document==="undefined"?null:setupInspector();
if(typeof module!=="undefined")module.exports={dissect,sampleFrame,previewText,dumpWindow,packetWindow};
