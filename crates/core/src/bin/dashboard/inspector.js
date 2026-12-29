// Byte offsets are relative to the first Ethernet byte, never to the PCAP header.
const hex=(n,width=2)=>n.toString(16).padStart(width,'0').toUpperCase();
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

  panel.oncontextmenu=e=>{
   const part=e.target.closest('[data-part]');
   if(!part)return;
   const [i,j]=part.dataset.part.split(':').map(Number);
   inspectMenu(e,layers[i],j,bytes,r)
  };
  panel.innerHTML=`<div class="insTop row"><h2 id="insTitle">Кадр №${r.id}</h2><span class="badge" style="color:${color(frameLabel(r))}">${frameLabel(r)}</span>
    <button class="push" id="earlier" aria-label="Предыдущий кадр" ${index?'':'disabled'}>←</button><button id="later" aria-label="Следующий кадр" ${index+1<selected.length?'':'disabled'}>→</button><button class="plain" id="exitFrame" aria-label="Закрыть">✕</button></div>
    <div class="insMeta">${sourceName?'PCAP · смещение '+r[8]:'Демо · синтетический кадр'} &nbsp; · &nbsp; ${date} UTC &nbsp; · &nbsp; ${r[7]} из ${r[6]} Б
    ${r[6]>r[7]?'<strong>Усечён · отсутствует '+(r[6]-r[7])+' Б</strong>':''}</div>
    <div class="insGrid"><div id="layers" class="scroll">${layers.map((l,i)=>`<details ${i===0||l.name==='TCP'||l.name==='UDP'||groups[3].includes(l.name)?'open':''}>
      <summary data-part="${i}">${esc(groups[3].includes(l.name)?l.name.toUpperCase():l.name)} <small>${l.end-l.start} Б</small></summary>
      ${l.fields.map((f,j)=>`<button data-part="${i}:${j}"><span>${esc(fields.includes(f.name)?fieldTitle(f.name):f.name)}</span><b>${esc(f.value)}</b></button>`).join('')}
      ${l.note?'<strong>'+esc(l.note)+'</strong>':''}</details>`).join('')}</div>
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
   const data=new Uint8Array(await captureFile.slice(r[8],r[8]+r[7]).arrayBuffer());
   if(version!==id||!panel.open)return;
   if(data.length!==r[7])throw Error('Файл изменился');
   const parsed=await request('/inspect',new Blob([data]));
   if(version!==id||!panel.open)return;
   layers=parsed;bytes=data;draw(r)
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
if(typeof module!=="undefined")module.exports={previewText,dumpWindow,packetWindow};
