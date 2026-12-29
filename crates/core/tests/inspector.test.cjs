const {test}=require('node:test');
const assert=require('node:assert/strict');
const {dissect,sampleFrame,previewText,dumpWindow,packetWindow}=require('../src/bin/dashboard/inspector.js');

function sample(kind){
  const v6=kind==='ICMPV6';
  return sampleFrame(Object.assign([0,kind,v6?'2001:db8::1':'192.0.2.1',
    v6?'2001:db8::2':'192.0.2.2',50100,8080,120,120],{id:1}));
}

test('TCP port is in network byte order at 36..38',()=>{
  const bytes=sample('TCP');
  const [eth,ip,tcp,payload]=dissect(bytes);
  assert.equal(eth.fields[2].value,'0x0800');
  assert.equal(ip.fields.at(-1).value,'192.0.2.2');
  const {start,end,value}=tcp.fields[1];
  assert.deepEqual([start,end,value],[36,38,8080]);
  assert.deepEqual([...bytes.slice(start,end)],[0x1f,0x90]);
  assert.equal(payload.start,54);
});

test('truncated prefixes stay inside the captured data',()=>{
  for(const kind of ['TCP','UDP','ICMP','ICMPV6','ARP']){
    const bytes=sample(kind);
    for(let n=0;n<=bytes.length;n++){
      for(const layer of dissect(bytes.slice(0,n))){
        assert.ok(layer.start<=layer.end && layer.end<=n);
        for(const f of layer.fields)assert.ok(f.start>=layer.start && f.end<=layer.end);
      }
    }
  }
});

test('VLAN shifts header offsets and IPv4 fragments do not expose ports',()=>{
  const bytes=sample('UDP');
  const tagged=Uint8Array.from([...bytes.slice(0,12),129,0,0,9,...bytes.slice(12)]);
  const layers=dissect(tagged);
  assert.equal(layers[1].fields[1].value,9);
  assert.equal(layers[3].fields[1].start,40);
  bytes[20]=32;
  assert.ok(!dissect(bytes).some(l=>l.name==='UDP'));
});

test('UDP length excludes Ethernet padding',()=>{
  const bytes=sample('UDP');
  bytes[17]=28;bytes[39]=8;
  const last=dissect(bytes).at(-1);
  assert.equal(last.start,42);
  assert.equal(last.name,'Дополнение кадра');
});

test('TCP and UDP previews start at the payload and stop at the captured end',()=>{
  for(const [kind,start] of [['TCP',54],['UDP',42]]){
    const data=sample(kind).slice(0,start+5);
    const layer=dissect(data).at(-1);
    assert.equal(layer.name,'Полезная нагрузка');
    assert.equal(previewText(data,layer,'ASCII'),'NetSc');
    assert.equal(previewText(data,layer,'HEX'),'4E 65 74 53 63');
  }
});

test('one continuous payload includes all bytes beyond the former page boundaries',()=>{
  const data=new Uint8Array(1550).fill(255);
  data.set([60,0,62],1545);
  const layer={start:12,end:1548};
  assert.equal(previewText(data,layer,'ASCII'),'·'.repeat(1533)+'<·>');
  assert.equal(previewText(data,layer,'HEX'),'FF '.repeat(1533)+'3C 00 3E');
});

test('scrolling across a large frame includes the last partial row and never skips bytes',()=>{
  const length=1048573;
  for(const cols of [8,16]){
    const first=dumpWindow(length,cols,0,500);
    assert.equal(first.start,0);
    assert.equal(first.height,Math.ceil(length/cols)*25);
    let end=0;
    for(let top=0;top<first.height;top+=500){
      const window=dumpWindow(length,cols,top,500);
      assert.ok(window.start<=end && window.end<=length);
      assert.ok(window.end-window.start<=cols*44);
      end=window.end;
    }
    assert.equal(end,length);
  }
  assert.equal(dumpWindow(0,16,0,500).end,0);
});

test('packet list scrolls past 100 and covers a full capture without gaps',()=>{
  assert.deepEqual(packetWindow(0,0,500),{first:0,end:0});
  assert.deepEqual(packetWindow(6,0,500),{first:0,end:6});
  const middle=packetWindow(500,99*42,500);
  assert.ok(middle.first<99&&middle.end>100);
  const length=200000;
  let previous=0;
  for(let top=0;top<length*42;top+=500){
    const {first,end}=packetWindow(length,top,500);
    assert.ok(first<=previous&&end<=length&&end-first<=45);
    previous=end;
  }
  assert.equal(previous,length);
});
