const {test}=require('node:test');
const assert=require('node:assert/strict');
const {dissect,sampleFrame,previewPage}=require('../src/bin/dashboard/inspector.js');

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
    assert.deepEqual(previewPage(data,layer,0,'ASCII'),{start,end:start+5,text:'NetSc'});
    assert.equal(previewPage(data,layer,0,'HEX').text,'4E 65 74 53 63');
  }
});

test('preview pages cover binary data exactly once without padding bytes',()=>{
  const data=new Uint8Array(146).fill(255);
  data.set([60,0,62],140);
  const layer={start:12,end:143};
  assert.equal(previewPage(data,layer,0,'ASCII').text.length,128);
  assert.deepEqual(previewPage(data,layer,1,'ASCII'),{start:140,end:143,text:'<·>'});
  assert.equal(previewPage(data,layer,1,'HEX').text,'3C 00 3E');
});
