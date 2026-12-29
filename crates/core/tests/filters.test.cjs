const {test}=require('node:test');
const assert=require('node:assert/strict');
const {printNode,flowQuery,demoPcap,conditionCount,fieldSuggestions}=require('../src/bin/dashboard/filters.js');

test('autocomplete keeps all matching fields and replaces only the current token',()=>{
  const fields=['tcp','tcp.port','ip.src','ip.dst','tcp.flags.syn','tcp.flags.ack'];
  const find=(text,caret=text.length)=>fieldSuggestions(text,caret,fields);
  assert.deepEqual(find('udp || (TCP.').choices,fields.filter(f=>f.startsWith('tcp.')));
  assert.deepEqual(find('ip.src == 1',3),{start:0,end:6,choices:['ip.src','ip.dst'],exact:false});
  assert.equal(find('tcp').exact,true);
  assert.equal(find('exists tcp.f').choices.length,2);
  assert.equal(find('tcp AND NOT ip.d').choices[0],'ip.dst');
  assert.equal(find('protocol == TC'),null);
  assert.equal(find('payload contains "demo && tcp.f'),null);
  assert.equal(find('tcp.port'),null);
});
const {sampleFrame}=require('../src/bin/dashboard/inspector.js');

test('visual builder keeps nested boolean groups and quoted payloads',()=>{
  const expr={op:'and',children:[
    {op:'exists',field:'tcp'},
    {op:'or',children:[
      {field:'port',op:'in',value:'[80,443]'},
      {op:'not',child:{field:'payload',op:'contains',value:'"a && b"'}}
    ]}
  ]};
  assert.equal(conditionCount(expr),3);
  assert.equal(conditionCount(expr.children[1]),2);
  assert.equal(printNode(expr),'exists tcp && (port in [80,443] || !(payload contains "a && b"))');
});

test('both directions keep each port bound to its own address',()=>{
  const row=Object.assign([0,'TCP','192.0.2.1','192.0.2.2',50100,443],{flow:true});
  assert.equal(flowQuery(row),'protocol == TCP && ((ip.src == 192.0.2.1 && srcport == 50100 && ip.dst == 192.0.2.2 && dstport == 443) || (ip.src == 192.0.2.2 && srcport == 443 && ip.dst == 192.0.2.1 && dstport == 50100))');
  row[1]='ICMP';row[4]=row[5]=null;
  assert.doesNotMatch(flowQuery(row),/port/);
});

test('filter source matches the exact demo bytes displayed by inspector',async()=>{
  global.sampleFrame=sampleFrame;
  try{
    const row=Object.assign([1.25,'TCP','192.0.2.1','192.0.2.2',50100,443,120,120],{id:1});
    const bytes=await demoPcap([row]).arrayBuffer();
    const view=new DataView(bytes);
    assert.equal(view.getUint32(0,true),0xa1b23c4d);
    assert.equal(view.getUint32(24,true),1);
    assert.equal(view.getUint32(28,true),250000000);
    assert.deepEqual(new Uint8Array(bytes,40),sampleFrame(row));
  }finally{delete global.sampleFrame}
});
