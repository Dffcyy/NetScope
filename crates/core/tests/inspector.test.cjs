const {test}=require('node:test');
const assert=require('node:assert/strict');
const {previewText,dumpWindow,packetWindow}=require('../src/bin/dashboard/inspector.js');

// Frame parsing and byte offsets are tested in the Rust inspector tests.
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
