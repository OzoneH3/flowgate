const {test}=require('node:test'),assert=require('node:assert/strict');
const {replaceKeyedRow}=require('../dist/test/keyed-rows.cjs');
test('one invalidated row does not move every following sibling (controlled negative case)',()=>{
 function reconcile(inPlace){
  const nodes=Array.from({length:1000},(_,id)=>({id})),body=[...nodes];let moves=0;
  const previous=nodes[1], next={id:1};previous.replaceWith=n=>body.splice(body.indexOf(previous),1,n);
  if(inPlace)replaceKeyedRow(previous,next);
  const ordered=[nodes[0],next,...nodes.slice(2)];
  for(let i=0;i<ordered.length;i++)if(body[i]!==ordered[i]){
   const index=body.indexOf(ordered[i]);if(index>=0)body.splice(index,1);body.splice(i,0,ordered[i]);moves++;
  }
  while(body.length>ordered.length)body.pop();assert.deepEqual(body,ordered);return moves;
 }
 assert(reconcile(false)>900,'negative control reproduces the displaced-sibling race');
 assert.equal(reconcile(true),0);
});

test('click then arrow selection touches only the changed Activity rows', () => {
  const { selectKeyedRow } = require('../dist/test/keyed-rows.cjs');
  const active = new Set(['overview']);
  let writes = 0;
  const rows = new Map(['overview', 'app', 'next', 'other'].map(id => [id, {
    node: { setAttribute(name, value) {
      writes++;
      assert.equal(name, 'aria-selected');
      if (value === 'true') active.add(id);
      else active.delete(id);
    } },
  }]));
  let selected = selectKeyedRow(rows, 'overview', 'app');
  selected = selectKeyedRow(rows, selected, 'next');
  assert.deepEqual([...active], ['next']);
  assert.equal(selectKeyedRow(rows, selected, selected), 'next');
  assert.equal(writes, 4);
  selected = selectKeyedRow(rows, selected, 'filtered');
  assert.equal(active.size, 0);
  selectKeyedRow(rows, selected, 'app');
  assert.deepEqual([...active], ['app']);
});

test('live metrics update their text node in place and clear unavailable values', () => {
  const { setLiveText } = require('../dist/test/live-text.cjs');
  let writes = 0, replacements = 0, value = '34 KB';
  const child = {
    nodeType: 3, nextSibling: null,
    get nodeValue() { return value; },
    set nodeValue(text) { writes++; value = text; },
  };
  const cell = {
    firstChild: child,
    get textContent() { return value; },
    set textContent(text) { replacements++; value = text; },
  };
  setLiveText(cell, '34 KB');
  setLiveText(cell, '35 KB');
  assert.equal(writes, 1);
  assert.equal(value, '35 KB');
  assert.equal(replacements, 0);
  setLiveText(cell, '');
  assert.equal(value, '');
  assert.equal(replacements, 1);
});
