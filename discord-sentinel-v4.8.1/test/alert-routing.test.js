import {test} from 'node:test';
import {strict as assert} from 'node:assert';
import {ALERT_CATEGORIES,validAlertCategory,routeTargets,joinBatchMessage,
  MAX_ALERT_ROUTES_PER_GUILD,MAX_ALERT_ROUTES_PER_CATEGORY} from '../src/alerts/routing.js';

test('only known security alert categories can be selected',()=>{
  assert.deepEqual(ALERT_CATEGORIES,['all','raid','spam','verification','join','antinuke','moderation','ban','quarantine','unban','detection']);
  assert.equal(validAlertCategory('raid'),true);
  assert.equal(validAlertCategory('admin'),false);
  assert.throws(()=>routeTargets([],'unknown'),TypeError);
});
test('all and category routes are selected with no duplicates',()=>{
  const rows=[
    {category:'all',channel_id:'1'},
    {category:'raid',channel_id:'2'},
    {category:'raid',channel_id:'1'},
    {category:'spam',channel_id:'3'},
    {category:'verification',channel_id:'4'},
  ];
  assert.deepEqual(routeTargets(rows,'raid'),['1','2']);
  assert.deepEqual(routeTargets(rows,'spam'),['1','3']);
  assert.deepEqual(routeTargets(rows,'verification'),['1','4']);
  assert.deepEqual(routeTargets(rows,'join'),['1']);
});
test('routed messages are bounded to configured maximum',()=>{
  const rows=Array.from({length:20},(_,i)=>({category:'raid',channel_id:String(i)}));
  assert.equal(routeTargets(rows,'raid').length,MAX_ALERT_ROUTES_PER_GUILD);
  assert.equal(MAX_ALERT_ROUTES_PER_CATEGORY,5);
});
test('join batch messages are bounded and numeric',()=>{
  const output=joinBatchMessage({count:9,youngCount:4,windowSeconds:15,lastId:'123456789012345678'});
  assert.match(output,/9 member\(s\)/);
  assert.match(output,/New accounts: 4/);
  assert.match(output,/<@123456789012345678>/);
});
test('join batch output never includes invalid user IDs',()=>{
  const output=joinBatchMessage({count:-10,youngCount:100,windowSeconds:15,lastId:'@everyone'});
  assert.match(output,/0 member\(s\)/);
  assert.match(output,/New accounts: 0/);
  assert.doesNotMatch(output,/@everyone/);
});

test('detection channel receives raid, spam and nuke signals while unrelated moderation stays separate',()=>{
  const routes=[{category:'detection',channel_id:'d'},{category:'all',channel_id:'a'},{category:'spam',channel_id:'a'}];
  for(const category of ['raid','spam','antinuke'])assert.deepEqual(routeTargets(routes,category),['d','a']);
  assert.deepEqual(routeTargets(routes,'moderation'),['a']);
});
