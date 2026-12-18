import test from 'node:test';
import assert from 'node:assert/strict';
import {accountAgeDays,isAccountOldEnough,nextFailedAttempt,shouldReissue} from '../src/core/policy.js';

test('account age respects cutoff day',()=>{
  const now=Date.UTC(2026,10,15);
  assert.equal(accountAgeDays(now-7*86_400_000,now),7);
  assert.equal(isAccountOldEnough(now-7*86_400_000,7,now),true);
  assert.equal(isAccountOldEnough(now-6*86_400_000,7,now),false);
});
test('attempt limit triggers lockout exactly at maximum',()=>{
  assert.deepEqual(nextFailedAttempt(3,5),{attempts:4,locked:false});
  assert.deepEqual(nextFailedAttempt(4,5),{attempts:5,locked:true});
});
test('CAPTCHA reissue waits out cooldown',()=>{
  assert.equal(shouldReissue(new Date(100_000),30,120_000),false);
  assert.equal(shouldReissue(new Date(100_000),30,130_000),true);
});
