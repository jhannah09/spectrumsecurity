const ID=/^[1-9]\d{15,21}$/;
const DISCORD_EPOCH=1420070400000n;
export const SPAM_SCORE_LIMITS=Object.freeze({maxBursts:10,maxMessages:1000,pointsPerBurst:60,
  defaultThreshold:100,defaultWindowSeconds:60,minThreshold:60,maxThreshold:600,minWindowSeconds:10,maxWindowSeconds:120});

function integer(value,name,min,max) {
  if(!Number.isSafeInteger(value)||value<min||value>max)throw new RangeError(`Invalid spam scoring ${name}`);
  return value;
}
function messageTime(id) {
  if(typeof id!=='string'||!ID.test(id))throw new TypeError('Spam score evidence needs canonical Discord message IDs');
  const value=BigInt(id);
  if(value>(1n<<64n)-1n||value.toString()!==id)throw new RangeError('Spam score evidence ID is outside the Discord range');
  return Number((value>>22n)+DISCORD_EPOCH);
}

/** Pure metadata score. Every disjoint rate burst adds at most 60 points, which
 * decay linearly to zero. Discord snowflakes provide the message clock; caller
 * supplied points and timestamps never authorize a ban. Invalid evidence throws
 * while entirely expired cohorts contribute nothing and are removed. */
export function evaluateSpamScore(bursts,settings,evaluatedAt,membershipMs) {
  if(!Array.isArray(bursts)||bursts.length>SPAM_SCORE_LIMITS.maxBursts)throw new RangeError('Spam score burst budget exceeded');
  if(!settings||typeof settings!=='object'||Array.isArray(settings))throw new TypeError('Spam score settings are required');
  const threshold=integer(settings.threshold,'burst threshold',5,100),
    windowSeconds=integer(settings.windowSeconds,'rate window',3,60),
    scoreThreshold=integer(settings.scoreThreshold??SPAM_SCORE_LIMITS.defaultThreshold,'threshold',60,600),
    scoreWindowSeconds=integer(settings.scoreWindowSeconds??SPAM_SCORE_LIMITS.defaultWindowSeconds,'decay window',10,120);
  integer(evaluatedAt,'clock',1,Number.MAX_SAFE_INTEGER);
  integer(membershipMs,'membership',1,evaluatedAt);
  const seen=new Set(),accepted=[],messageIds=[];let score=0;
  for(const burst of bursts) {
    if(!burst||typeof burst!=='object'||Array.isArray(burst)||
        !Array.isArray(burst.messageIds)||burst.messageIds.length<threshold||burst.messageIds.length>100)
      throw new TypeError('Spam score requires complete rate bursts');
    const samples=burst.messageIds.map(id=>({id,at:messageTime(id)}));
    for(const sample of samples) {
      if(seen.has(sample.id))throw new TypeError('Spam score messages must be distinct across bursts');
      seen.add(sample.id);
      if(seen.size>SPAM_SCORE_LIMITS.maxMessages)throw new RangeError('Spam score message budget exceeded');
      if(sample.at>evaluatedAt||sample.at<membershipMs)throw new RangeError('Spam score evidence is future-dated or belongs to an older membership');
    }
    samples.sort((a,b)=>a.at-b.at||(BigInt(a.id)<BigInt(b.id)?-1:BigInt(a.id)>BigInt(b.id)?1:0));
    if(samples.at(-1).at-samples[0].at>windowSeconds*1000)throw new RangeError('Spam score burst exceeds the configured rate window');
    // Expire the whole cohort if any evidence no longer belongs to the current
    // scoring window; a partial older cohort cannot retain its original points.
    if(samples[0].at<=evaluatedAt-scoreWindowSeconds*1000)continue;
    const age=evaluatedAt-samples.at(-1).at;
    const points=Math.ceil(SPAM_SCORE_LIMITS.pointsPerBurst*(scoreWindowSeconds*1000-age)/(scoreWindowSeconds*1000));
    if(points<=0)continue;
    const normalized={messageIds:samples.map(sample=>sample.id)};
    accepted.push(normalized);messageIds.push(...normalized.messageIds);score+=points;
  }
  return {score,qualifies:score>=scoreThreshold,bursts:accepted,messageIds,count:messageIds.length,
    reasons:[`${accepted.length} distinct message-rate burst${accepted.length===1?'':'s'}; decaying spam score ${score}/${scoreThreshold}`,
      `Each burst adds up to ${SPAM_SCORE_LIMITS.pointsPerBurst} points; points decay within ${scoreWindowSeconds}s`]};
}
