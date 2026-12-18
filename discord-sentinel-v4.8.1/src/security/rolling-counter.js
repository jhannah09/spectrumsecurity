/**
 * Bounded per-second rolling counters for single-process Gateway ingestion.
 * Counters are deliberately ephemeral; MariaDB stores incidents/lockdown state.
 * When sharding, route each guild to one process (Discord's normal shard model).
 */
export class RollingCounter {
  constructor({seconds=60,maxKeys=25_000,idleMs=120_000}={}) {
    if (!Number.isInteger(seconds) || seconds<1 || seconds>600) throw new Error('Invalid counter width');
    this.seconds=seconds;
    this.maxKeys=maxKeys;
    this.idleMs=idleMs;
    this.entries=new Map();
  }
  count(key,windowSeconds=10,now=Date.now(),increment=1) {
    if (!Number.isInteger(windowSeconds)||windowSeconds<1||windowSeconds>this.seconds) throw new Error('Invalid window');
    const tick=Math.floor(now/1000);
    let row=this.entries.get(key);
    if (!row) {
      if(this.entries.size>=this.maxKeys) this.prune(now);
      // Fail safely under intense unique-key churn: no unbounded memory allocations.
      if(this.entries.size>=this.maxKeys) return {count:0,capacityExceeded:true};
      row={lastSeen:now,ticks:new Float64Array(this.seconds),values:new Uint32Array(this.seconds)};
      row.ticks.fill(-1);
      this.entries.set(key,row);
    }
    row.lastSeen=now;
    const slot=((tick % this.seconds)+this.seconds)%this.seconds;
    if (row.ticks[slot]!==tick) {
      row.ticks[slot]=tick;
      row.values[slot]=0;
    }
    row.values[slot]=Math.min(0xffffffff,row.values[slot]+increment);
    let sum=0;
    for(let i=0;i<row.ticks.length;i++) {
      const delta=tick-row.ticks[i];
      if(delta>=0 && delta<windowSeconds) sum+=row.values[i];
    }
    return {count:sum,capacityExceeded:false};
  }
  prune(now=Date.now()) {
    for (const [key,row] of this.entries) if(now-row.lastSeen>this.idleMs) this.entries.delete(key);
    // Should traffic exceed maxKeys within one idle period, keep existing entries.
  }
}
