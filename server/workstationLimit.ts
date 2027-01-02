// Authenticated operator IDs or a constant workstation key only.
export function windowLimit(max: number, now = () => performance.now()) {
  const events = new Map<string, number[]>();
  let sweep = 0;
  return (key: string) => {
    const time = now();
    const cutoff = time - 60_000;
    if (time >= sweep) {
      for (const [id, times] of events) {
        if (times[times.length - 1] <= cutoff) events.delete(id);
      }
      sweep = time + 60_000;
    }
    const recent = (events.get(key) ?? []).filter(t => t > cutoff);
    if (recent.length >= max) return false;
    recent.push(time);
    events.set(key, recent);
    return true;
  };
}
