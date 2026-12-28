// Positions are in the final display order. Old rows keep their relative
// order, including identical events and rows with no timestamp.
export function mergeEvents(current, { events, positions, removed = [], total }) {
  if (!positions) return events;
  if (positions.length !== events.length) throw new Error('Incomplete event log');
  const dropped = new Set(removed);
  const retained = dropped.size ? current.filter((_, i) => !dropped.has(i)) : current;
  const size = total == null ? retained.length + events.length : Math.min(total, 10000);
  if (!events.length && retained.length === size) return retained;
  const rows = [];
  let next = 0, old = 0;
  for (let i = 0; i < size; i++) {
    if (positions[next] === i) rows.push(events[next++]);
    else rows.push(retained[old++]);
  }
  if (next !== events.length || old > retained.length) throw new Error('Event log out of sync');
  return rows;
}
