import { useApi, Card, ErrorBox } from "../components";

interface Topo { edges: [string, string][]; observed_edges: [string, string, number][] }

/** Layered service-dependency graph (callers left, dependencies right); root cause and affected services highlighted. */
export default function Topology({ start, end, affected, root }: { start: string; end: string; affected: string[]; root: string | null }) {
  const { data, error } = useApi<Topo>(`/api/v1/topology?start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`);
  if (!data) return <ErrorBox error={error} />;
  const nodes = [...new Set(data.edges.flat())];
  const depth: Record<string, number> = {};
  const callees = new Set(data.edges.map((e) => e[1]));
  const roots = nodes.filter((n) => !callees.has(n));
  const visit = (n: string, d: number, seen: Set<string>) => {
    if (seen.has(n)) return;
    depth[n] = Math.max(depth[n] ?? 0, d);
    seen.add(n);
    data.edges.filter((e) => e[0] === n).forEach((e) => visit(e[1], d + 1, new Set(seen)));
  };
  roots.forEach((r) => visit(r, 0, new Set()));
  const cols: Record<number, string[]> = {};
  nodes.forEach((n) => (cols[depth[n] ?? 0] ??= []).push(n));
  const pos: Record<string, [number, number]> = {};
  Object.entries(cols).forEach(([d, ns]) => ns.sort().forEach((n, i) => (pos[n] = [40 + Number(d) * 190, 40 + i * 52])));
  const width = 80 + Object.keys(cols).length * 190;
  const height = 80 + Math.max(...Object.values(cols).map((c) => c.length)) * 52;
  const observed = new Map(data.observed_edges.map(([a, b, n]) => [`${a}>${b}`, n]));
  return (
    <Card title="Service dependency graph (declared + observed in traces)">
      <svg viewBox={`0 0 ${width} ${height}`} className="topo">
        {data.edges.map(([a, b]) => pos[a] && pos[b] && (
          <line key={`${a}>${b}`} x1={pos[a][0] + 150} y1={pos[a][1] + 14} x2={pos[b][0]} y2={pos[b][1] + 14}
            className={observed.has(`${a}>${b}`) ? "edge observed" : "edge"} />
        ))}
        {nodes.map((n) => (
          <g key={n} transform={`translate(${pos[n][0]},${pos[n][1]})`}>
            <rect width={150} height={28} rx={6} className={n === root ? "node root" : affected.includes(n) ? "node affected" : "node"} />
            <text x={75} y={18} textAnchor="middle">{n}</text>
          </g>
        ))}
      </svg>
      <p className="muted">Red: top root-cause candidate · amber: affected services · solid edges observed in traces.</p>
    </Card>
  );
}
