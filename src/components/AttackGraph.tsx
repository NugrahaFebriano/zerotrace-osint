"use client";

import { useEffect, useMemo, useState } from "react";
import { useLang } from "@/lib/client/i18n";
import type { GraphEdge, GraphNode, Severity } from "@/types/zerotrace";

const SEV_COLOR: Record<Severity, string> = {
  LOW: "#5c6356",
  MEDIUM: "#c5ff4a",
  HIGH: "#f5b83d",
  CRITICAL: "#ff4d4f",
};

const RELATION_LABEL: Record<string, string> = {
  operates_handle: "operates",
  owns_selector: "owns",
  leaks_commit_email: "leaks email via commit",
  exposed_in_breach: "exposed in breach",
  indexed_public_document: "indexed document",
  exposes_infrastructure: "exposes infra",
  correlates_footprint: "correlates",
  deanonymizes_to_email: "DEANONYMIZES ->",
  enables_attack_path: "enables attack",
};

function columnOf(n: GraphNode): number {
  if (n.kind === "identity_root") return 0;
  if (n.kind === "handle" || n.kind === "email") return 1;
  if (n.kind === "threat_outcome") return 3;
  return 2;
}

export function AttackGraph({
  nodes,
  edges,
  defaultSelectedId,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  defaultSelectedId?: string;
}) {
  const { t } = useLang();
  const [active, setActive] = useState<string | null>(defaultSelectedId ?? null);

  useEffect(() => {
    setActive(defaultSelectedId ?? null);
  }, [defaultSelectedId, nodes]);

  const layout = useMemo(() => {
    const W = 960;
    const colX = [76, 294, 566, 864];
    const cols: GraphNode[][] = [[], [], [], []];
    nodes.forEach((n) => cols[columnOf(n)].push(n));
    const maxRows = Math.max(1, ...cols.map((c) => c.length));
    const H = Math.max(268, maxRows * 68 + 44);
    const pos = new Map<string, { x: number; y: number }>();
    cols.forEach((col, ci) => {
      const gap = H / (col.length + 1);
      col.forEach((n, ri) => pos.set(n.id, { x: colX[ci], y: gap * (ri + 1) }));
    });
    return { W, H, pos };
  }, [nodes]);

  const highlighted = useMemo(() => {
    if (!active) return null;
    const set = new Set<string>([active]);
    edges.forEach((e) => {
      if (e.source === active) set.add(e.target);
      if (e.target === active) set.add(e.source);
    });
    return set;
  }, [active, edges]);

  const activeNode = nodes.find((n) => n.id === active);

  if (nodes.length <= 1) {
    return (
      <div className="mono text-xs text-dim py-10 text-center">
        {t(
          "Isolated identity graph: no cross-vector correlation edges detected.",
          "Graf terisolasi: tidak ada korelasi lintas-vektor yang terdeteksi."
        )}
      </div>
    );
  }

  return (
    <div>
      <div className="overflow-x-auto -mx-1 px-1">
        <svg
          viewBox={`0 0 ${layout.W} ${layout.H}`}
          className="w-full min-w-[640px]"
          role="img"
          aria-label="Identity and attack-path graph"
        >
          <defs>
            <marker
              id="arrow-std"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M0,0 L10,5 L0,10 z" fill="#5c6356" />
            </marker>
            <marker
              id="arrow-hot"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M0,0 L10,5 L0,10 z" fill="#ff4d4f" />
            </marker>
          </defs>

          {["IDENTITY", "SELECTORS", "PUBLIC EXPOSURE", "THREAT"].map((label, i) => (
            <text
              key={label}
              x={[76, 294, 566, 864][i]}
              y={16}
              textAnchor="middle"
              fill="#939c8b"
              fontSize="10"
              fontFamily="monospace"
              letterSpacing="2"
            >
              {label}
            </text>
          ))}

          {edges.map((e) => {
            const a = layout.pos.get(e.source);
            const b = layout.pos.get(e.target);
            if (!a || !b) return null;
            const dim = highlighted && !(highlighted.has(e.source) && highlighted.has(e.target));
            const hot =
              e.relation === "deanonymizes_to_email" || e.relation === "enables_attack_path";
            const midX = (a.x + b.x) / 2;
            const path =
              b.x > a.x
                ? `M${a.x + 15},${a.y} C${midX},${a.y} ${midX},${b.y} ${b.x - 15},${b.y}`
                : `M${a.x - 15},${a.y} C${a.x - 90},${a.y - 40} ${b.x + 90},${b.y - 40} ${b.x + 15},${b.y}`;
            return (
              <g key={e.id} opacity={dim ? 0.14 : 1} className="transition-opacity duration-200">
                <path
                  d={path}
                  fill="none"
                  stroke={hot ? "#ff4d4f" : "#384430"}
                  strokeWidth={Math.max(1.25, e.risk_weight * 0.45)}
                  className={hot ? "zt-dash-flow" : undefined}
                  markerEnd={hot ? "url(#arrow-hot)" : "url(#arrow-std)"}
                />
              </g>
            );
          })}

          {nodes.map((n) => {
            const p = layout.pos.get(n.id);
            if (!p) return null;
            const dim = highlighted && !highlighted.has(n.id);
            const isSelected = active === n.id;
            const color = SEV_COLOR[n.risk_level];
            const label = n.label.length > 34 ? `${n.label.slice(0, 33)}...` : n.label;
            const anchor = columnOf(n) === 3 ? "end" : columnOf(n) === 0 ? "start" : "middle";
            const tx = anchor === "end" ? p.x + 10 : anchor === "start" ? p.x - 10 : p.x;
            const radius = n.kind === "identity_root" || n.kind === "threat_outcome" ? 13 : 9.5;
            return (
              <g
                key={n.id}
                role="button"
                tabIndex={0}
                aria-pressed={isSelected}
                aria-label={`${n.label} (${n.risk_level} risk, LLM token ${n.llm_label})`}
                opacity={dim ? 0.22 : 1}
                onClick={() => setActive(active === n.id ? null : n.id)}
                onKeyDown={(ev) => {
                  if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    setActive(active === n.id ? null : n.id);
                  }
                }}
                className="cursor-pointer transition-opacity duration-200"
              >
                {isSelected && (
                  <circle
                    cx={p.x}
                    cy={p.y}
                    r={radius + 6}
                    fill="none"
                    stroke="#c5ff4a"
                    strokeWidth={1.2}
                    strokeDasharray="3 3"
                  />
                )}
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={radius}
                  fill="#050704"
                  stroke={isSelected ? "#c5ff4a" : color}
                  strokeWidth={isSelected ? 2.4 : 2}
                />
                <circle cx={p.x} cy={p.y} r={3.8} fill={isSelected ? "#c5ff4a" : color} />
                <text
                  x={tx}
                  y={p.y + 26}
                  textAnchor={anchor}
                  fill={isSelected ? "#ffffff" : "#d4dcd0"}
                  fontSize="11"
                  fontFamily="monospace"
                >
                  {label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 mono text-[11px] text-muted">
        {(Object.keys(SEV_COLOR) as Severity[]).map((s) => (
          <span key={s} className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2" style={{ background: SEV_COLOR[s] }} /> {s}
          </span>
        ))}
        <span className="inline-flex items-center gap-1.5">
          <span className="h-px w-5 border-t border-dashed border-crit" />{" "}
          {t("doxxing / ATO attack path", "jalur doxxing / ATO")}
        </span>
      </div>

      {activeNode && (
        <div className="mt-3 border border-line-2 bg-black p-3.5 mono text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-white font-semibold">{activeNode.label}</span>
            <span className="text-[10.5px] px-2 py-0.5 border border-ok/40 text-ok">
              {t("WASM LLM Token", "Token LLM WASM")}: {activeNode.llm_label}
            </span>
          </div>
          <div className="text-dim mt-1 text-[11px]">
            {t("Node risk", "Risiko node")}: <strong className="text-text">{activeNode.risk_level}</strong>
          </div>
          <ul className="mt-2 space-y-1 text-muted text-[11px]">
            {edges
              .filter((e) => e.source === activeNode.id || e.target === activeNode.id)
              .map((e) => (
                <li key={e.id}>
                  {nodes.find((x) => x.id === e.source)?.label.slice(0, 28)} {"->"}{" "}
                  <span className="text-ok">{RELATION_LABEL[e.relation] ?? e.relation}</span>{" "}
                  {"->"} {nodes.find((x) => x.id === e.target)?.label.slice(0, 28)}
                </li>
              ))}
          </ul>
        </div>
      )}
    </div>
  );
}
