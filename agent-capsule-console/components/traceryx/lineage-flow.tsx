import type { RuntimeRun } from "@/lib/traceryx/types";

export function LineageFlow({ run }: { run?: RuntimeRun | null }) {
  if (!run?.toolExecutions.length) {
    return <div className="grid min-h-64 place-items-center rounded-lg border border-dashed text-slate-500">Run an agent to generate lineage.</div>;
  }
  return (
    <div className="grid gap-3 rounded-lg border bg-white p-4" role="img" aria-label="Run data-lineage graph">
      {run.toolExecutions.map((execution) => (
        <div key={execution.id} className="grid min-h-16 grid-cols-[1fr_.8fr_1fr_.8fr_1.15fr] items-center gap-2 max-lg:grid-cols-1">
          <Node label="TracerYX Agent" tone="agent" />
          <Edge classes={execution.decision.dataClasses.join(" / ")} action={execution.decision.action} />
          <Node label={execution.toolName} />
          <Edge classes={execution.decision.dataClasses.join(" / ")} action={execution.decision.action} />
          <Node label={execution.destination} tone={execution.decision.allowed ? "destination" : "blocked"} />
        </div>
      ))}
    </div>
  );
}

function Node({ label, tone }: { label: string; tone?: "agent" | "destination" | "blocked" }) {
  const color = tone === "agent" ? "bg-emerald-50" : tone === "blocked" ? "bg-red-50 text-red-700" : tone === "destination" ? "bg-blue-50" : "bg-white";
  return <div className={`grid min-h-14 place-items-center overflow-hidden rounded-lg border px-3 text-center text-sm font-semibold ${color}`}>{label}</div>;
}

function Edge({ classes, action }: { classes: string; action: string }) {
  const color = action === "blocked" ? "text-red-700" : action === "hashed" ? "text-blue-700" : "text-emerald-700";
  return (
    <div className="grid min-h-14 place-items-center rounded-lg border bg-slate-50 px-3 text-center">
      <span className="text-xs font-semibold text-slate-700">{classes}</span>
      <strong className={`text-xs uppercase ${color}`}>{action}</strong>
    </div>
  );
}
