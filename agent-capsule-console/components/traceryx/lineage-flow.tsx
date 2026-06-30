import type { RuntimeRun } from "@/lib/traceryx/types";

export function LineageFlow({ run }: { run?: RuntimeRun | null }) {
  if (!run?.toolExecutions.length) {
    return (
      <div className="lineage-empty">
        <div className="lineage-empty-path" aria-hidden="true">
          <Node label="Agent" tone="agent" />
          <Node label="Tool" />
          <Node label="Destination" tone="destination" />
        </div>
        <p>No lineage recorded yet.</p>
      </div>
    );
  }
  return (
    <div className="lineage-flow" role="img" aria-label="Run data-lineage graph">
      {run.toolExecutions.map((execution) => (
        <div key={execution.id} className="lineage-flow-row">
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
  const color = tone === "agent" ? "bg-accent text-foreground" : tone === "blocked" ? "bg-destructive/10 text-destructive" : tone === "destination" ? "bg-muted text-foreground" : "bg-card text-foreground";
  return <div className={`lineage-node ${color}`}>{label}</div>;
}

function Edge({ classes, action }: { classes: string; action: string }) {
  const color = action === "blocked" ? "text-destructive" : action === "hashed" ? "text-brand" : "text-foreground";
  return (
    <div className="lineage-edge">
      <span className="text-xs font-semibold text-muted-foreground">{classes}</span>
      <strong className={`text-xs uppercase ${color}`}>{action}</strong>
    </div>
  );
}
