import { redirect } from "next/navigation";

import { getRuntimeSession } from "@/lib/traceryx/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export default async function RuntimeEntryPage() {
  if (await getRuntimeSession()) redirect("/runtime/dashboard");
  redirect("/runtime/signup");
}
