import { redirect } from "next/navigation";

import { RuntimeAuthForm } from "@/components/traceryx/auth-form";
import { getRuntimeSession } from "@/lib/traceryx/auth";

export const dynamic = "force-dynamic";

export default async function SignupPage() {
  if (await getRuntimeSession()) redirect("/runtime/dashboard");
  return <main className="grid min-h-screen place-items-center bg-gradient-to-br from-emerald-50 via-white to-amber-50 p-5"><RuntimeAuthForm mode="signup" /></main>;
}
