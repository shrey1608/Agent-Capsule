"use client";

import * as React from "react";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  FileJson,
  LockKeyhole,
  PlayCircle,
  RefreshCcw,
  ShieldCheck,
} from "lucide-react";
import {
  LocalApiBridgeClient,
  LocalApiRequestError,
  normalizeLoopbackBridgeUrl,
  type ConsoleSnapshot,
  type BridgeStatus,
  emptySnapshot,
  type CustomerVerificationReport,
  type EnterpriseTrustRecordResult,
  type EvidenceRestoreSummary,
  type EvidenceCoverage,
  type LiveAgentRunResult,
  type ReviewSessionContext,
  type ScenarioSuiteResult
} from "@/lib/api-client";
import {
  artifactHashLabel,
  bridgeBadgeTone,
  bridgeHostLabel,
  bundledAgentTemplate,
  compactIdentifier,
  defaultAgentTemplate,
  defaultWorkspace,
  formatBytes,
  formatCount,
  formatDateTime,
  formatDurationMs,
  formatNumber,
  hasEnterpriseCommand,
  liveTestScenarios,
  liveRunLabel,
  liveRunTone,
  operatorPacketControlsEnabled,
  policyDecisionById,
  policyDecisionOptions,
  primaryAgentId,
  primaryEntrypoint,
  primaryInstrumentation,
  primarySourceFile,
  releaseGateCheckTone,
  riskTone,
  scorecardTone,
  sourceCheckoutExamplesEnabled,
  steps,
  talkTrack,
  type AccessContext,
  type AgentRecord,
  type AgentRisk,
  type AgentStatus,
  type BadgeTone,
  type EnterpriseReleaseChecklist,
  type EnterpriseRemediationRow,
  type EvidencePackageStatus,
  type LiveRunStatus,
  type LiveTestScenario,
  type PolicyDecisionId,
  type PolicyDecisionOption,
  type ProductionReviewCommand,
  type RecommendedPolicyResponse,
  type ReleaseGate,
  type ReleaseGateCheck,
  type ScenarioSuiteStatus,
  type StandardsPostureRow,
  type StepId,
  type WorkspaceContext
} from "@/lib/console-domain";
import { getStoredSessionToken, setEphemeralSessionToken } from "@/lib/session-token";
import type { ManifestInspection, PrivacyMap, RunSummary, SafeTrace } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger
} from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";

export function ConsoleWorkspace() {
  const [snapshot, setSnapshot] = React.useState<ConsoleSnapshot>(() => emptySnapshot(signedUrlRequiredStatus()));
  const [activeStep, setActiveStep] = React.useState<StepId>("overview");
  const [selectedAgentId, setSelectedAgentId] = React.useState<string | null>(null);
  const [agentSelectionTouched, setAgentSelectionTouched] = React.useState(false);
  const [selectedScenarioId, setSelectedScenarioId] = React.useState("sensitive-crm-egress");
  const [sessionToken, setSessionToken] = React.useState("");
  const [accessContext, setAccessContext] = React.useState<AccessContext>({});
  const [bridgeUrl, setBridgeUrl] = React.useState("http://127.0.0.1:3847");
  const [bridgeBaseUrl, setBridgeBaseUrl] = React.useState<string | null>(null);
  const [revealEnabled, setRevealEnabled] = React.useState(false);
  const [revealConfirmed, setRevealConfirmed] = React.useState(false);
  const [showSettings, setShowSettings] = React.useState(false);
  const [liveRunStatus, setLiveRunStatus] = React.useState<LiveRunStatus>({
    state: "idle",
    message: "No review run is loaded in this console session."
  });
  const [scenarioSuiteStatus, setScenarioSuiteStatus] = React.useState<ScenarioSuiteStatus>({
    state: "idle",
    message: sourceCheckoutExamplesEnabled
      ? "Run the developer scenario suite to compare bundled source-checkout tests."
      : "Production review uses the real run already captured by the local agent command."
  });
  const [evidencePackageStatus, setEvidencePackageStatus] = React.useState<EvidencePackageStatus>({
    state: "idle",
    message: "No evidence package has been generated in this console session."
  });
  const [policyChoices, setPolicyChoices] = React.useState<Record<string, PolicyDecisionId>>({});
  const [policyConfirmations, setPolicyConfirmations] = React.useState<Record<string, PolicyDecisionId>>({});

  React.useLayoutEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const queryJwt = params.get("jwt");
    if (queryJwt && isJwtLike(queryJwt)) {
      setEphemeralSessionToken(queryJwt);
    }
    scrubSensitiveUrlParams(params);
  }, []);

  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const queryJwt = params.get("jwt");
    const queryBridge = params.get("bridge");
    const storedToken = getStoredSessionToken();
    const token = queryJwt && isJwtLike(queryJwt)
      ? setEphemeralSessionToken(queryJwt)
      : storedToken && isJwtLike(storedToken)
        ? storedToken
        : "";
    const hasSignedJwt = isJwtLike(token);
    setSessionToken(token);
    setAccessContext(accessContextFromToken(token));
    scrubSensitiveUrlParams(params);

    const storedBridgeUrl = window.localStorage.getItem("agent-capsule-console-bridge-url");
    const bridgeCandidate = queryBridge || (hasSignedJwt ? storedBridgeUrl : null) || null;
    const normalizedBridge = normalizeLoopbackBridgeUrl(bridgeCandidate);
    setBridgeBaseUrl(normalizedBridge.baseUrl);
    if (queryBridge) {
      setBridgeUrl(queryBridge);
      if (normalizedBridge.baseUrl) {
        window.localStorage.setItem("agent-capsule-console-bridge-url", normalizedBridge.baseUrl);
      } else {
        window.localStorage.removeItem("agent-capsule-console-bridge-url");
      }
    } else if (storedBridgeUrl) {
      setBridgeUrl(normalizedBridge.baseUrl ?? storedBridgeUrl);
      if (!normalizedBridge.baseUrl) {
        window.localStorage.removeItem("agent-capsule-console-bridge-url");
      }
    }

    const client = new LocalApiBridgeClient(
      normalizedBridge.error || hasSignedJwt || !normalizedBridge.baseUrl ? bridgeCandidate : null,
      token
    );
    if (!hasSignedJwt) {
      setSnapshot(emptySnapshot(signedUrlRequiredStatus()));
    } else {
      client.loadSnapshot().then((nextSnapshot) => {
        setSnapshot(nextSnapshot);
        if (nextSnapshot.latestEvidence) {
          setEvidencePackageStatus(evidencePackageStatusFromRestoredEvidence(nextSnapshot.latestEvidence));
        }
      });
    }
    const endSession = () => {
      void client.endSession();
    };
    window.addEventListener("pagehide", endSession);
    return () => window.removeEventListener("pagehide", endSession);
  }, []);

  const agentOptions = React.useMemo(() => agentRecordsFromSnapshot(snapshot), [snapshot]);
  React.useEffect(() => {
    const defaultAgentId = agentOptions[0]?.id;
    if (!defaultAgentId) {
      return;
    }
    if (!agentSelectionTouched) {
      if (selectedAgentId !== defaultAgentId) {
        setSelectedAgentId(defaultAgentId);
      }
      return;
    }
    if (!agentOptions.some((agent) => agent.id === selectedAgentId)) {
      setSelectedAgentId(defaultAgentId);
    }
  }, [agentOptions, agentSelectionTouched, selectedAgentId]);

  const selectAgent = React.useCallback((agentId: string) => {
    setAgentSelectionTouched(true);
    setSelectedAgentId(agentId);
  }, []);

  const selectedAgentTemplate = agentOptions.find((agent) => agent.id === selectedAgentId) ?? agentOptions[0] ?? defaultAgentTemplate;
  const selectedAgent = React.useMemo(
    () => hydrateAgentFromSnapshot(selectedAgentTemplate, snapshot),
    [selectedAgentTemplate, snapshot]
  );
  const verifiedAccessContext = React.useMemo(
    () => accessContextFromSession(snapshot, accessContext),
    [snapshot, accessContext]
  );
  const workspace = React.useMemo(
    () => workspaceContext(snapshot, selectedAgent, verifiedAccessContext),
    [snapshot, selectedAgent, verifiedAccessContext]
  );
  const selectedScenario =
    liveTestScenarios.find((scenario) => scenario.id === selectedScenarioId) ?? liveTestScenarios[0];
  const currentRun = resolveRun(selectedAgent, snapshot.runs, liveRunStatus);
  const customerRunEligible = isCustomerRealAgentRun(currentRun);
  const externalReviewIneligible = Boolean(
    snapshot.source === "local-api" &&
    snapshot.runs.length > 0 &&
    !customerRunEligible &&
    !sourceCheckoutExamplesEnabled
  );
  const currentStepIndex = steps.findIndex((step) => step.id === activeStep);
  const developerSourceCheckoutActive = Boolean(
    sourceCheckoutExamplesEnabled &&
    selectedAgent.isBundledExample &&
    (selectedAgent.canRunScenarioSuite || liveRunStatus.agentExecutionMode === "source_checkout_example")
  );
  const selectedPolicyDecision =
    policyDecisionById[policyChoices[selectedAgent.id] ?? defaultPolicyDecisionId(selectedAgent)];
  const policyDecisionConfirmed = policyConfirmations[selectedAgent.id] === selectedPolicyDecision.id;

  React.useEffect(() => {
    const restoredAction = snapshot.latestEvidence?.evidence_package.selected_policy_response?.action;
    if (!restoredAction || !(restoredAction in policyDecisionById) || !selectedAgent.id) {
      return;
    }
    const restoredDecision = restoredAction as PolicyDecisionId;
    setPolicyChoices((current) => (
      current[selectedAgent.id] === restoredDecision
        ? current
        : { ...current, [selectedAgent.id]: restoredDecision }
    ));
    setPolicyConfirmations((current) => (
      current[selectedAgent.id] === restoredDecision
        ? current
        : { ...current, [selectedAgent.id]: restoredDecision }
    ));
  }, [selectedAgent.id, snapshot.latestEvidence?.package_id, snapshot.latestEvidence?.evidence_package.selected_policy_response?.action]);

  const releaseGate = buildReleaseGate(
    selectedPolicyDecision,
    policyDecisionConfirmed,
    scenarioSuiteStatus,
    evidencePackageStatus,
    developerSourceCheckoutActive,
    snapshot.manifest
  );
  const customerProofAllowed = Boolean(snapshot.session.customer_proof_allowed && customerRunEligible);
  const customerProofDisabledMessage = snapshot.session.customer_proof_allowed
    ? "This run is not eligible for external review evidence. Start a fresh real-agent review with `bash scripts/start-local-review.sh -- npm run agent`, replacing only the command after -- when needed."
    : "Reopen the private review link before generating client evidence. Diagnostic local sessions can inspect safe metadata but cannot create evidence packages, customer reports, or trust records.";
  const showWorkflowNavigation = snapshot.source !== "empty" && !externalReviewIneligible;

  const updateBridgeUrl = React.useCallback((value: string) => {
    const normalizedBridge = normalizeLoopbackBridgeUrl(value);
    setBridgeUrl(value);
    setBridgeBaseUrl(normalizedBridge.baseUrl);
    if (normalizedBridge.baseUrl) {
      window.localStorage.setItem("agent-capsule-console-bridge-url", normalizedBridge.baseUrl);
    } else {
      window.localStorage.removeItem("agent-capsule-console-bridge-url");
    }
  }, []);

  const handleRunLiveAgent = React.useCallback(async () => {
    if (!sourceCheckoutExamplesEnabled) {
      setLiveRunStatus({
        state: "error",
        message: "Developer source-checkout scenarios are disabled in the production review console. Run a real agent command with `bash scripts/start-local-review.sh --`."
      });
      return;
    }

    setLiveRunStatus({
      state: "running",
      message: `Running ${selectedAgent.name} through the local review service.`,
      agentId: selectedAgent.id,
      scenarioId: selectedScenario.id,
      scenarioName: selectedScenario.title,
      expectedResult: selectedScenario.expectedResult
    });

    if (!bridgeBaseUrl) {
      setLiveRunStatus({
        state: "error",
        message: "Start the real-agent review with the populated packet command, then reopen the private local review link.",
        agentId: selectedAgent.id,
        scenarioId: selectedScenario.id,
        scenarioName: selectedScenario.title,
        expectedResult: selectedScenario.expectedResult
      });
      return;
    }

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const result = await client.runLiveAgent(selectedAgent.id, selectedScenario.id);
      if (!result) {
        throw new Error("Live agent endpoint unavailable");
      }
      setSnapshot((previous) => snapshotWithLiveResult(previous, result));
      const agentExecutionMode = result.agent_under_test?.execution_mode ??
        (selectedAgent.sourceFile === primarySourceFile ? "source_checkout_example" : undefined);
      setLiveRunStatus({
        state: "ready",
        message: result.message,
        agentId: selectedAgent.id,
        scenarioId: result.test_scenario?.id ?? selectedScenario.id,
        scenarioName: result.test_scenario?.name ?? selectedScenario.title,
        resultStatus: result.test_result?.status,
        resultSummary: result.test_result?.summary,
        expectedResult: result.test_result?.expected_result ?? selectedScenario.expectedResult,
        encryptedPayloads: result.test_result?.encrypted_payloads ?? result.proof.encrypted_payloads,
        safePayloadsOnly: result.test_result?.safe_payloads_only ?? true,
        runId: result.run.run_id,
        traceId: result.run.trace_id,
        spanCount: result.run.span_count ?? result.safe_trace.spans.length,
        findings: result.proof.policy_findings,
        agentExecutionMode,
        agentSourceFile: result.agent_under_test?.source_file,
        agentEntrypoint: result.agent_under_test?.entrypoint,
        agentInstrumentation: result.agent_under_test?.instrumentation
      });
      setEvidencePackageStatus({
        state: "idle",
        message: "Live run captured. Generate an evidence package from the proof step."
      });
      setActiveStep("flow");
    } catch (error) {
      setLiveRunStatus({
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service did not answer. No private payload was requested."),
        agentId: selectedAgent.id,
        scenarioId: selectedScenario.id,
        scenarioName: selectedScenario.title,
        expectedResult: selectedScenario.expectedResult
      });
    }
  }, [bridgeBaseUrl, selectedAgent, selectedScenario, sessionToken]);

  const handleRunScenarioSuite = React.useCallback(async () => {
    if (!sourceCheckoutExamplesEnabled) {
      setScenarioSuiteStatus({
        state: "error",
        message: "Developer source-checkout suites are disabled in the production review console. Run a real agent command with `bash scripts/start-local-review.sh --`."
      });
      return;
    }

    setScenarioSuiteStatus({
      state: "running",
      message: `Running all privacy scenarios for ${selectedAgent.name}.`,
      agentId: selectedAgent.id
    });

    if (!bridgeBaseUrl) {
      setScenarioSuiteStatus({
        state: "error",
        message: "Start the real-agent review with the populated packet command, then reopen the private local review link.",
        agentId: selectedAgent.id
      });
      return;
    }

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const result = await client.runScenarioSuite(selectedAgent.id);
      if (!result) {
        throw new Error("Scenario suite endpoint unavailable");
      }
      setScenarioSuiteStatus({
        state: "ready",
        message: "Scenario suite captured as encrypted local traces.",
        suiteId: result.suite_id,
        agentId: result.agent_id,
        overallStatus: result.overall_status,
        scenarioCount: result.scenario_count,
        totalFindings: result.total_findings,
        safePayloadsOnly: result.safe_payloads_only,
        results: result.results,
        nextAction: result.next_action
      });
    } catch (error) {
      setScenarioSuiteStatus({
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not run the scenario suite. No private payload was requested."),
        agentId: selectedAgent.id
      });
    }
  }, [bridgeBaseUrl, selectedAgent, sessionToken]);

  const handleOpenSuiteResult = React.useCallback(async (result: ScenarioSuiteResult) => {
    const scenario = liveTestScenarios.find((item) => item.id === result.scenario_id) ?? selectedScenario;
    const nextStatus: LiveRunStatus = {
      state: "ready",
      message: "Suite result opened from safe run metadata.",
      agentId: selectedAgent.id,
      scenarioId: scenario.id,
      scenarioName: result.scenario_name,
      resultStatus: result.status,
      resultSummary: result.summary,
      expectedResult: result.expected_result,
      encryptedPayloads: result.encrypted_payloads,
      safePayloadsOnly: result.safe_payloads_only,
      runId: result.run_id,
      traceId: result.trace_id,
      spanCount: 4,
      findings: result.finding_count
    };

    if (!bridgeBaseUrl) {
      setLiveRunStatus({
        ...nextStatus,
        state: "error",
        message: "Open the private review link before opening suite run evidence."
      });
      return;
    }

    setLiveRunStatus({
      ...nextStatus,
      state: "running",
      message: "Opening suite result from local safe metadata."
    });

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const opened = await client.loadRunEvidence(result.run_id);
      if (!opened) {
        throw new Error("Suite run evidence unavailable");
      }
      setSnapshot((previous) => ({
        ...previous,
        runs: [
          opened.run,
          ...previous.runs.filter((run) => run.run_id !== opened.run.run_id)
        ],
        safeTrace: opened.safe_trace,
        privacyMap: opened.privacy_map,
        replayComparison: opened.replay_comparison,
        source: "local-api"
      }));
      setLiveRunStatus({
        ...nextStatus,
        state: "ready",
        spanCount: opened.run.span_count || opened.safe_trace.spans.length,
        message: "Suite result opened from local safe metadata."
      });
      setEvidencePackageStatus({
        state: "idle",
        message: "Suite result opened. Generate an evidence package from the proof step."
      });
      setActiveStep("flow");
    } catch (error) {
      setLiveRunStatus({
        ...nextStatus,
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not open this suite result.")
      });
    }
  }, [bridgeBaseUrl, selectedAgent.id, selectedScenario, sessionToken]);

  const handleCreateEvidencePackage = React.useCallback(async () => {
    if (!policyDecisionConfirmed) {
      setEvidencePackageStatus({
        state: "error",
        message: "Confirm the selected policy response before generating evidence."
      });
      return;
    }
    const policyResponse = policyResponsePayload(selectedPolicyDecision, snapshot.privacyMap);
    const coverage = evidenceCoverageFromSuite(scenarioSuiteStatus);
    if (!customerProofAllowed) {
      setEvidencePackageStatus({
        state: "error",
        message: customerProofDisabledMessage
      });
      return;
    }
    setEvidencePackageStatus({
      state: "building",
      message: "Building a safe evidence package from trace metadata, privacy map, and policy response."
    });

    if (!bridgeBaseUrl) {
      setEvidencePackageStatus({
        state: "error",
        message: "Open the private review link before generating a stored evidence package."
      });
      return;
    }

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const result = await client.createEvidencePackage(currentRun.run_id, policyResponse, coverage);
      if (!result) {
        throw new Error("Evidence package endpoint unavailable");
      }
      setEvidencePackageStatus({
        state: "ready",
        message: "Evidence package generated without plaintext payloads.",
        packageId: result.package_id,
        filename: result.download_filename,
        relativePath: result.artifact?.relative_path,
        sha256: result.artifact?.sha256,
        sidecarPath: result.artifact?.sidecar_relative_path,
        verificationStatus: result.artifact?.verification_status,
        ciStatus: result.ci_gate.summary,
        ciCommand: result.ci_gate.ci_command ?? result.policy_patch?.ci_command,
        policyPatchPath: result.policy_patch?.artifact?.relative_path ?? result.ci_gate.policy_patch_path,
        policyPatchSha256: result.policy_patch?.artifact?.sha256 ?? result.ci_gate.policy_patch_sha256,
        policyPatchVerificationStatus: result.policy_patch?.artifact?.verification_status,
        policyPatchVerified: result.ci_gate.policy_patch_verified,
        policyPatchAction: result.policy_patch?.selected_action,
        policyPatchDestinationCount: result.policy_patch?.destination_count,
        source: "local-api"
      });
    } catch (error) {
      setEvidencePackageStatus({
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not generate the package. No plaintext payload was requested.")
      });
    }
  }, [bridgeBaseUrl, currentRun, customerProofAllowed, customerProofDisabledMessage, policyDecisionConfirmed, scenarioSuiteStatus, selectedPolicyDecision, sessionToken, snapshot]);

  const handleVerifyEvidencePackage = React.useCallback(async () => {
    if (!evidencePackageStatus.packageId) {
      return;
    }
    if (!bridgeBaseUrl) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: "Open the private review link before verifying a saved artifact."
      }));
      return;
    }

    setEvidencePackageStatus((current) => ({
      ...current,
      state: "verifying",
      message: "Recomputing the saved package hash and comparing it with the sidecar."
    }));

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const result = await client.verifyEvidencePackage(evidencePackageStatus.packageId);
      if (!result) {
        throw new Error("Evidence verification endpoint unavailable");
      }
      setEvidencePackageStatus((current) => ({
        ...current,
        state: result.verification_status === "verified" ? "ready" : "error",
        message: result.verification_status === "verified"
          ? "Saved package hash matches the sidecar."
          : "Saved package hash does not match the sidecar.",
        sha256: result.sha256,
        sidecarPath: result.artifact.sidecar_relative_path,
        relativePath: result.artifact.relative_path,
        verificationStatus: result.verification_status
      }));
    } catch (error) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not verify the saved package.")
      }));
    }
  }, [bridgeBaseUrl, evidencePackageStatus.packageId, sessionToken]);

  const handleCreateCustomerReport = React.useCallback(async () => {
    if (!evidencePackageStatus.packageId) {
      return;
    }

    if (!customerProofAllowed) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: customerProofDisabledMessage
      }));
      return;
    }

    if (!bridgeBaseUrl) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: "Open the private review link before building a customer report."
      }));
      return;
    }

    setEvidencePackageStatus((current) => ({
      ...current,
      state: "verifying",
      message: "Building a customer report from the saved evidence package."
    }));

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const result = await client.getCustomerVerificationReport(evidencePackageStatus.packageId);
      if (!result) {
        throw new Error("Customer report endpoint unavailable");
      }
      const trustRecordEligible = canCreateTrustRecord(result.agent_under_test);
      const trustRecord = trustRecordEligible
        ? await client.getEnterpriseTrustRecord(evidencePackageStatus.packageId)
        : null;
      if (trustRecordEligible && !trustRecord) {
        throw new Error("Enterprise trust record endpoint unavailable");
      }
      setEvidencePackageStatus((current) => ({
        ...current,
        state: result.verification.status === "verified" ? "ready" : "error",
        message: trustRecord
          ? "Customer report generated and enterprise trust record signed."
          : "Customer report generated from saved evidence package.",
        customerReportStatus: customerReportStatusLabel(result),
        customerReportHeadline: result.customer_summary.headline,
        customerReportDestinations: result.privacy_summary.destination_count,
        customerReportFindings: result.privacy_summary.finding_count,
        customerReportControls: result.controls.length,
        customerReportPath: result.artifact?.relative_path,
        customerReportSha256: result.artifact?.sha256,
        customerReportSidecarPath: result.artifact?.sidecar_relative_path,
        customerReportVerificationStatus: result.artifact?.verification_status,
        customerReport: result,
        ciStatus: result.ci_gate.summary,
        ciCommand: result.ci_gate.ci_command ?? result.policy_patch?.ci_command,
        policyPatchPath: result.policy_patch?.artifact?.relative_path ?? result.ci_gate.policy_patch_path,
        policyPatchSha256: result.policy_patch?.artifact?.sha256 ?? result.ci_gate.policy_patch_sha256,
        policyPatchVerificationStatus: result.policy_patch?.artifact?.verification_status,
        policyPatchVerified: result.ci_gate.policy_patch_verified,
        policyPatchAction: result.policy_patch?.selected_action,
        policyPatchDestinationCount: result.policy_patch?.destination_count,
        verificationStatus: result.verification.status,
        sha256: result.verification.sha256,
        sidecarPath: result.verification.sidecar,
        ...trustRecordStatusFields(trustRecord, trustRecordEligible)
      }));
    } catch (error) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not build the customer report.")
      }));
    }
  }, [
    bridgeBaseUrl,
    customerProofAllowed,
    customerProofDisabledMessage,
    evidencePackageStatus.packageId,
    sessionToken
  ]);

  const handleCompleteEvidencePackage = React.useCallback(async () => {
    if (!policyDecisionConfirmed) {
      setEvidencePackageStatus({
        state: "error",
        message: "Confirm the selected policy response before completing evidence."
      });
      return;
    }
    const policyResponse = policyResponsePayload(selectedPolicyDecision, snapshot.privacyMap);
    const coverage = evidenceCoverageFromSuite(scenarioSuiteStatus);

    if (!customerProofAllowed) {
      setEvidencePackageStatus({
        state: "error",
        message: customerProofDisabledMessage
      });
      return;
    }

    if (!bridgeBaseUrl) {
      setEvidencePackageStatus({
        state: "error",
        message: "Open the private review link before completing a stored evidence package."
      });
      return;
    }

    setEvidencePackageStatus({
      state: "building",
      message: "Generating verified evidence, signing the trust record, and creating the customer return zip."
    });

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const packageResult = await client.createEvidencePackage(currentRun.run_id, policyResponse, coverage);
      if (!packageResult) {
        throw new Error("Evidence package endpoint unavailable");
      }
      setEvidencePackageStatus({
        state: "verifying",
        message: "Evidence package generated. Verifying the saved package hash.",
        packageId: packageResult.package_id,
        filename: packageResult.download_filename,
        relativePath: packageResult.artifact?.relative_path,
        sha256: packageResult.artifact?.sha256,
        sidecarPath: packageResult.artifact?.sidecar_relative_path,
        verificationStatus: packageResult.artifact?.verification_status,
        ciStatus: packageResult.ci_gate.summary,
        ciCommand: packageResult.ci_gate.ci_command ?? packageResult.policy_patch?.ci_command,
        policyPatchPath: packageResult.policy_patch?.artifact?.relative_path ?? packageResult.ci_gate.policy_patch_path,
        policyPatchSha256: packageResult.policy_patch?.artifact?.sha256 ?? packageResult.ci_gate.policy_patch_sha256,
        policyPatchVerificationStatus: packageResult.policy_patch?.artifact?.verification_status,
        policyPatchVerified: packageResult.ci_gate.policy_patch_verified,
        policyPatchAction: packageResult.policy_patch?.selected_action,
        policyPatchDestinationCount: packageResult.policy_patch?.destination_count,
        source: "local-api"
      });

      const verification = await client.verifyEvidencePackage(packageResult.package_id);
      if (!verification) {
        throw new Error("Evidence verification endpoint unavailable");
      }

      const report = await client.getCustomerVerificationReport(packageResult.package_id);
      if (!report) {
        throw new Error("Customer report endpoint unavailable");
      }
      const trustRecordEligible = canCreateTrustRecord(report.agent_under_test);
      const trustRecord = trustRecordEligible
        ? await client.getEnterpriseTrustRecord(packageResult.package_id)
        : null;
      if (trustRecordEligible && !trustRecord) {
        throw new Error("Enterprise trust record endpoint unavailable");
      }
      const customerReturn = trustRecordEligible
        ? await client.createCustomerReturnPackage(packageResult.package_id)
        : null;
      if (trustRecordEligible && !customerReturn) {
        throw new Error("Customer return package endpoint unavailable");
      }

      setEvidencePackageStatus({
        state: verification.verification_status === "verified" ? "ready" : "error",
        message: customerReturn
          ? "Customer-safe evidence zip created. Share this zip and its .sha256 sidecar; do not share private review links, tokens, raw traces, or encrypted sidecars."
          : trustRecord
            ? "Evidence package generated, hash verified, customer report built, and trust record signed."
            : "Evidence package generated, hash verified, and customer report built.",
        packageId: packageResult.package_id,
        filename: packageResult.download_filename,
        relativePath: verification.artifact.relative_path,
        sha256: verification.sha256,
        sidecarPath: verification.artifact.sidecar_relative_path,
        verificationStatus: verification.verification_status,
        ciStatus: packageResult.ci_gate.summary,
        ciCommand: report.ci_gate.ci_command ?? report.policy_patch?.ci_command ?? packageResult.ci_gate.ci_command,
        policyPatchPath: report.policy_patch?.artifact?.relative_path ?? packageResult.policy_patch?.artifact?.relative_path ?? report.ci_gate.policy_patch_path,
        policyPatchSha256: report.policy_patch?.artifact?.sha256 ?? packageResult.policy_patch?.artifact?.sha256 ?? report.ci_gate.policy_patch_sha256,
        policyPatchVerificationStatus: report.policy_patch?.artifact?.verification_status ?? packageResult.policy_patch?.artifact?.verification_status,
        policyPatchVerified: report.ci_gate.policy_patch_verified ?? packageResult.ci_gate.policy_patch_verified,
        policyPatchAction: report.policy_patch?.selected_action ?? packageResult.policy_patch?.selected_action,
        policyPatchDestinationCount: report.policy_patch?.destination_count ?? packageResult.policy_patch?.destination_count,
        customerReportStatus: customerReportStatusLabel(report),
        customerReportHeadline: report.customer_summary.headline,
        customerReportDestinations: report.privacy_summary.destination_count,
        customerReportFindings: report.privacy_summary.finding_count,
        customerReportControls: report.controls.length,
        customerReportPath: report.artifact?.relative_path,
        customerReportSha256: report.artifact?.sha256,
        customerReportSidecarPath: report.artifact?.sidecar_relative_path,
        customerReportVerificationStatus: report.artifact?.verification_status,
        customerReport: report,
        ...trustRecordStatusFields(trustRecord, trustRecordEligible),
        ...(customerReturn
          ? {
              customerReturnPackagePath: customerReturn.zip.relative_path,
              customerReturnPackageSha256: customerReturn.zip.sha256,
              customerReturnPackageSidecarPath: customerReturn.zip.sidecar_relative_path,
              customerReturnPackageStatus: customerReturn.zip.verification_status,
              customerReturnPackage: customerReturn
            }
          : {}),
        source: "local-api"
      });
    } catch (error) {
      setEvidencePackageStatus({
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not complete the evidence package. No plaintext payload was requested.")
      });
    }
  }, [
    bridgeBaseUrl,
    currentRun,
    customerProofAllowed,
    customerProofDisabledMessage,
    policyDecisionConfirmed,
    scenarioSuiteStatus,
    selectedPolicyDecision,
    sessionToken,
    snapshot
  ]);

  const handleCreateTrustRecord = React.useCallback(async () => {
    if (!evidencePackageStatus.packageId || !evidencePackageStatus.customerReport) {
      return;
    }

    if (!customerProofAllowed) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: customerProofDisabledMessage
      }));
      return;
    }

    if (!bridgeBaseUrl) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: "Open the private review link before signing a trust record."
      }));
      return;
    }

    const trustRecordEligible = canCreateTrustRecord(evidencePackageStatus.customerReport.agent_under_test);
    if (!trustRecordEligible) {
      setEvidencePackageStatus((current) => ({
        ...current,
        ...trustRecordStatusFields(null, false),
        state: "ready",
        message: "Trust records require a real local customer agent run."
      }));
      return;
    }

    setEvidencePackageStatus((current) => ({
      ...current,
      state: "verifying",
      message: "Signing the enterprise trust record from the saved package and customer report."
    }));

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const trustRecord = await client.getEnterpriseTrustRecord(evidencePackageStatus.packageId);
      if (!trustRecord) {
        throw new Error("Enterprise trust record endpoint unavailable");
      }
      setEvidencePackageStatus((current) => ({
        ...current,
        ...trustRecordStatusFields(trustRecord, true),
        state: trustRecord.verification.verification_status === "verified" ? "ready" : "error",
        message: "Enterprise trust record signed and verified."
      }));
    } catch (error) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not sign the enterprise trust record.")
      }));
    }
  }, [
    bridgeBaseUrl,
    customerProofAllowed,
    customerProofDisabledMessage,
    evidencePackageStatus.customerReport,
    evidencePackageStatus.packageId,
    sessionToken
  ]);

  const handleCreateCustomerReturnPackage = React.useCallback(async () => {
    if (!evidencePackageStatus.packageId || !evidencePackageStatus.trustRecordPath) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: "Complete the evidence package and signed trust record before creating the customer return zip."
      }));
      return;
    }

    if (!customerProofAllowed) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: customerProofDisabledMessage
      }));
      return;
    }

    if (!bridgeBaseUrl) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: "Open the private review link before creating a customer return zip."
      }));
      return;
    }

    setEvidencePackageStatus((current) => ({
      ...current,
      state: "verifying",
      message: "Creating a customer-safe return zip from verified artifacts."
    }));

    try {
      const client = new LocalApiBridgeClient(bridgeBaseUrl, sessionToken);
      const customerReturn = await client.createCustomerReturnPackage(evidencePackageStatus.packageId);
      if (!customerReturn) {
        throw new Error("Customer return package endpoint unavailable");
      }
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "ready",
        message: "Customer-safe evidence zip created. Share this zip and its .sha256 sidecar; do not share private review links, tokens, raw traces, or encrypted sidecars.",
        customerReturnPackagePath: customerReturn.zip.relative_path,
        customerReturnPackageSha256: customerReturn.zip.sha256,
        customerReturnPackageSidecarPath: customerReturn.zip.sidecar_relative_path,
        customerReturnPackageStatus: customerReturn.zip.verification_status,
        customerReturnPackage: customerReturn
      }));
    } catch (error) {
      setEvidencePackageStatus((current) => ({
        ...current,
        state: "error",
        message: bridgeActionErrorMessage(error, "The local review service could not create the customer return zip.")
      }));
    }
  }, [
    bridgeBaseUrl,
    customerProofAllowed,
    customerProofDisabledMessage,
    evidencePackageStatus.packageId,
    evidencePackageStatus.trustRecordPath,
    sessionToken
  ]);

  return (
    <main className="workspace-shell">
      <WorkspaceSidePanel
        activeStep={activeStep}
        currentStepIndex={currentStepIndex}
        setActiveStep={setActiveStep}
        showWorkflowNavigation={showWorkflowNavigation}
        workspace={workspace}
        selectedAgent={selectedAgent}
        snapshot={snapshot}
        accessContext={verifiedAccessContext}
        evidencePackageStatus={evidencePackageStatus}
        releaseGate={releaseGate}
        onOpenSettings={() => setShowSettings((value) => !value)}
      />

      <div className="workspace-main">
        <header className="workspace-header">
          <div className="workspace-title-block">
            <div className="eyebrow">{snapshot.source === "empty" ? "Open review workspace" : workspace.environment}</div>
            <div className="workspace-page-title">{workspace.name}</div>
            <p>{workspace.description}</p>
          </div>
          <div className="header-actions">
            <Badge tone={bridgeBadgeTone(snapshot.bridgeStatus)}>
              {snapshot.bridgeStatus.title}
            </Badge>
            <Button variant="outline" onClick={() => setShowSettings((value) => !value)}>
              <LockKeyhole className="h-4 w-4" aria-hidden="true" />
              Review link settings
            </Button>
          </div>
        </header>

        <TrustStrip
          workspace={workspace}
          accessContext={verifiedAccessContext}
          bridgeBaseUrl={bridgeBaseUrl}
          snapshot={snapshot}
          evidencePackageStatus={evidencePackageStatus}
        />

        {showSettings ? (
          <LocalSettings
            bridgeUrl={bridgeUrl}
            setBridgeUrl={updateBridgeUrl}
            sessionToken={sessionToken}
            jwtVerified={snapshot.session.jwt_verified}
            customerProofAllowed={customerProofAllowed}
            revealEnabled={revealEnabled}
            setRevealEnabled={setRevealEnabled}
            revealConfirmed={revealConfirmed}
            setRevealConfirmed={setRevealConfirmed}
          />
        ) : null}

        {snapshot.source === "empty" ? (
          <RuntimeConnectionPanel
            bridgeUrl={bridgeUrl}
            bridgeStatus={snapshot.bridgeStatus}
            setBridgeUrl={updateBridgeUrl}
            onOpenSettings={() => setShowSettings(true)}
          />
        ) : externalReviewIneligible ? (
          <SourceCheckoutDisabledPanel
            bridgeStatus={snapshot.bridgeStatus}
            reviewSession={snapshot.session.review_session}
          />
        ) : (
          <>
            <WorkspaceVerdictBanner
              releaseGate={releaseGate}
              selectedAgent={selectedAgent}
              currentRun={currentRun}
              scenarioSuiteStatus={scenarioSuiteStatus}
              evidencePackageStatus={evidencePackageStatus}
              requiresScenarioSuite={developerSourceCheckoutActive}
              setActiveStep={setActiveStep}
            />

            <section className="workspace-layout">
              <section className="stage-panel">
                {activeStep === "overview" ? (
                  <OverviewStep
                    workspace={workspace}
                    setActiveStep={setActiveStep}
                    snapshot={snapshot}
                    manifest={snapshot.manifest}
                    currentRun={currentRun}
                    selectedAgent={selectedAgent}
                    agentOptions={agentOptions}
                    setSelectedAgentId={selectAgent}
                    selectedScenario={selectedScenario}
                    setSelectedScenarioId={setSelectedScenarioId}
                    releaseGate={releaseGate}
                    liveRunStatus={liveRunStatus}
                    scenarioSuiteStatus={scenarioSuiteStatus}
                    onRunLiveAgent={handleRunLiveAgent}
                    onRunScenarioSuite={handleRunScenarioSuite}
                    onOpenSuiteResult={handleOpenSuiteResult}
                  />
                ) : null}
                {activeStep === "agents" ? (
                  <AgentStep
                    selectedAgent={selectedAgent}
                    agentOptions={agentOptions}
                    setSelectedAgentId={selectAgent}
                    setActiveStep={setActiveStep}
                  />
                ) : null}
                {activeStep === "flow" ? (
                  <FlowStep
                    selectedAgent={selectedAgent}
                    selectedScenario={selectedScenario}
                    currentRun={currentRun}
                    liveRunStatus={liveRunStatus}
                    requiresScenarioSuite={developerSourceCheckoutActive}
                    safeTrace={snapshot.safeTrace}
                    privacyMap={snapshot.privacyMap}
                    policyDecision={selectedPolicyDecision}
                    policyDecisionConfirmed={policyDecisionConfirmed}
                    setPolicyDecision={(decisionId) => {
                      setPolicyChoices((current) => ({
                        ...current,
                        [selectedAgent.id]: decisionId
                      }));
                      setPolicyConfirmations((current) => {
                        const next = { ...current };
                        delete next[selectedAgent.id];
                        return next;
                      });
                      setEvidencePackageStatus({
                        state: "idle",
                        message: "Policy response changed. Generate a fresh evidence package from the proof step."
                      });
                    }}
                    confirmPolicyDecision={() => {
                      setPolicyConfirmations((current) => ({
                        ...current,
                        [selectedAgent.id]: selectedPolicyDecision.id
                      }));
                      setEvidencePackageStatus({
                        state: "idle",
                        message: "Policy response confirmed. Complete the evidence package from the proof step."
                      });
                    }}
                    setActiveStep={setActiveStep}
                  />
                ) : null}
                {activeStep === "proof" ? (
                  <ProofStep
                    selectedAgent={selectedAgent}
                    currentRun={currentRun}
                    snapshot={snapshot}
                    policyDecision={selectedPolicyDecision}
                    policyDecisionConfirmed={policyDecisionConfirmed}
                    scenarioSuiteStatus={scenarioSuiteStatus}
                    releaseGate={releaseGate}
                    manifest={snapshot.manifest}
                    evidencePackageStatus={evidencePackageStatus}
                    onCreateEvidencePackage={handleCreateEvidencePackage}
                    onVerifyEvidencePackage={handleVerifyEvidencePackage}
                    onCreateCustomerReport={handleCreateCustomerReport}
                    onCreateTrustRecord={handleCreateTrustRecord}
                    onCreateCustomerReturnPackage={handleCreateCustomerReturnPackage}
                    onCompleteEvidencePackage={handleCompleteEvidencePackage}
                    customerProofAllowed={customerProofAllowed}
                    customerProofDisabledMessage={customerProofDisabledMessage}
                    setActiveStep={setActiveStep}
                  />
                ) : null}
              </section>
            </section>
          </>
        )}
      </div>
    </main>
  );
}

function WorkspaceSidePanel({
  activeStep,
  currentStepIndex,
  setActiveStep,
  showWorkflowNavigation,
  workspace,
  selectedAgent,
  snapshot,
  accessContext,
  evidencePackageStatus,
  releaseGate,
  onOpenSettings
}: {
  activeStep: StepId;
  currentStepIndex: number;
  setActiveStep: (step: StepId) => void;
  showWorkflowNavigation: boolean;
  workspace: WorkspaceContext;
  selectedAgent: AgentRecord;
  snapshot: ConsoleSnapshot;
  accessContext: AccessContext;
  evidencePackageStatus: EvidencePackageStatus;
  releaseGate: ReleaseGate;
  onOpenSettings: () => void;
}) {
  const reviewOwner = reviewCompanyName(accessContext.company) ?? workspace.reviewer;
  const evidenceStatus = evidencePackageStatus.customerReturnPackagePath
    ? "Return zip ready"
    : evidencePackageStatus.trustRecordPath
      ? "Trust record ready"
      : evidencePackageStatus.customerReportPath
        ? "Customer report ready"
        : "Evidence pending";
  return (
    <aside className="workspace-sidebar" aria-label="SaaS workspace side panel">
      <div className="brand-block sidebar-brand">
        <div className="brand-mark" aria-hidden="true">
          <ShieldCheck className="size-5" />
        </div>
        <div>
          <div className="eyebrow">Agent Capsule evidence workspace</div>
          <h1>TracerYX Review Console</h1>
        </div>
      </div>

      <section className="sidebar-section" aria-label="Review session summary">
        <div className="sidebar-section-heading">
          <span>Workspace</span>
          <Badge tone={bridgeBadgeTone(snapshot.bridgeStatus)}>{snapshot.bridgeStatus.title}</Badge>
        </div>
        <div className="sidebar-status-card" aria-label="Side panel review status">
          <strong>{showWorkflowNavigation ? releaseGate.label : "Private review link required"}</strong>
          <span>{reviewOwner}</span>
          <small>{showWorkflowNavigation ? selectedAgent.name : "Open a private link to load the review session."}</small>
        </div>
      </section>

      {showWorkflowNavigation ? (
        <section className="sidebar-section">
          <div className="guide-card">
            <div className="eyebrow">Workflow</div>
            <h2>Workspace sections</h2>
            <p>Review the connected run, data movement, and client-ready evidence package.</p>
          </div>
          <nav className="step-nav" aria-label="Workspace sections">
            {steps.map((step, index) => {
              const active = activeStep === step.id;
              const complete = index < currentStepIndex;
              return (
                <button
                  key={step.id}
                  className={["step-button", active ? "step-button-active" : "", complete ? "step-button-complete" : ""].join(" ")}
                  onClick={() => setActiveStep(step.id)}
                  aria-current={active ? "step" : undefined}
                  type="button"
                >
                  <span className="step-number">{complete ? <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> : index + 1}</span>
                  <span>
                    <span className="step-title">{step.plainTitle}</span>
                    <span className="step-helper">{step.helper}</span>
                  </span>
                </button>
              );
            })}
          </nav>
          <div className="talk-track">
            <div className="eyebrow">Review guidance</div>
            <p>{talkTrack(activeStep, selectedAgent)}</p>
          </div>
        </section>
      ) : (
        <section className="sidebar-section" aria-label="Open review setup">
          <div className="sidebar-section-heading">
            <span>Review setup</span>
          </div>
          <ol className="sidebar-setup-list">
            <li>
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              <span>Run real agent command</span>
            </li>
            <li>
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              <span>Open private review link</span>
            </li>
            <li>
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              <span>Build customer evidence</span>
            </li>
          </ol>
        </section>
      )}

      <section className="sidebar-section sidebar-footer" aria-label="Local assurance state">
        <div className="sidebar-metric-grid">
          <div>
            <span>Access</span>
            <strong>{snapshot.session.jwt_verified ? "Verified" : "Not connected"}</strong>
          </div>
          <div>
            <span>Evidence</span>
            <strong>{evidenceStatus}</strong>
          </div>
        </div>
        <Button variant="outline" onClick={onOpenSettings}>
          <LockKeyhole className="h-4 w-4" aria-hidden="true" />
          Review link settings
        </Button>
      </section>
    </aside>
  );
}

function RuntimeConnectionPanel({
  bridgeUrl,
  bridgeStatus,
  setBridgeUrl,
  onOpenSettings
}: {
  bridgeUrl: string;
  bridgeStatus: BridgeStatus;
  setBridgeUrl: (value: string) => void;
  onOpenSettings: () => void;
}) {
  const isNoRuns = bridgeStatus.state === "no_runs";
  const [signedReviewUrl, setSignedReviewUrl] = React.useState("");
  const [signedReviewUrlError, setSignedReviewUrlError] = React.useState("");
  const [showCommandBuilder, setShowCommandBuilder] = React.useState(false);
  const signedReviewUrlReady = signedReviewUrl.trim().length > 0;
  const openSignedReviewUrl = React.useCallback(() => {
    const value = signedReviewUrl.trim();
    if (!value) {
      return;
    }
    try {
      const url = new URL(value);
      const loopbackHosts = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
      if (url.protocol !== "http:" || !loopbackHosts.has(url.hostname) || !url.port) {
        setSignedReviewUrlError("Paste the private local review link from your review packet.");
        return;
      }
      if (!url.searchParams.has("bridge") || !url.searchParams.has("jwt")) {
        setSignedReviewUrlError("Use the complete private review link from the launcher output.");
        return;
      }
      setSignedReviewUrlError("");
      window.location.assign(url.toString());
    } catch {
      setSignedReviewUrlError("Enter the complete private local review link.");
      return;
    }
  }, [signedReviewUrl]);
  const focusCommandBuilder = React.useCallback(() => {
    setShowCommandBuilder(true);
    const target = document.getElementById("operator-setup");
    window.setTimeout(() => {
      target?.scrollIntoView({ behavior: "smooth", block: "start" });
      document.querySelector<HTMLInputElement>("[data-review-command-input='agent-checkout']")?.focus();
    }, 160);
  }, []);
  return (
    <section className="runtime-empty-panel" aria-label="Private review link">
      <div className="runtime-empty-copy">
        <Badge tone={isNoRuns ? "amber" : "blue"}>{isNoRuns ? "Review link connected" : "Private review link needed"}</Badge>
        <h2>{isNoRuns ? "Run your instrumented agent next." : "Open your review workspace."}</h2>
        <p>
          No hosted account is required. Paste the private local review link after your real agent
          run finishes; this workspace shows safe metadata, policy findings, and client-ready
          evidence for that review session.
        </p>
        <div className="signed-review-url-card" aria-label="Open private review link">
          <div>
            <h3>Open private review link</h3>
            <p>Use the full link printed after the real-agent launcher finishes.</p>
          </div>
          <label className="signed-review-url-input">
            <span>Private review link</span>
            <input
              value={signedReviewUrl}
              onChange={(event) => {
                setSignedReviewUrl(event.target.value);
                setSignedReviewUrlError("");
              }}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  openSignedReviewUrl();
                }
              }}
              placeholder="Paste private review link"
            />
          </label>
          {signedReviewUrlError ? <small role="alert">{signedReviewUrlError}</small> : null}
          <div className="signed-review-url-actions">
            <Button onClick={openSignedReviewUrl} disabled={!signedReviewUrlReady}>
              Open review
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
            <Button variant="outline" onClick={focusCommandBuilder}>
              Prepare review commands
            </Button>
          </div>
        </div>
        <ol className="runtime-review-checklist" aria-label="Real-agent review checklist">
          <li>
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            <span>Real model/tool spans with destinations and observed data classes.</span>
          </li>
          <li>
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            <span>Plaintext prompts, documents, model outputs, and tool payloads stay out of the browser.</span>
          </li>
          <li>
            <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
            <span>Verifier artifacts are hash-bound to one review-session id.</span>
          </li>
        </ol>
      </div>
      <div className="runtime-empty-side">
        <div
          className={`bridge-status-card bridge-status-${bridgeStatus.state}`}
          aria-label="Review link status"
          role="status"
          aria-live="polite"
        >
          <Badge tone={bridgeBadgeTone(bridgeStatus)}>{bridgeStatus.title}</Badge>
          <p>{bridgeStatus.message}</p>
          {bridgeStatus.detail ? <small>{bridgeStatus.detail}</small> : null}
        </div>
        {showCommandBuilder ? (
          <div id="operator-setup">
            <ProductionReviewCommandPanel
              ariaLabel="Production review commands"
              footer="Use a one-shot command that performs one reviewable agent run and exits. The launcher validates the command, records a fresh trace, and creates a private review link only after the run is usable."
            />
          </div>
        ) : null}
        {operatorPacketControlsEnabled ? (
          <details className="runtime-advanced-details" aria-label="Founder customer handoff commands">
            <summary>Send to founder/customer</summary>
            <FounderHandoffCommandPanel />
          </details>
        ) : null}
        <details className="runtime-advanced-details">
          <summary>Connection diagnostics</summary>
          <label className="field runtime-bridge-field">
            <span>Local review service URL</span>
            <input
              value={bridgeUrl}
              onChange={(event) => {
                setBridgeUrl(event.target.value);
                window.localStorage.setItem("agent-capsule-console-bridge-url", event.target.value);
              }}
            />
          </label>
        </details>
        <div className="runtime-actions">
          {bridgeStatus.state !== "not_configured" ? (
            <Button variant="outline" onClick={() => window.location.reload()}>
              Retry connection
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Button>
          ) : null}
          <Button variant="ghost" onClick={onOpenSettings}>
            Review link settings
          </Button>
        </div>
      </div>
    </section>
  );
}

function SourceCheckoutDisabledPanel({
  bridgeStatus,
  reviewSession
}: {
  bridgeStatus: BridgeStatus;
  reviewSession?: ReviewSessionContext;
}) {
  return (
    <section className="runtime-empty-panel" aria-label="Production review requires a real agent run">
      <div className="runtime-empty-copy">
        <Badge tone="amber">Review evidence unavailable</Badge>
        <h2>This run cannot create client evidence.</h2>
        <p>
          Start a fresh local review from the customer agent application. Client evidence requires
          a real instrumented agent run captured by the local review launcher.
        </p>
      </div>
      <div
        className={`bridge-status-card bridge-status-${bridgeStatus.state}`}
        aria-label="Review link status"
        role="status"
        aria-live="polite"
      >
        <Badge tone={bridgeBadgeTone(bridgeStatus)}>{bridgeStatus.title}</Badge>
        <p>{bridgeStatus.message}</p>
        {reviewSession?.trace_dir ? (
          <details className="operator-diagnostics">
            <summary>Operator diagnostics</summary>
            <small>{reviewSession.trace_dir}</small>
          </details>
        ) : null}
      </div>
      <details className="runtime-advanced-details">
        <summary>Prepare review link</summary>
        <ProductionReviewCommandPanel
          ariaLabel="Required production commands"
          title="Start local review"
          footer="Replace npm run agent with the real instrumented-agent command. Only real-agent review sessions can create client evidence."
        />
      </details>
      <div className="runtime-actions">
        <Button onClick={() => window.location.reload()}>
          Retry connection
          <RefreshCcw className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </section>
  );
}

function ProductionReviewCommandPanel({
  ariaLabel,
  title = "Start local review",
  footer
}: {
  ariaLabel: string;
  title?: string;
  footer: string;
}) {
  const [agentCheckout, setAgentCheckout] = React.useState("");
  const [agentCommand, setAgentCommand] = React.useState("");
  const productionReviewCommands = React.useMemo(
    () => productionReviewCommandsFor(agentCheckout, agentCommand),
    [agentCheckout, agentCommand]
  );
  const allCommandsReady = productionReviewCommands.every((row) => row.copyable);
  const productionReviewCommandBlock = productionReviewCommands
    .filter((row) => row.copyable)
    .map((row) => row.command)
    .join("\n");

  return (
    <section className="runtime-command-card" aria-label={ariaLabel}>
      <div className="runtime-command-header">
        <div className="runtime-command-title">
          <span>Review command builder</span>
          <h3>{title}</h3>
        </div>
        <CopyValueButton value={productionReviewCommandBlock} label="Copy launch commands" disabled={!allCommandsReady} />
      </div>
      <div className="runtime-command-builder" aria-label="Review command builder">
        <label className="runtime-command-input">
          <span>Company agent checkout</span>
          <input
            data-review-command-input="agent-checkout"
            value={agentCheckout}
            onChange={(event) => setAgentCheckout(event.target.value)}
            placeholder="Paste real agent app checkout path"
          />
        </label>
        <label className="runtime-command-input">
          <span>Real agent command</span>
          <input
            value={agentCommand}
            onChange={(event) => setAgentCommand(event.target.value)}
            placeholder="npm run agent"
          />
        </label>
      </div>
      <div className="runtime-command-steps">
        {productionReviewCommands.map((row) => (
          <div className="runtime-command-step" key={row.label}>
            <span>{row.label}</span>
            <code>{row.command}</code>
            <CopyValueButton value={row.command} label={row.copyLabel} disabled={!row.copyable} />
            <small>{row.detail}</small>
          </div>
        ))}
      </div>
      <small>{footer}</small>
    </section>
  );
}

function FounderHandoffCommandPanel() {
  const [agentCheckout, setAgentCheckout] = React.useState("");
  const [agentCommand, setAgentCommand] = React.useState("");
  const [company, setCompany] = React.useState("");
  const [reviewersCsv, setReviewersCsv] = React.useState("reviewers.csv");
  const [batchId, setBatchId] = React.useState("batch-1");
  const [batchSendReceipt, setBatchSendReceipt] = React.useState("");
  const [evidenceReturnZip, setEvidenceReturnZip] = React.useState("");
  const [scoredReturnZip, setScoredReturnZip] = React.useState("");
  const [reviewerSlot, setReviewerSlot] = React.useState("");
  const [backlogItemId, setBacklogItemId] = React.useState("");
  const [resolutionSummary, setResolutionSummary] = React.useState("");
  const [verificationCommand, setVerificationCommand] = React.useState("");
  const [verificationArtifactPath, setVerificationArtifactPath] = React.useState("");
  const handoffCommands = React.useMemo(
    () => founderHandoffCommandsFor(
      agentCheckout,
      agentCommand,
      company,
      reviewersCsv,
      batchId,
      batchSendReceipt,
      evidenceReturnZip,
      scoredReturnZip,
      reviewerSlot,
      backlogItemId,
      resolutionSummary,
      verificationCommand,
      verificationArtifactPath
    ),
    [
      agentCheckout,
      agentCommand,
      company,
      reviewersCsv,
      batchId,
      batchSendReceipt,
      evidenceReturnZip,
      scoredReturnZip,
      reviewerSlot,
      backlogItemId,
      resolutionSummary,
      verificationCommand,
      verificationArtifactPath
    ]
  );
  const copyableCommandBlock = handoffCommands
    .filter((row) => row.copyable)
    .map((row) => row.command)
    .join("\n");
  const hasPacketCommand = handoffCommands.some((row) => row.label === "Send one founder packet" && row.copyable);
  const hasBatchCommand = handoffCommands.some((row) => row.label === "Send 25-30 reviewer batch" && row.copyable);

  return (
    <section className="runtime-command-card" aria-label="Founder packet commands">
      <div className="runtime-command-header">
        <div className="runtime-command-title">
          <span>Operator handoff builder</span>
          <h3>Send real-agent packets</h3>
        </div>
        <CopyValueButton value={copyableCommandBlock} label="Copy ready handoff commands" disabled={!hasPacketCommand && !hasBatchCommand} />
      </div>
      <div className="runtime-command-builder" aria-label="Founder handoff command builder">
        <label className="runtime-command-input">
          <span>Company agent checkout</span>
          <input
            value={agentCheckout}
            onChange={(event) => setAgentCheckout(event.target.value)}
            placeholder="Paste real agent app checkout path"
          />
        </label>
        <label className="runtime-command-input">
          <span>Real agent command</span>
          <input
            value={agentCommand}
            onChange={(event) => setAgentCommand(event.target.value)}
            placeholder="npm run agent"
          />
        </label>
        <label className="runtime-command-input">
          <span>Reviewer company</span>
          <input
            value={company}
            onChange={(event) => setCompany(event.target.value)}
            placeholder="FounderCo"
          />
        </label>
        <label className="runtime-command-input">
          <span>Reviewers CSV</span>
          <input
            value={reviewersCsv}
            onChange={(event) => setReviewersCsv(event.target.value)}
            placeholder="reviewers.csv"
          />
        </label>
        <label className="runtime-command-input">
          <span>Batch id</span>
          <input
            value={batchId}
            onChange={(event) => setBatchId(event.target.value)}
            placeholder="batch-1"
          />
        </label>
        <label className="runtime-command-input">
          <span>Batch send receipt</span>
          <input
            value={batchSendReceipt}
            onChange={(event) => setBatchSendReceipt(event.target.value)}
            placeholder=".agent-capsule/founder-review-send-receipts/receipt.json"
          />
        </label>
        <label className="runtime-command-input">
          <span>Evidence return zip</span>
          <input
            value={evidenceReturnZip}
            onChange={(event) => setEvidenceReturnZip(event.target.value)}
            placeholder="reviewer.customer-return.zip"
          />
        </label>
        <label className="runtime-command-input">
          <span>Scored return zip</span>
          <input
            value={scoredReturnZip}
            onChange={(event) => setScoredReturnZip(event.target.value)}
            placeholder="reviewer-return.zip"
          />
        </label>
        <label className="runtime-command-input">
          <span>Reviewer slot</span>
          <input
            value={reviewerSlot}
            onChange={(event) => setReviewerSlot(event.target.value)}
            placeholder="founder-001"
          />
        </label>
        <label className="runtime-command-input">
          <span>Backlog item id</span>
          <input
            value={backlogItemId}
            onChange={(event) => setBacklogItemId(event.target.value)}
            placeholder="issue-001"
          />
        </label>
        <label className="runtime-command-input">
          <span>Resolution summary</span>
          <input
            value={resolutionSummary}
            onChange={(event) => setResolutionSummary(event.target.value)}
            placeholder="What changed"
          />
        </label>
        <label className="runtime-command-input">
          <span>Verification command</span>
          <input
            value={verificationCommand}
            onChange={(event) => setVerificationCommand(event.target.value)}
            placeholder="python3 scripts/release-readiness-audit.py"
          />
        </label>
        <label className="runtime-command-input">
          <span>Verification artifact path</span>
          <input
            value={verificationArtifactPath}
            onChange={(event) => setVerificationArtifactPath(event.target.value)}
            placeholder=".agent-capsule/founder-feedback/resolutions/fix.json"
          />
        </label>
      </div>
      <div className="runtime-command-steps">
        {handoffCommands.map((row) => (
          <div className="runtime-command-step" key={row.label}>
            <span>{row.label}</span>
            <code>{row.command}</code>
            <CopyValueButton value={row.command} label={row.copyLabel} disabled={!row.copyable} />
            <small>{row.detail}</small>
          </div>
        ))}
      </div>
      <small>
        Send only the verified reviewer-scoped zip printed by these wrappers. Track returns with the generated receipts;
        evidence-only zips are verified, while scored feedback zips are intaked before status or scoring. These commands
        reject non-customer command markers and source-checkout example commands.
      </small>
    </section>
  );
}

function productionReviewCommandsFor(agentCheckout: string, agentCommand: string): ProductionReviewCommand[] {
  const checkout = agentCheckout.trim();
  const command = agentCommand.trim();
  const hasCheckout = checkout.length > 0;
  const hasCommand = command.length > 0;
  const commandIssue = hasCommand ? realAgentCommandIssue(command) : null;
  const commandReady = hasCommand && !commandIssue;
  const commandPrompt = commandIssue ?? "Enter the real agent command above.";
  return [
    {
      label: "Set Agent Capsule checkout",
      copyLabel: "Copy checkout command",
      command: 'export AGENT_CAPSULE_CHECKOUT="$(pwd)"',
      detail: "Run this once from the Agent Capsule checkout.",
      copyable: true
    },
    {
      label: "Set agent repo path",
      copyLabel: "Copy agent repo path command",
      command: hasCheckout
        ? `export COMPANY_AGENT_CHECKOUT=${shellDoubleQuote(checkout)}`
        : "Enter the company agent checkout above.",
      detail: "Use the checkout that contains the company's real instrumented-agent command.",
      copyable: hasCheckout
    },
    {
      label: "Open company agent repo",
      copyLabel: "Copy repo command",
      command: 'cd "$COMPANY_AGENT_CHECKOUT"',
      detail: "Run the review launcher from the agent application's working directory.",
      copyable: hasCheckout
    },
    {
      label: "Start local review",
      copyLabel: "Copy start command",
      command: commandReady
        ? `bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ${command}`
        : commandPrompt,
      detail: "Open the private local review link printed by the launcher.",
      copyable: commandReady
    }
  ];
}

function founderHandoffCommandsFor(
  agentCheckout: string,
  agentCommand: string,
  company: string,
  reviewersCsv: string,
  batchId: string,
  batchSendReceipt: string,
  evidenceReturnZip: string,
  scoredReturnZip: string,
  reviewerSlot: string,
  backlogItemId: string,
  resolutionSummary: string,
  verificationCommand: string,
  verificationArtifactPath: string
): ProductionReviewCommand[] {
  const checkout = agentCheckout.trim();
  const command = agentCommand.trim();
  const companyName = company.trim();
  const reviewersPath = reviewersCsv.trim();
  const batch = batchId.trim();
  const sendReceipt = batchSendReceipt.trim();
  const evidenceZip = evidenceReturnZip.trim();
  const scoredZip = scoredReturnZip.trim();
  const slot = reviewerSlot.trim();
  const backlogItem = backlogItemId.trim();
  const resolution = resolutionSummary.trim();
  const verification = verificationCommand.trim();
  const verificationArtifact = verificationArtifactPath.trim();
  const hasCheckout = checkout.length > 0;
  const hasCommand = command.length > 0;
  const commandIssue = hasCommand ? realAgentCommandIssue(command) : null;
  const commandReady = hasCommand && !commandIssue;
  const commandPrompt = commandIssue ?? "Enter the real agent command above.";
  const singleReady = hasCheckout && commandReady && companyName.length > 0;
  const batchReady = hasCheckout && commandReady && reviewersPath.length > 0 && batch.length > 0;
  const templateReady = reviewersPath.length > 0;
  const statusReady = batch.length > 0 && sendReceipt.length > 0;
  const scoredReturnReady = batch.length > 0 && scoredZip.length > 0;
  const scoreReady = batch.length > 0;
  const resolutionReady = batch.length > 0 && backlogItem.length > 0 && resolution.length > 0 && verification.length > 0 && verificationArtifact.length > 0;
  const slotFlag = slot ? ` --slot ${shellDoubleQuote(slot)}` : "";
  const batchFeedbackRoot = batch ? `.agent-capsule/founder-feedback/${batch}` : ".agent-capsule/founder-feedback/<batch>";
  const batchBacklogPath = `.agent-capsule/founder-feedback/${batch}-fix-backlog.json`;
  const resolvedBacklogPath = `.agent-capsule/founder-feedback/${batch}-resolved-backlog.json`;
  return [
    {
      label: "Set Agent Capsule checkout",
      copyLabel: "Copy checkout command",
      command: 'export AGENT_CAPSULE_CHECKOUT="$(pwd)"',
      detail: "Run this once from the Agent Capsule checkout.",
      copyable: true
    },
    {
      label: "Set agent repo path",
      copyLabel: "Copy agent repo path command",
      command: hasCheckout
        ? `export COMPANY_AGENT_CHECKOUT=${shellDoubleQuote(checkout)}`
        : "Enter the company agent checkout above.",
      detail: "Use the checkout that contains the company's real instrumented-agent command.",
      copyable: hasCheckout
    },
    {
      label: "Open company agent repo",
      copyLabel: "Copy repo command",
      command: 'cd "$COMPANY_AGENT_CHECKOUT"',
      detail: "Run send wrappers from the agent application's working directory so app-relative commands resolve.",
      copyable: hasCheckout
    },
    {
      label: "Create reviewers CSV template",
      copyLabel: "Copy template command",
      command: templateReady
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/create-founder-review-batch.py" --write-reviewers-template ${shellDoubleQuote(reviewersPath)}`
        : "Enter the reviewers CSV above.",
      detail: "Writes a 25-30 reviewer starter CSV with required founder, technical-builder, and buyer/security roles.",
      copyable: templateReady
    },
    {
      label: "Validate reviewer cohort",
      copyLabel: "Copy cohort validation command",
      command: templateReady
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/create-founder-review-batch.py" --validate-cohort-only --reviewers-file ${shellDoubleQuote(reviewersPath)}`
        : "Enter the reviewers CSV above.",
      detail: "Checks named reviewers, company uniqueness, role mix, and non-sendable cohort gaps before running the product gate.",
      copyable: templateReady
    },
    {
      label: "Send one founder packet",
      copyLabel: "Copy customer handoff command",
      command: singleReady
        ? `bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-review.sh" --company ${shellDoubleQuote(companyName)} -- ${command}`
        : companyName.length === 0
          ? "Enter the reviewer company above."
          : commandPrompt,
      detail: "Creates and verifies one reviewer-scoped packet zip for a client reviewer, founder, or design partner.",
      copyable: singleReady
    },
    {
      label: "Send 25-30 reviewer batch",
      copyLabel: "Copy batch command",
      command: batchReady
        ? `bash "$AGENT_CAPSULE_CHECKOUT/scripts/send-customer-pilot-batch.sh" --batch ${shellDoubleQuote(batch)} --reviewers-file ${shellDoubleQuote(reviewersPath)} -- ${command}`
        : !batch
          ? "Enter the batch id above."
          : !reviewersPath
            ? "Enter the reviewers CSV above."
            : commandPrompt,
      detail: "Creates one verified packet per named reviewer and records the return contract for the cohort.",
      copyable: batchReady
    },
    {
      label: "Verify evidence-only return",
      copyLabel: "Copy evidence return verify command",
      command: evidenceZip
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/verify-customer-return-package.py" ${shellDoubleQuote(evidenceZip)} --receipt-output ".agent-capsule/customer-return-intake/evidence-return-receipt.json"`
        : "Enter the evidence return zip above.",
      detail: "Verifies the returned .customer-return.zip and its .sha256 sidecar before storing customer-safe evidence.",
      copyable: evidenceZip.length > 0
    },
    {
      label: "Intake scored return",
      copyLabel: "Copy scored return intake command",
      command: scoredReturnReady
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/intake-founder-review-return.py" --return-zip ${shellDoubleQuote(scoredZip)} --batch ${shellDoubleQuote(batch)}${slotFlag} --artifact-root . --receipt-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-intake-receipt.json`)}`
        : scoredZip.length === 0
          ? "Enter the scored return zip above."
          : "Enter the batch id above.",
      detail: "Imports a returned scored feedback packet only after manifest, token, path, hash, and artifact checks pass.",
      copyable: scoredReturnReady
    },
    {
      label: "Track batch status",
      copyLabel: "Copy status command",
      command: statusReady
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/founder-review-status.py" --batch ${shellDoubleQuote(batch)} --send-receipt ${shellDoubleQuote(sendReceipt)} --verify-artifacts --require-verification-summary --artifact-root . --output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-verified-status.md`)} --receipt-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-status-receipt.json`)}`
        : sendReceipt.length === 0
          ? "Enter the batch send receipt above."
          : "Enter the batch id above.",
      detail: "Shows awaiting returns, verified intake receipts, cohort progress, and what remains before strict scoring.",
      copyable: statusReady
    },
    {
      label: "Score strict claim gate",
      copyLabel: "Copy strict scoring command",
      command: scoreReady
        ? `bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch ${shellDoubleQuote(batch)} --input-dir ${shellDoubleQuote(batchFeedbackRoot)} --artifact-root . --summary-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-summary.md`)} --backlog-output ${shellDoubleQuote(batchBacklogPath)} --claim-receipt-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-claim-receipt.json`)} --loop-receipt-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-loop-receipt.json`)} --json-summary-output ${shellDoubleQuote(`.agent-capsule/founder-feedback/${batch}-summary.json`)}`
        : "Enter the batch id above.",
      detail: "Runs the strict post-return gate and writes agent_capsule.founder_review_loop_receipt plus agent_capsule.founder_readiness_claim_receipt only when claimable.",
      copyable: scoreReady
    },
    {
      label: "Close repeated issue",
      copyLabel: "Copy backlog resolution command",
      command: resolutionReady
        ? `python3 "$AGENT_CAPSULE_CHECKOUT/scripts/write-founder-backlog-resolution.py" --fix-backlog ${shellDoubleQuote(batchBacklogPath)} --backlog-item-id ${shellDoubleQuote(backlogItem)} --resolution-summary ${shellDoubleQuote(resolution)} --verification-command ${shellDoubleQuote(verification)} --verification-artifact-path ${shellDoubleQuote(verificationArtifact)} --artifact-root . --output ${shellDoubleQuote(resolvedBacklogPath)}`
        : "Enter backlog item id, resolution summary, verification command, and verification artifact path.",
      detail: "Writes a hash-verified resolved-backlog receipt for a repeated founder blocker before the next scoring run.",
      copyable: resolutionReady
    },
    {
      label: "Score after fixes",
      copyLabel: "Copy score after fixes command",
      command: scoreReady
        ? `bash "$AGENT_CAPSULE_CHECKOUT/scripts/score-founder-review-batch.sh" --batch ${shellDoubleQuote(batch)} --resolved-backlog ${shellDoubleQuote(resolvedBacklogPath)} --verify-backlog-fixes`
        : "Enter the batch id above.",
      detail: "Reruns strict scoring with the resolved-backlog receipt after repeated issues are fixed and verified.",
      copyable: scoreReady
    }
  ];
}

function realAgentCommandIssue(command: string): string | null {
  const normalized = command.trim().toLowerCase();
  if (!normalized) {
    return null;
  }

  const placeholderAgentCommand = `<${["your", "agent", "command"].join("-")}>`;
  const placeholderRealCommand = `<${["real", "agent", "command"].join("-")}>`;
  const exactBlockedParts = new Set(["--example", "--claims-triage-example"]);
  const blockedSubstrings: Array<[string, string]> = [
    ["examples/claims-triage-python", "bundled source-checkout example"],
    ["claims-triage-python", "bundled source-checkout example"],
    ["start-source-checkout-example.sh", "source-checkout example launcher"],
    ["path/to/", "copy-paste placeholder path"],
    ["path\\to\\", "copy-paste placeholder path"],
    ["your_agent", "copy-paste placeholder agent name"],
    ["your-agent", "copy-paste placeholder agent name"],
    [placeholderAgentCommand, "copy-paste placeholder command"],
    [placeholderRealCommand, "copy-paste placeholder command"]
  ];
  const blockedPathSegments: Record<string, string> = {
    dev: "long-running development server marker",
    demo: "non-customer marker",
    demos: "non-customer marker",
    dummy: "non-customer marker",
    mock: "non-customer marker",
    mocks: "non-customer marker",
    fake: "non-customer marker",
    sample: "non-customer marker",
    samples: "non-customer marker",
    fixture: "non-customer marker",
    fixtures: "fixture directory",
    stub: "non-customer marker",
    test: "test command marker",
    tests: "test command marker",
    example: "example marker",
    examples: "example directory"
  };
  const blockedNameTokens: Record<string, string> = {
    dev: "long-running development server marker",
    demo: "non-customer marker",
    dummy: "non-customer marker",
    fake: "non-customer marker",
    mock: "non-customer marker",
    sample: "non-customer marker",
    fixture: "non-customer marker",
    stub: "non-customer marker",
    test: "test command marker"
  };

  const parts = normalized.split(/\s+/).map((part) => part.replace(/^['"]|['"]$/g, ""));
  const exactBlockedPart = parts.find((part) => exactBlockedParts.has(part));
  if (exactBlockedPart) {
    return `Blocked source-checkout marker: ${exactBlockedPart}. Use the real production agent command.`;
  }

  const blockedSubstring = blockedSubstrings.find(([marker]) => normalized.includes(marker));
  if (blockedSubstring) {
    const [marker, reason] = blockedSubstring;
    return `Blocked ${reason}: ${marker}. Use the real production agent command.`;
  }

  for (const part of parts) {
    for (const segment of part.split(/[\\/]+/)) {
      if (!segment) {
        continue;
      }
      const bareSegment = segment.replace(/\.[a-z0-9]+$/i, "").replace(/^['"]|['"]$/g, "");
      if (blockedPathSegments[bareSegment]) {
        return `Blocked ${blockedPathSegments[bareSegment]}: ${segment}. Use the real production agent command.`;
      }
      for (const token of bareSegment.split(/[\s_.-]+/)) {
        if (blockedNameTokens[token]) {
          return `Blocked ${blockedNameTokens[token]}: ${segment}. Use the real production agent command.`;
        }
      }
    }
  }

  return null;
}

function shellDoubleQuote(value: string) {
  return `"${value.replace(/(["\\`])/g, "\\$1")}"`;
}

function WorkspaceVerdictBanner({
  releaseGate,
  selectedAgent,
  currentRun,
  scenarioSuiteStatus,
  evidencePackageStatus,
  requiresScenarioSuite,
  setActiveStep
}: {
  releaseGate: ReleaseGate;
  selectedAgent: AgentRecord;
  currentRun: RunSummary;
  scenarioSuiteStatus: ScenarioSuiteStatus;
  evidencePackageStatus: EvidencePackageStatus;
  requiresScenarioSuite: boolean;
  setActiveStep: (step: StepId) => void;
}) {
  const trustRecordMissing = Boolean(
    evidencePackageStatus.customerReport &&
    canCreateTrustRecord(evidencePackageStatus.customerReport.agent_under_test) &&
    !evidencePackageStatus.trustRecord
  );
  const proofMissing = !evidencePackageStatus.packageId || !evidencePackageStatus.customerReport || trustRecordMissing;
  const customerReturnMissing = !evidencePackageStatus.customerReturnPackagePath && Boolean(evidencePackageStatus.trustRecord);
  const canRunScenarioSuite = requiresScenarioSuite;
  const action = releaseGate.status === "blocked"
    ? {
        label: "Continue: review data flow",
        disabled: false,
        onClick: () => setActiveStep("flow")
      }
    : proofMissing
        ? {
            label: evidencePackageStatus.packageId ? "Continue: complete evidence" : "Continue: review data flow",
            disabled: false,
            onClick: () => setActiveStep(evidencePackageStatus.packageId ? "proof" : "flow")
        }
        : customerReturnMissing
          ? {
              label: "Continue: create return zip",
              disabled: false,
              onClick: () => setActiveStep("proof")
            }
          : {
              label: "Open customer handoff",
              disabled: false,
              onClick: () => setActiveStep("proof")
            };

  return (
    <section className={`workspace-verdict workspace-verdict-${releaseGate.status}`} aria-label="Workspace review verdict">
      <div className="workspace-verdict-main">
        <Badge tone={releaseGate.tone}>{releaseGate.label}</Badge>
        <div>
          <h2>{selectedAgent.name}: {releaseGateHeadline(releaseGate)}</h2>
          <p>{releaseGate.summary}</p>
        </div>
      </div>
      <div className="workspace-verdict-facts">
        <ReportMetric
          label="Agent"
          value={selectedAgent.name}
          detail={`${selectedAgent.risk} risk · ${selectedAgent.destination}`}
        />
        <ReportMetric label="Run" value={compactIdentifier(currentRun.run_id)} detail={compactIdentifier(currentRun.trace_id)} />
        <ReportMetric
          label={canRunScenarioSuite ? "Suite findings" : "Run findings"}
          value={formatCount(
            canRunScenarioSuite
              ? scenarioSuiteStatus.totalFindings ?? selectedAgent.findings
              : selectedAgent.findings,
            "finding"
          )}
          detail={canRunScenarioSuite
            ? scenarioSuiteStatus.results?.length
              ? "Source-checkout suite reviewed"
              : "Source-checkout suite pending"
            : "Connected run review"}
        />
        <ReportMetric
          label="Evidence"
          value={releaseGate.status === "ready"
            ? canRunScenarioSuite
              ? "Evidence ready"
              : "Customer evidence"
            : evidencePackageStatus.trustRecord
              ? "Trust signed"
              : evidencePackageStatus.packageId
              ? "Package generated"
              : "Pending"}
          detail={evidencePackageStatus.trustRecordVerificationStatus ?? evidencePackageStatus.verificationStatus ?? "Verification pending"}
        />
      </div>
      <Button onClick={action.onClick} disabled={action.disabled}>
        {action.label}
        <ArrowRight className="h-4 w-4" aria-hidden="true" />
      </Button>
    </section>
  );
}

function TrustStrip({
  workspace,
  accessContext,
  bridgeBaseUrl,
  snapshot,
  evidencePackageStatus
}: {
  workspace: WorkspaceContext;
  accessContext: AccessContext;
  bridgeBaseUrl: string | null;
  snapshot: ConsoleSnapshot;
  evidencePackageStatus: EvidencePackageStatus;
}) {
  const bridgeLabel = bridgeHostLabel(bridgeBaseUrl);
  const serverSession = snapshot.session;
  const hasConnectedRun = snapshot.source === "local-api";
  const expiryValue = serverSession.expires_at ?? accessContext.expiresAt;
  const tokenExpiry = expiryValue
    ? formatDateTime(expiryValue)
    : "Session only";
  const accessValue = serverSession.customer_proof_allowed
    ? serverSession.role ?? "External evaluator"
    : serverSession.authenticated
      ? "Diagnostic access"
      : accessContext.signed
        ? "Review link pending verification"
        : "No review link yet";
  const accessDetail = serverSession.customer_proof_allowed
    ? `Private review session verified; expires ${tokenExpiry}`
    : serverSession.authenticated
      ? "Diagnostic local session accepted; client evidence actions disabled"
      : accessContext.signed
        ? "Review link loaded in browser; waiting for local verification"
        : "Open the private review link from the real-agent launcher";
  const latestArtifact = evidencePackageStatus.sha256
    ? compactIdentifier(evidencePackageStatus.sha256)
    : evidencePackageStatus.packageId
      ? "Pending verification"
      : "No package yet";
  const latestTrustRecord = evidencePackageStatus.trustRecordSha256
    ? compactIdentifier(evidencePackageStatus.trustRecordSha256)
    : evidencePackageStatus.trustRecordStatus ?? "Not signed";

  return (
    <section className="trust-strip" aria-label="Local trust and access status">
      <TrustItem label="Workspace" value={workspace.name} detail={workspace.reviewer} />
      <TrustItem label="Review link" value={bridgeLabel} detail={snapshot.bridgeStatus.title} />
      <TrustItem label="Access" value={accessValue} detail={accessDetail} />
      <TrustItem label="Payload policy" value="Plaintext stays local" detail={serverSession.payload_policy ?? "safe_metadata_only"} />
      {hasConnectedRun || evidencePackageStatus.packageId ? (
        <TrustItem label="Evidence" value={latestArtifact} detail={evidencePackageStatus.relativePath ?? ".agent-capsule/evidence"} />
      ) : null}
      {hasConnectedRun || evidencePackageStatus.trustRecordPath ? (
        <TrustItem label="Trust record" value={latestTrustRecord} detail={evidencePackageStatus.trustRecordPath ?? ".agent-capsule/trust-records"} />
      ) : null}
    </section>
  );
}

function TrustItem({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="trust-item">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function OverviewStep({
  workspace,
  setActiveStep,
  snapshot,
  manifest,
  currentRun,
  selectedAgent,
  agentOptions,
  setSelectedAgentId,
  selectedScenario,
  setSelectedScenarioId,
  releaseGate,
  liveRunStatus,
  scenarioSuiteStatus,
  onRunLiveAgent,
  onRunScenarioSuite,
  onOpenSuiteResult
}: {
  workspace: WorkspaceContext;
  setActiveStep: (step: StepId) => void;
  snapshot: ConsoleSnapshot;
  manifest: ManifestInspection;
  currentRun: RunSummary;
  selectedAgent: AgentRecord;
  agentOptions: AgentRecord[];
  setSelectedAgentId: (id: string) => void;
  selectedScenario: LiveTestScenario;
  setSelectedScenarioId: (id: string) => void;
  releaseGate: ReleaseGate;
  liveRunStatus: LiveRunStatus;
  scenarioSuiteStatus: ScenarioSuiteStatus;
  onRunLiveAgent: () => void;
  onRunScenarioSuite: () => void;
  onOpenSuiteResult: (result: ScenarioSuiteResult) => void;
}) {
  const latestEncryptedPayloads = liveRunStatus.encryptedPayloads ?? snapshot.safeTrace.content_hashes.length;
  const canRunScenarioSuite = Boolean(selectedAgent.isBundledExample && selectedAgent.canRunScenarioSuite);
  const runLabel =
    liveRunStatus.state === "ready"
      ? "Latest live run"
      : snapshot.source === "local-api"
        ? "Latest observed run"
        : "No run connected";

  return (
    <div className="stage-content">
      <div className="overview-status-panel">
        <Badge tone="blue">{workspace.environment}</Badge>
        <h2>{workspace.name}</h2>
        <p>{workspace.description}</p>
        <div className="run-id-strip">
          <span>{runLabel}</span>
          <strong>{liveRunStatus.runId ?? currentRun.run_id ?? "No run selected"}</strong>
          <span>{liveRunStatus.traceId ?? currentRun.trace_id ?? "Trace pending"}</span>
        </div>
        <div className="summary-grid">
          <SummaryCard label="Loaded runs" value={String(agentOptions.length)} detail={selectedAgent.sourceFile ?? "Local trace store"} />
          <SummaryCard
            label="Review scope"
            value={canRunScenarioSuite ? "Developer suite" : "Real run"}
            detail={canRunScenarioSuite ? "Developer source-checkout validation only" : "Captured from this local agent command"}
          />
          <SummaryCard label="Encrypted payloads" value={formatNumber(latestEncryptedPayloads)} detail="Browser sees safe metadata" />
          <SummaryCard label="Policy findings" value={String(liveRunStatus.findings ?? selectedAgent.findings)} detail="Review gate input" />
        </div>
        <div className="hero-decision-row">
          <div>
            <div className="eyebrow">Current review decision</div>
            <strong>{releaseGate.label}</strong>
            <span>{releaseGate.summary}</span>
          </div>
          <Badge tone={releaseGate.tone}>Next step shown above</Badge>
        </div>
        <ReviewCountsGate
          selectedAgent={selectedAgent}
          currentRun={currentRun}
          reviewSession={snapshot.session.review_session}
          customerProofAllowed={snapshot.session.customer_proof_allowed}
          accessRole={snapshot.session.role}
        />
      </div>

      <RealAgentUnderTestPanel
        selectedAgent={selectedAgent}
      currentRun={currentRun}
      selectedScenario={selectedScenario}
      reviewSession={snapshot.session.review_session}
      setSelectedAgentId={setSelectedAgentId}
      setSelectedScenarioId={setSelectedScenarioId}
      liveRunStatus={liveRunStatus}
      />

      <BuildManifestPanel manifest={manifest} />

      {canRunScenarioSuite ? (
        <ScenarioSuitePanel
          suiteStatus={scenarioSuiteStatus}
          onOpenResult={onOpenSuiteResult}
        />
      ) : (
        <ConnectedRunPanel selectedAgent={selectedAgent} snapshot={snapshot} />
      )}

      <div className="button-row button-row-between">
        {canRunScenarioSuite ? (
          <div className="button-row">
            <Button
              onClick={onRunLiveAgent}
              disabled={liveRunStatus.state === "running" || scenarioSuiteStatus.state === "running"}
            >
              <PlayCircle className="h-4 w-4" aria-hidden="true" />
              {liveRunStatus.state === "running" ? "Running scenario" : "Run source-checkout scenario"}
            </Button>
            <Button
              variant="outline"
              onClick={onRunScenarioSuite}
              disabled={liveRunStatus.state === "running" || scenarioSuiteStatus.state === "running"}
            >
              <PlayCircle className="h-4 w-4" aria-hidden="true" />
              {scenarioSuiteStatus.state === "running" ? "Running suite" : "Run source-checkout suite"}
            </Button>
          </div>
        ) : null}
        <Button variant="outline" onClick={() => setActiveStep("agents")}>
          Review run details
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}

function ReviewCountsGate({
  selectedAgent,
  currentRun,
  reviewSession,
  customerProofAllowed,
  accessRole
}: {
  selectedAgent: AgentRecord;
  currentRun: RunSummary;
  reviewSession?: ReviewSessionContext;
  customerProofAllowed: boolean;
  accessRole?: string | null;
}) {
  const gateRows = [
    {
      label: "Private review link",
      value: customerProofAllowed ? "verified" : "pending",
      detail: customerProofAllowed
        ? `Private session accepted for ${accessRole ?? "external evaluator"} access.`
        : "Open the private review link before generating client evidence."
    },
    {
      label: "Agent identity matches",
      value: selectedAgent.name,
      detail: `${selectedAgent.entrypoint ?? "Recorded command"} · ${currentRun.run_id ?? "run pending"}`
    },
    {
      label: "Same-session trace root",
      value: reviewSession?.id ?? "pending",
      detail: reviewSession?.trace_dir ?? "Trace directory pending"
    },
    {
      label: "Evidence must come from this session",
      value: "not exported yet",
      detail: "Generate evidence here, then share only verified customer-safe artifacts or the generated return zip."
    }
  ];

  return (
    <section className="review-counts-gate" aria-label="Review evidence requirements">
      <div className="review-counts-copy">
        <div className="eyebrow">Evidence requirements</div>
        <h3>Customer review is tied to this real local run.</h3>
      </div>
      <div className="review-counts-grid">
        {gateRows.map((row) => (
          <div className="review-counts-row" key={row.label}>
            <span>{row.label}</span>
            <strong>{row.value}</strong>
            <small>{row.detail}</small>
          </div>
        ))}
      </div>
    </section>
  );
}

function RealAgentUnderTestPanel({
  selectedAgent,
  currentRun,
  selectedScenario,
  reviewSession,
  setSelectedAgentId,
  setSelectedScenarioId,
  liveRunStatus
}: {
  selectedAgent: AgentRecord;
  currentRun: RunSummary;
  selectedScenario: LiveTestScenario;
  reviewSession?: ReviewSessionContext;
  setSelectedAgentId: (id: string) => void;
  setSelectedScenarioId: (id: string) => void;
  liveRunStatus: LiveRunStatus;
}) {
  const isBundledExample = Boolean(selectedAgent.isBundledExample);
  const canRunScenarioSuite = Boolean(selectedAgent.canRunScenarioSuite);
  const sourceFile = liveRunStatus.agentSourceFile ?? selectedAgent.sourceFile ?? "Recorded by your local command";
  const entrypoint = liveRunStatus.agentEntrypoint ?? selectedAgent.entrypoint ?? "capsule run";
  const instrumentation = liveRunStatus.agentInstrumentation ?? selectedAgent.instrumentation ?? ["Agent Capsule SDK trace metadata"];
  const reviewSessionId = reviewSession?.id ?? "Session pending";
  const traceDir = reviewSession?.trace_dir ?? "Trace directory pending";
  const lastResultDetail = canRunScenarioSuite
    ? liveRunStatus.resultSummary ?? "Run a scenario to capture evidence"
    : liveRunStatus.resultSummary ?? (
        currentRun.run_id !== "not-connected"
          ? `Captured ${formatDateTime(currentRun.created_at)}`
          : "Open the connected run to review evidence"
      );
  const lastResultValue = liveRunStatus.resultStatus ?? (
    currentRun.run_id !== "not-connected"
      ? currentRun.status || "captured"
      : "Not run"
  );
  const statusMessage = liveRunStatus.state === "idle" && currentRun.run_id !== "not-connected" && !canRunScenarioSuite
    ? "Connected run captured from the local trace store. Generate evidence when ready."
    : liveRunStatus.message;
  const capturedConnectedRun = liveRunStatus.state === "idle" && currentRun.run_id !== "not-connected" && !canRunScenarioSuite;

  return (
    <section className="real-agent-panel" aria-label="Real agent under test">
      <div className="real-agent-header">
        <div>
          <div className="eyebrow">Connected agent under review</div>
          <h3>{selectedAgent.name}</h3>
          <p>
            This panel reviews a real local trace captured through Agent Capsule. Raw payload sidecars stay on disk;
            the browser receives only safe metadata, hashes, data classes, destinations, and policy decisions.
          </p>
        </div>
        <Badge tone={isBundledExample ? "amber" : "blue"}>
          {isBundledExample ? "Developer validation only" : "Your agent"}
        </Badge>
      </div>
      <div className="real-agent-facts">
        <ReportMetric label="Source" value={sourceFile} detail={isBundledExample ? "Developer source-checkout validation, not customer evidence" : "Recorded by the local review command"} />
        <ReportMetric label={isBundledExample ? "Entrypoint" : "Command"} value={entrypoint} detail={isBundledExample ? "Called by local review service" : "Exact local command recorded for this run"} />
        <ReportMetric label="Review session" value={reviewSessionId} detail={reviewSession?.artifact_root ?? "Same-session artifacts pending"} />
        <ReportMetric label="Trace store" value={traceDir} detail="Isolated trace directory for this review" />
        <ReportMetric label="Instrumentation" value={instrumentation.join(" + ")} detail="Safe trace metadata available" />
        <ReportMetric
          label="Last result"
          value={lastResultValue}
          detail={lastResultDetail}
        />
      </div>
      <div className="live-run-status" role="status" aria-live="polite">
        <Badge tone={capturedConnectedRun ? "green" : liveRunTone(liveRunStatus.state)}>
          {capturedConnectedRun ? "Captured" : liveRunLabel(liveRunStatus.state)}
        </Badge>
        <span>{statusMessage}</span>
      </div>
      {canRunScenarioSuite ? (
        <div className="scenario-picker" role="group" aria-label="Source-checkout test scenarios">
          {liveTestScenarios.map((scenario) => (
            <button
              key={scenario.id}
              className={["scenario-button", scenario.id === selectedScenario.id ? "scenario-button-active" : ""].join(" ")}
              onClick={() => {
                setSelectedAgentId(primaryAgentId);
                setSelectedScenarioId(scenario.id);
              }}
              aria-pressed={scenario.id === selectedScenario.id}
              type="button"
            >
              <span>{scenario.title}</span>
              <small>{scenario.expectedResult}</small>
            </button>
          ))}
        </div>
      ) : null}
    </section>
  );
}

function BuildManifestPanel({ manifest }: { manifest: ManifestInspection }) {
  const configured = manifestProofConfigured(manifest);
  const signatureValue = manifest.signature.present
    ? `${manifest.signature.algorithm} · ${manifest.signature.key_id}`
    : "Not signed";
  const runtimeValue = [
    manifest.language !== "unknown" ? manifest.language : null,
    manifest.runtime_version !== "unknown" ? manifest.runtime_version : null
  ].filter(Boolean).join(" ") || "Unknown runtime";
  const sdkValue = manifest.sdk_version !== "unknown" ? manifest.sdk_version : "Unknown SDK";
  const policyValue = manifest.policy_hash !== "unavailable"
    ? compactIdentifier(manifest.policy_hash)
    : "Unavailable";
  const containerValue = manifest.container_digest !== "unavailable"
    ? compactIdentifier(manifest.container_digest)
    : "Unavailable";
  const sbomCount = Object.keys(manifest.sbom_hashes).length;
  const aibomCount = Object.keys(manifest.aibom_hashes).length;
  const cbomCount = Object.keys(manifest.cbom_hashes).length;
  const transparencyAnchorCount = Object.keys(manifest.transparency_log_anchors).length;
  const slsaValue = manifest.slsa_level === null ? "No SLSA" : `SLSA ${manifest.slsa_level}`;
  const supplyInventoryValue = `${formatCount(sbomCount, "SBOM")} · ${formatCount(aibomCount, "AIBOM")} · ${formatCount(cbomCount, "CBOM")}`;
  const transparencyValue = transparencyAnchorCount
    ? formatCount(transparencyAnchorCount, "anchor")
    : "No anchor";
  const manifestHashValue = manifest.manifest_hash !== "unavailable"
    ? compactIdentifier(manifest.manifest_hash)
    : "Unavailable";
  const validationValue = configured
    ? humanizeAgentName(manifest.validation_status || "unknown")
    : "Not attached";
  const validationDetail = manifest.validation_status === "valid"
    ? "Schema and signature fields verified"
    : configured
      ? "Fix manifest validation before release review"
      : "Required before enterprise release review";

  return (
    <section className="manifest-proof-panel" aria-label="Build and manifest evidence">
      <div className="real-agent-header">
        <div>
          <div className="eyebrow">Build evidence</div>
          <h3>{configured ? "Manifest metadata loaded" : "Build evidence not attached"}</h3>
          <p>
            Customer review can continue for a single run, but enterprise release requires signed build, policy,
            runtime, destination, and signature evidence.
          </p>
        </div>
        <Badge tone={configured && manifest.signature.present ? "green" : "amber"}>
          {configured && manifest.signature.present ? "Signed" : configured ? "Unsigned" : "Required for enterprise release"}
        </Badge>
      </div>
      <div className="manifest-proof-grid">
        <ReportMetric label="Validation" value={validationValue} detail={validationDetail} />
        <ReportMetric label="Manifest hash" value={manifestHashValue} detail="Signed manifest artifact" />
        <ReportMetric label="Signature" value={signatureValue} detail={manifest.signature.present ? "Manifest signature present" : "Attach signed manifest before release review"} />
        <ReportMetric label="Runtime" value={runtimeValue} detail={`SDK ${sdkValue}`} />
        <ReportMetric label="Policy hash" value={policyValue} detail={`Policy version ${manifest.policy_version || "unknown"}`} />
        <ReportMetric label="Container digest" value={containerValue} detail="Build artifact identifier" />
        <ReportMetric label="Supply inventory" value={supplyInventoryValue} detail={manifest.slsa_provenance_hash ? `${slsaValue} provenance bound` : slsaValue} />
        <ReportMetric label="Transparency anchors" value={transparencyValue} detail="Hash-bound SCITT or log inclusion evidence" />
        <ReportMetric label="Declared destinations" value={formatCount(manifest.network_destinations.length, "destination")} detail={manifest.network_destinations.map((destination) => destination.domain).filter(Boolean).slice(0, 2).join(", ") || "No manifest destinations"} />
      </div>
    </section>
  );
}

function ScenarioSuitePanel({
  suiteStatus,
  onOpenResult
}: {
  suiteStatus: ScenarioSuiteStatus;
  onOpenResult: (result: ScenarioSuiteResult) => void;
}) {
  return (
    <section className="suite-panel" aria-label="Scenario suite results">
      <div className="suite-header">
        <div>
          <div className="eyebrow">Scenario suite</div>
          <h3>{suiteStatus.suiteId ?? "Not run yet"}</h3>
          <p>{suiteStatus.message}</p>
        </div>
        <Badge tone={suiteStatus.state === "ready" ? "green" : suiteStatus.state === "error" ? "amber" : "blue"}>
          {suiteStatus.overallStatus ?? suiteStatus.state}
        </Badge>
      </div>
      <div className="suite-summary">
        <ReportMetric label="Scenarios" value={formatCount(suiteStatus.scenarioCount, "scenario")} detail="Built-in privacy tests" />
        <ReportMetric label="Findings" value={formatCount(suiteStatus.totalFindings, "finding")} detail="Across suite runs" />
        <ReportMetric
          label="Browser payload view"
          value={suiteStatus.safePayloadsOnly ? "Safe metadata only" : "Pending"}
          detail="No plaintext payloads"
        />
      </div>
      {suiteStatus.results?.length ? (
        <div className="suite-results">
          {suiteStatus.results.map((result) => (
            <div key={result.scenario_id} className="suite-result-row">
              <div>
                <strong>{result.scenario_name}</strong>
                <small>{result.expected_result}</small>
              </div>
              <Badge tone={result.status === "passed" ? "green" : "amber"}>{result.status.replace("_", " ")}</Badge>
              <div>
                <strong>{formatCount(result.finding_count, "finding")}</strong>
                <small>{result.run_id}</small>
              </div>
              <div>
                <strong>{formatCount(result.encrypted_payloads, "payload")}</strong>
                <small>{result.safe_payloads_only ? "Safe metadata only" : "Review payload handling"}</small>
              </div>
              <Button variant="outline" onClick={() => onOpenResult(result)}>
                Open result
              </Button>
            </div>
          ))}
        </div>
      ) : null}
      {suiteStatus.nextAction ? <p className="suite-next-action">{suiteStatus.nextAction}</p> : null}
    </section>
  );
}

function ConnectedRunPanel({
  selectedAgent,
  snapshot
}: {
  selectedAgent: AgentRecord;
  snapshot: ConsoleSnapshot;
}) {
  const run = findRunForAgent(snapshot.runs, selectedAgent.id);
  return (
    <section className="suite-panel" aria-label="Connected run summary">
      <div className="suite-header">
        <div>
          <div className="eyebrow">Connected run</div>
          <h3>{run?.run_id ?? "No run loaded"}</h3>
          <p>
            This workspace is using the run already captured by your local command. To record another run,
            rerun `bash scripts/start-local-review.sh --` with the same real agent command, or run `capsule run` again and refresh the signed console URL.
          </p>
        </div>
        <Badge tone={selectedAgent.findings ? "amber" : "green"}>
          {selectedAgent.findings ? "Needs review" : "Ready"}
        </Badge>
      </div>
      <div className="suite-summary">
        <ReportMetric label="Run ID" value={compactIdentifier(run?.run_id ?? "pending")} detail={compactIdentifier(run?.trace_id ?? "trace pending")} />
        <ReportMetric label="Destinations" value={formatCount(snapshot.privacyMap.destinations.length, "destination")} detail={selectedAgent.destination} />
        <ReportMetric label="Policy findings" value={formatCount(selectedAgent.findings, "finding")} detail="From the connected privacy map" />
      </div>
    </section>
  );
}

function AgentStep({
  selectedAgent,
  agentOptions,
  setSelectedAgentId,
  setActiveStep
}: {
  selectedAgent: AgentRecord;
  agentOptions: AgentRecord[];
  setSelectedAgentId: (id: string) => void;
  setActiveStep: (step: StepId) => void;
}) {
  const displayedAgents = agentOptions.map((agent) => (
    agent.id === selectedAgent.id ? selectedAgent : agent
  ));
  return (
    <div className="stage-content">
      <StageHeader
        title="Agent context"
        body="This is the instrumented agent loaded from the local trace store. Each connected workflow should have an owner, a risk posture, and a customer-safe evidence path."
      />
      <div className="agent-grid">
        {displayedAgents.map((agent) => (
          <button
            key={agent.id}
            className={["agent-card", selectedAgent.id === agent.id ? "agent-card-active" : ""].join(" ")}
            onClick={() => setSelectedAgentId(agent.id)}
            aria-pressed={selectedAgent.id === agent.id}
            type="button"
          >
            <span className="agent-card-top">
              <span className="agent-name">{agent.name}</span>
              <StatusBadge status={agent.status} />
            </span>
            <span className="agent-work">{agent.work}</span>
            <span className="agent-meta">
              <Badge tone={riskTone(agent.risk)}>{agent.risk} risk</Badge>
              <Badge tone="neutral">{agent.language}</Badge>
            </span>
          </button>
        ))}
      </div>
      <SelectedAgentSummary selectedAgent={selectedAgent} />
      <div className="button-row button-row-between">
        <Button variant="outline" onClick={() => setActiveStep("overview")}>
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back
        </Button>
        <Button onClick={() => setActiveStep("flow")}>
          Review data flow
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}

function FlowStep({
  selectedAgent,
  selectedScenario,
  currentRun,
  liveRunStatus,
  requiresScenarioSuite,
  safeTrace,
  privacyMap,
  policyDecision,
  policyDecisionConfirmed,
  setPolicyDecision,
  confirmPolicyDecision,
  setActiveStep
}: {
  selectedAgent: AgentRecord;
  selectedScenario: LiveTestScenario;
  currentRun: RunSummary;
  liveRunStatus: LiveRunStatus;
  requiresScenarioSuite: boolean;
  safeTrace: SafeTrace;
  privacyMap: PrivacyMap;
  policyDecision: PolicyDecisionOption;
  policyDecisionConfirmed: boolean;
  setPolicyDecision: (decisionId: PolicyDecisionId) => void;
  confirmPolicyDecision: () => void;
  setActiveStep: (step: StepId) => void;
}) {
  const hasBuiltInScenario = requiresScenarioSuite;
  const scenarioName = hasBuiltInScenario
    ? liveRunStatus.scenarioName ?? selectedScenario.title
    : selectedAgent.name;
  const capturedConnectedRun = !hasBuiltInScenario && currentRun.run_id !== "not-connected";
  const resultStatus = liveRunStatus.resultStatus ?? (
    liveRunStatus.state === "ready"
      ? "needs_review"
      : capturedConnectedRun
        ? currentRun.status === "ok" ? "captured" : currentRun.status
        : "not_run"
  );
  const resultSummary = liveRunStatus.resultSummary ?? (
    hasBuiltInScenario
      ? "Run the selected source-checkout scenario to capture a fresh privacy result."
      : "This is the connected run captured from your local agent command."
  );
  const expectedResult = liveRunStatus.expectedResult ?? (
    hasBuiltInScenario ? selectedScenario.expectedResult : "Confirm the policy response and generate evidence artifacts"
  );
  const safePayloadsOnly = liveRunStatus.safePayloadsOnly ?? (snapshotSafeMetadataAvailable(safeTrace) || liveRunStatus.state !== "idle");
  const encryptedPayloads = liveRunStatus.encryptedPayloads ?? (capturedConnectedRun ? safeTrace.content_hashes.length : undefined);
  const sourceFile = liveRunStatus.agentSourceFile ?? selectedAgent.sourceFile ?? "Recorded by your local command";
  const patchPreviewLines = policyPatchPreviewLines(policyDecision, privacyMap);
  const selectedPolicyIndex = Math.max(0, policyDecisionOptions.findIndex((option) => option.id === policyDecision.id));
  const recommendedPolicy = recommendedPolicyResponse(selectedAgent, privacyMap);
  const recommendedPolicyOption = policyDecisionById[recommendedPolicy.id];
  const focusPolicyOption = (index: number) => {
    const nextOption = policyDecisionOptions[index];
    if (!nextOption) {
      return;
    }
    window.requestAnimationFrame(() => {
      document.querySelector<HTMLButtonElement>(`[data-policy-option="${nextOption.id}"]`)?.focus();
    });
  };
  const handlePolicyOptionKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      nextIndex = (index + 1) % policyDecisionOptions.length;
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      nextIndex = (index - 1 + policyDecisionOptions.length) % policyDecisionOptions.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = policyDecisionOptions.length - 1;
    }
    if (nextIndex === null) {
      return;
    }
    event.preventDefault();
    setPolicyDecision(policyDecisionOptions[nextIndex].id);
    focusPolicyOption(nextIndex);
  };
  return (
    <div className="stage-content">
      <StageHeader
        title="Review where data went"
        body="This screen uses safe metadata. It shows data classes and destinations, not private payload text."
      />
      <div className="live-result-strip">
        <div>
          <div className="eyebrow">{hasBuiltInScenario ? "Test result" : "Observed run"}</div>
          <h3>{liveRunStatus.runId ?? currentRun.run_id}</h3>
        </div>
        <div>
          <span>Trace</span>
          <strong>{liveRunStatus.traceId ?? currentRun.trace_id}</strong>
        </div>
        <div>
          <span>Spans</span>
          <strong>{String(liveRunStatus.spanCount ?? currentRun.span_count)}</strong>
        </div>
        <div>
          <span>Findings</span>
          <strong>{String(liveRunStatus.findings ?? selectedAgent.findings)}</strong>
        </div>
      </div>
      <div className="scenario-result-panel">
        <div>
          <div className="eyebrow">{hasBuiltInScenario ? "Source-checkout scenario" : "Connected run"}</div>
          <h3>{scenarioName}</h3>
          <p>{resultSummary}</p>
        </div>
        <div className="scenario-result-facts">
          <span>{hasBuiltInScenario ? "Expected result" : "Review target"}</span>
          <strong>{expectedResult}</strong>
          <span>Outcome</span>
          <strong>{resultStatus.replace("_", " ")}</strong>
          <span>Encrypted payloads</span>
          <strong>{formatCount(encryptedPayloads, "payload")}</strong>
          <span>Browser payload view</span>
          <strong>{safePayloadsOnly ? "Safe metadata only" : "Not run"}</strong>
          <span>Agent source</span>
          <strong>{sourceFile}</strong>
        </div>
      </div>
      <div className="flow-diagram" aria-label="Data flow diagram">
        <FlowNode tone="blue" label="Selected agent" title={selectedAgent.name} detail={currentRun.run_id} />
        <FlowArrow />
        <FlowNode tone="green" label="Safe trace store" title="Encrypted locally" detail="Payload text not shown" />
        <FlowArrow />
        <FlowNode tone={policyDecision.tone === "red" ? "red" : policyDecision.tone === "green" ? "green" : "amber"} label="Destination" title={selectedAgent.destination} detail={policyDecision.outcome} />
      </div>
      <div className="decision-panel">
        <div>
          <div className="eyebrow">Observed data classes</div>
          <div className="pill-row">
            {selectedAgent.dataClasses.map((dataClass) => (
              <Badge key={dataClass} tone="blue">{dataClass}</Badge>
            ))}
          </div>
        </div>
        <div>
          <div className="eyebrow">Policy action</div>
          <h3>{policyDecision.outcome}</h3>
          <p>
            Choose the control that should be stored with the policy and checked in CI.
          </p>
        </div>
      </div>
      <div className="policy-review-panel">
        <div>
          <div className="eyebrow">Choose response</div>
          <h3>Turn review into policy</h3>
          <p>These are the controls your team can record before sharing evidence or running CI.</p>
        </div>
        <div className="policy-recommendation-card" aria-label="Recommended policy response">
          <Badge tone="green">Recommended</Badge>
          <div>
            <strong>{recommendedPolicyOption.title}</strong>
            <span>{recommendedPolicy.reason}</span>
          </div>
          {policyDecision.id === recommendedPolicy.id ? (
            <Badge tone="green">Selected</Badge>
          ) : (
            <Button variant="outline" onClick={() => setPolicyDecision(recommendedPolicy.id)}>
              Use recommendation
            </Button>
          )}
        </div>
        <div className="policy-action-grid" role="radiogroup" aria-label="Policy response options">
          {policyDecisionOptions.map((option, index) => (
            <button
              key={option.id}
              type="button"
              role="radio"
              className={[
                "policy-action-button",
                policyDecision.id === option.id ? "policy-action-active" : "",
                option.id === recommendedPolicy.id ? "policy-action-recommended" : ""
              ].join(" ")}
              data-policy-option={option.id}
              onClick={() => setPolicyDecision(option.id)}
              onKeyDown={(event) => handlePolicyOptionKeyDown(event, index)}
              aria-checked={policyDecision.id === option.id}
              tabIndex={index === selectedPolicyIndex ? 0 : -1}
            >
              <span className="policy-radio-mark" aria-hidden="true" />
              <span>{option.title}</span>
              {option.id === recommendedPolicy.id ? (
                <small className="policy-recommended-label">Recommended</small>
              ) : null}
              <small>{option.body}</small>
            </button>
          ))}
        </div>
      </div>
      <div className="policy-result-grid">
        <div className="policy-preview">
          <div className="eyebrow">Policy patch preview</div>
          <pre>{patchPreviewLines.join("\n")}</pre>
        </div>
        <div className="ci-gate-card">
          <Badge tone={policyDecision.tone}>{policyDecision.proofStatus}</Badge>
          <h3>{policyDecision.ciStatus}</h3>
          <p>Policy changes are version-controlled, and CI checks that undeclared high-risk egress is gone.</p>
        </div>
      </div>
      <section className="policy-confirmation-panel" aria-label="Policy response confirmation">
        <div>
          <div className="eyebrow">Evidence prerequisite</div>
          <h3>{policyDecisionConfirmed ? "Policy response confirmed" : "Confirm before evidence"}</h3>
          <p>
            The evidence package records the selected policy response. Confirm it here so the reviewer does not
            accidentally sign evidence with an implicit default.
          </p>
        </div>
        <div className="policy-confirmation-actions">
          <Badge tone={policyDecisionConfirmed ? "green" : "amber"}>
            {policyDecisionConfirmed ? "Confirmed" : "Confirmation required"}
          </Badge>
          <Button variant={policyDecisionConfirmed ? "outline" : "default"} onClick={confirmPolicyDecision}>
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {policyDecisionConfirmed ? "Confirm again" : "Confirm selected policy"}
          </Button>
        </div>
      </section>
      <details className="trace-details-panel" aria-label="Safe metadata and execution details">
        <summary>Evidence details</summary>
        <LiveInspectionPanel safeTrace={safeTrace} privacyMap={privacyMap} />
      </details>
      <div className="button-row button-row-between">
        <Button variant="outline" onClick={() => setActiveStep("agents")}>
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back
        </Button>
        <Button onClick={() => setActiveStep("proof")}>
          {policyDecisionConfirmed ? "Build evidence package" : "Continue evidence setup"}
          <ArrowRight className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}

function ProofStep({
  selectedAgent,
  currentRun,
  snapshot,
  policyDecision,
  policyDecisionConfirmed,
  scenarioSuiteStatus,
  releaseGate,
  manifest,
  evidencePackageStatus,
  onCreateEvidencePackage,
  onVerifyEvidencePackage,
  onCreateCustomerReport,
  onCreateTrustRecord,
  onCreateCustomerReturnPackage,
  onCompleteEvidencePackage,
  customerProofAllowed,
  customerProofDisabledMessage,
  setActiveStep
}: {
  selectedAgent: AgentRecord;
  currentRun: RunSummary;
  snapshot: ConsoleSnapshot;
  policyDecision: PolicyDecisionOption;
  policyDecisionConfirmed: boolean;
  scenarioSuiteStatus: ScenarioSuiteStatus;
  releaseGate: ReleaseGate;
  manifest: ManifestInspection;
  evidencePackageStatus: EvidencePackageStatus;
  onCreateEvidencePackage: () => void;
  onVerifyEvidencePackage: () => void;
  onCreateCustomerReport: () => void;
  onCreateTrustRecord: () => void;
  onCreateCustomerReturnPackage: () => void;
  onCompleteEvidencePackage: () => void;
  customerProofAllowed: boolean;
  customerProofDisabledMessage: string;
  setActiveStep: (step: StepId) => void;
}) {
  const safeTraceStatus = evidencePackageStatus.packageId ? "Saved in evidence package" : "Package pending";
  const safeTraceTone = evidencePackageStatus.packageId ? "green" : "amber";
  const evidenceStatus = evidencePackageStatus.verificationStatus === "verified"
    ? "Hash verified"
    : evidencePackageStatus.packageId
      ? "Package generated"
      : "Package pending";
  const evidenceTone = evidencePackageStatus.verificationStatus === "verified"
    ? "green"
    : evidencePackageStatus.packageId
      ? "blue"
      : "amber";
  const reportStatus = evidencePackageStatus.customerReport
    ? "Report built"
    : evidencePackageStatus.packageId
      ? "Ready to build"
      : "Package required";
  const reportTone = evidencePackageStatus.customerReport
    ? "green"
    : evidencePackageStatus.packageId
      ? "blue"
      : "amber";
  const trustRecordSigned = Boolean(
    evidencePackageStatus.trustRecord &&
    evidencePackageStatus.trustRecordVerificationStatus === "verified" &&
    evidencePackageStatus.trustRecordSignatureVerified
  );
  const trustRecordStatus = trustRecordSigned
    ? "Signed"
    : evidencePackageStatus.trustRecordStatus ?? (evidencePackageStatus.customerReport ? "Requires real agent" : "Report required");
  const trustRecordTone = trustRecordSigned
    ? "green"
    : evidencePackageStatus.trustRecordStatus === "requires real local agent"
      ? "amber"
      : evidencePackageStatus.customerReport
        ? "blue"
        : "amber";
  const customerReturnReady = Boolean(evidencePackageStatus.customerReturnPackagePath);
  const customerReturnPending = Boolean(trustRecordSigned && !customerReturnReady);
  const customerReturnStatus = customerReturnReady
    ? evidencePackageStatus.customerReturnPackageStatus ?? "created"
    : trustRecordSigned
      ? "ready to create"
      : "pending";
  const customerReturnTone = customerReturnReady
    ? "green"
    : trustRecordSigned
      ? "blue"
      : "amber";
  const customerReturnPackage = evidencePackageStatus.customerReturnPackage;
  const customerReturnManifest = customerReturnPackage?.manifest;
  const customerReturnArtifacts = customerReturnPackage?.artifacts ?? [];
  const customerReturnExcludedItems = customerReturnManifest?.do_not_send ?? [];
  const customerReturnSendOnly = customerReturnManifest?.send_only ?? [];
  const customerReturnAllArtifactHashesVerified = customerReturnArtifacts.length > 0 &&
    customerReturnArtifacts.every((artifact) => artifact.hash_verified);
  const proofReviewSession =
    evidencePackageStatus.trustRecord?.trust_record.review_session ??
    evidencePackageStatus.customerReport?.review_session ??
    snapshot.session.review_session;
  const proofAgent =
    evidencePackageStatus.trustRecord?.trust_record.subject ??
    evidencePackageStatus.customerReport?.agent_under_test ??
    selectedAgent;
  const proofCommand =
    proofAgent.entrypoint ??
    selectedAgent.entrypoint ??
    "Recorded by the local review command";
  const proofRunId =
    evidencePackageStatus.trustRecord?.trust_record.subject.run_id ??
    evidencePackageStatus.customerReport?.run.run_id ??
    currentRun.run_id ??
    "Run pending";
  const proofTraceId =
    evidencePackageStatus.trustRecord?.trust_record.subject.trace_id ??
    evidencePackageStatus.customerReport?.run.trace_id ??
    currentRun.trace_id ??
    "Trace pending";
  const proofIdentityRows = [
    {
      label: "Agent",
      value: selectedAgent.name,
      detail: selectedAgent.sourceFile ?? "Local trace store"
    },
    {
      label: "Command",
      value: proofCommand,
      detail: "Exact executable entrypoint recorded for this review",
      copyable: proofCommand !== "Recorded by the local review command"
    },
    {
      label: "Review session",
      value: proofReviewSession?.id ?? "Session pending",
      detail: "Isolated same-session artifact root",
      copyable: Boolean(proofReviewSession?.id)
    },
    {
      label: "Run ID",
      value: proofRunId,
      detail: proofTraceId,
      copyable: proofRunId !== "not-connected"
    },
    {
      label: "Trace store",
      value: proofReviewSession?.trace_dir ?? "Trace directory pending",
      detail: "Safe metadata is read from this local trace store",
      copyable: Boolean(proofReviewSession?.trace_dir)
    },
    {
      label: "Artifact root",
      value: proofReviewSession?.artifact_root ?? "Artifact root pending",
      detail: "Evidence, reports, claims, and trust records stay under this root",
      copyable: Boolean(proofReviewSession?.artifact_root)
    },
    {
      label: "Review link",
      value: customerProofAllowed ? "Private review verified" : "Disabled",
      detail: customerProofAllowed ? "Evidence actions are enabled for this private review session" : customerProofDisabledMessage
    },
    {
      label: "CI command",
      value: evidencePackageStatus.ciCommand ?? evidencePackageStatus.customerReport?.ci_gate.ci_command ?? "Generated after evidence package",
      detail: "Run after applying the policy patch and before customer release",
      copyable: Boolean(evidencePackageStatus.ciCommand ?? evidencePackageStatus.customerReport?.ci_gate.ci_command)
    }
  ];
  const artifactRows = [
    {
      label: "Evidence package",
      value: evidencePackageStatus.filename ?? "Pending",
      detail: evidencePackageStatus.relativePath ?? "Package path pending",
      checksum: artifactHashLabel(evidencePackageStatus.sha256),
      status: evidencePackageStatus.verificationStatus ?? (evidencePackageStatus.packageId ? "generated" : "pending"),
      tone: evidenceTone
    },
    {
      label: "Policy patch",
      value: evidencePackageStatus.policyPatchPath ?? "Pending",
      detail: evidencePackageStatus.policyPatchAction
        ? `${evidencePackageStatus.policyPatchAction} across ${formatCount(evidencePackageStatus.policyPatchDestinationCount, "destination")}`
        : "Patch action pending",
      checksum: artifactHashLabel(evidencePackageStatus.policyPatchSha256),
      status: evidencePackageStatus.policyPatchVerificationStatus ?? (evidencePackageStatus.policyPatchPath ? "generated" : "pending"),
      tone: evidencePackageStatus.policyPatchVerified ? "green" : evidencePackageStatus.policyPatchPath ? "blue" : "amber"
    },
    {
      label: "Customer report",
      value: evidencePackageStatus.customerReportPath ?? "Pending",
      detail: evidencePackageStatus.customerReportHeadline ?? "Customer report pending",
      checksum: artifactHashLabel(evidencePackageStatus.customerReportSha256),
      status: evidencePackageStatus.customerReportStatus ?? "pending",
      tone: reportTone
    },
    {
      label: "Enterprise trust record",
      value: evidencePackageStatus.trustRecordPath ?? "Pending",
      detail: trustRecordSigned
        ? "Signed record binds package, policy patch, report, TRACE claim, gateway claim, CI command, destinations, and data classes"
        : evidencePackageStatus.trustRecordStatus ?? "Signed record pending",
      checksum: artifactHashLabel(evidencePackageStatus.trustRecordSha256),
      status: evidencePackageStatus.trustRecordStatus ?? evidencePackageStatus.trustRecordVerificationStatus ?? "pending",
      tone: trustRecordTone
    },
    {
      label: "TRACE claim",
      value: evidencePackageStatus.traceClaimPath ?? "Pending",
      detail: evidencePackageStatus.traceClaimProfile ?? "Signed verifier claim pending",
      checksum: artifactHashLabel(evidencePackageStatus.traceClaimSha256),
      status: evidencePackageStatus.traceClaimSha256 ? "signed" : "pending",
      tone: evidencePackageStatus.traceClaimSha256 ? "green" : "amber"
    },
    {
      label: "Gateway claim",
      value: evidencePackageStatus.gatewayClaimPath ?? "Pending",
      detail: evidencePackageStatus.gatewayClaimMode ?? "Software gateway claim pending",
      checksum: artifactHashLabel(evidencePackageStatus.gatewayClaimSha256),
      status: evidencePackageStatus.gatewayClaimSha256 ? "signed" : "pending",
      tone: evidencePackageStatus.gatewayClaimSha256 ? "green" : "amber"
    },
    {
      label: "Customer return zip",
      value: evidencePackageStatus.customerReturnPackagePath ?? "Pending",
      detail: customerReturnReady
        ? "Send this zip with its .sha256 sidecar; no review URLs or raw trace directories."
        : trustRecordSigned
          ? "Create after the signed trust record."
          : "Signed trust record required first.",
      checksum: artifactHashLabel(evidencePackageStatus.customerReturnPackageSha256),
      status: customerReturnStatus,
      tone: customerReturnTone,
      copyValue: customerReturnReady ? evidencePackageStatus.customerReturnPackagePath : undefined,
      copyLabel: "Copy customer return zip path"
    }
  ] satisfies Array<ArtifactSummaryRowProps>;
  const customerHandoffArtifactRows = artifactRows.filter((row) => row.label === "Customer return zip");
  const artifactDetailRows: ArtifactDetailRow[] = [
    { label: "Package filename", value: evidencePackageStatus.filename ?? "Pending" },
    { label: "Saved path", value: evidencePackageStatus.relativePath ?? "Pending", copyable: true },
    { label: "Verification", value: evidencePackageStatus.verificationStatus ?? "Pending" },
    { label: "SHA-256", value: evidencePackageStatus.sha256 ?? "Pending", copyable: true },
    { label: "Sidecar", value: evidencePackageStatus.sidecarPath ?? "Pending", copyable: true },
    { label: "Source", value: evidencePackageStatus.source === "local-api" ? "Local review service" : "Pending" },
    { label: "CI summary", value: evidencePackageStatus.ciStatus ?? policyDecision.ciStatus },
    { label: "Policy patch", value: evidencePackageStatus.policyPatchPath ?? "Pending", copyable: true },
    { label: "Patch verification", value: evidencePackageStatus.policyPatchVerificationStatus ?? "Pending" },
    { label: "Patch SHA-256", value: evidencePackageStatus.policyPatchSha256 ?? "Pending", copyable: true },
    { label: "CI command", value: evidencePackageStatus.ciCommand ?? "Pending", copyable: true },
    { label: "Customer report", value: evidencePackageStatus.customerReportStatus ?? "Pending" },
    { label: "Report path", value: evidencePackageStatus.customerReportPath ?? "Pending", copyable: true },
    { label: "Report verification", value: evidencePackageStatus.customerReportVerificationStatus ?? "Pending" },
    { label: "Report SHA-256", value: evidencePackageStatus.customerReportSha256 ?? "Pending", copyable: true },
    { label: "Report sidecar", value: evidencePackageStatus.customerReportSidecarPath ?? "Pending", copyable: true },
    { label: "Enterprise trust record", value: evidencePackageStatus.trustRecordStatus ?? "Pending" },
    { label: "Trust record path", value: evidencePackageStatus.trustRecordPath ?? "Pending", copyable: true },
    { label: "Trust record verification", value: evidencePackageStatus.trustRecordVerificationStatus ?? "Pending" },
    { label: "Trust record signature", value: evidencePackageStatus.trustRecordSignatureVerified ? "Verified" : "Pending" },
    { label: "Trust record SHA-256", value: evidencePackageStatus.trustRecordSha256 ?? "Pending", copyable: true },
    { label: "Trust record sidecar", value: evidencePackageStatus.trustRecordSidecarPath ?? "Pending", copyable: true },
    { label: "TRACE claim profile", value: evidencePackageStatus.traceClaimProfile ?? "Pending" },
    { label: "TRACE claim path", value: evidencePackageStatus.traceClaimPath ?? "Pending", copyable: true },
    { label: "TRACE claim SHA-256", value: evidencePackageStatus.traceClaimSha256 ?? "Pending", copyable: true },
    { label: "TRACE claim sidecar", value: evidencePackageStatus.traceClaimSidecarPath ?? "Pending", copyable: true },
    { label: "Gateway claim profile", value: evidencePackageStatus.gatewayClaimProfile ?? "Pending" },
    { label: "Gateway claim mode", value: evidencePackageStatus.gatewayClaimMode ?? "Pending" },
    { label: "Gateway claim path", value: evidencePackageStatus.gatewayClaimPath ?? "Pending", copyable: true },
    { label: "Gateway claim SHA-256", value: evidencePackageStatus.gatewayClaimSha256 ?? "Pending", copyable: true },
    { label: "Gateway claim sidecar", value: evidencePackageStatus.gatewayClaimSidecarPath ?? "Pending", copyable: true },
    { label: "Customer return zip", value: evidencePackageStatus.customerReturnPackagePath ?? "Pending", copyable: true },
    { label: "Customer return zip SHA-256", value: evidencePackageStatus.customerReturnPackageSha256 ?? "Pending", copyable: true },
    { label: "Customer return zip sidecar", value: evidencePackageStatus.customerReturnPackageSidecarPath ?? "Pending", copyable: true },
    { label: "Customer finding count", value: formatCount(evidencePackageStatus.customerReportFindings, "finding") },
    { label: "Customer controls", value: formatCount(evidencePackageStatus.customerReportControls, "control") }
  ];
  const handoffRows = [
    {
      label: "Evidence package",
      path: evidencePackageStatus.relativePath,
      sha256: evidencePackageStatus.sha256
    },
    {
      label: "Policy patch",
      path: evidencePackageStatus.policyPatchPath,
      sha256: evidencePackageStatus.policyPatchSha256
    },
    {
      label: "Customer report",
      path: evidencePackageStatus.customerReportPath,
      sha256: evidencePackageStatus.customerReportSha256
    },
    {
      label: "Enterprise trust record",
      path: evidencePackageStatus.trustRecordPath,
      sha256: evidencePackageStatus.trustRecordSha256
    },
    {
      label: "TRACE claim",
      path: evidencePackageStatus.traceClaimPath,
      sha256: evidencePackageStatus.traceClaimSha256
    },
    {
      label: "Gateway claim",
      path: evidencePackageStatus.gatewayClaimPath,
      sha256: evidencePackageStatus.gatewayClaimSha256
    },
    {
      label: "Customer return zip",
      path: evidencePackageStatus.customerReturnPackagePath,
      sha256: evidencePackageStatus.customerReturnPackageSha256
    }
  ].filter((row) => row.path || row.sha256);
  const feedbackArtifactRows: FeedbackArtifactRow[] = [
    {
      artifactLabel: "Evidence package",
      pathField: "Evidence package path",
      hashField: "Evidence package SHA-256",
      path: evidencePackageStatus.relativePath,
      sha256: evidencePackageStatus.sha256
    },
    {
      artifactLabel: "Policy patch",
      pathField: "Policy patch path",
      hashField: "Policy patch SHA-256",
      path: evidencePackageStatus.policyPatchPath,
      sha256: evidencePackageStatus.policyPatchSha256
    },
    {
      artifactLabel: "Customer report",
      pathField: "Customer report path",
      hashField: "Customer report SHA-256",
      path: evidencePackageStatus.customerReportPath,
      sha256: evidencePackageStatus.customerReportSha256
    },
    {
      artifactLabel: "TRACE claim",
      pathField: "TRACE claim path",
      hashField: "TRACE claim SHA-256",
      path: evidencePackageStatus.traceClaimPath,
      sha256: evidencePackageStatus.traceClaimSha256
    },
    {
      artifactLabel: "Gateway claim",
      pathField: "Gateway claim path",
      hashField: "Gateway claim SHA-256",
      path: evidencePackageStatus.gatewayClaimPath,
      sha256: evidencePackageStatus.gatewayClaimSha256
    },
    {
      artifactLabel: "Enterprise trust record",
      pathField: "Enterprise trust record path",
      hashField: "Enterprise trust record SHA-256",
      path: evidencePackageStatus.trustRecordPath,
      sha256: evidencePackageStatus.trustRecordSha256
    }
  ];
  const feedbackArtifactBlock = feedbackArtifactBlockFromRows(feedbackArtifactRows);
  const feedbackArtifactBlockReady = feedbackArtifactRows.every((row) => Boolean(row.path && row.sha256));
  const returnPackageCommand = `export AGENT_CAPSULE_CHECKOUT="$HOME/src/Agent-Capsule"
export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"
export PACKET_DIR="$(pwd)"
python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py" --feedback-form "$PACKET_DIR/feedback-form.md" --artifact-root "$ARTIFACT_ROOT" --autofill-artifacts`;
  const checklistReviewCommand = proofCommand !== "Recorded by the local review command" ? proofCommand : undefined;
  const enterpriseChecklist = enterpriseReleaseChecklist(
    releaseGate,
    evidencePackageStatus,
    manifest,
    checklistReviewCommand
  );
  const standardsPostureRows = enterpriseStandardsPostureRows(evidencePackageStatus, customerProofAllowed, manifest);
  const enterpriseCommandRows = enterpriseChecklist.rows.filter(hasEnterpriseCommand);
  const usesDeveloperSuite = Boolean(selectedAgent.isBundledExample && selectedAgent.canRunScenarioSuite);
  return (
    <div className="stage-content">
      <StageHeader
        title={customerReturnReady ? "Customer return ready" : "Build evidence without private data"}
        body={
          customerReturnReady
            ? "Send only the generated return zip and its .sha256 sidecar; keep operator diagnostics and release evidence local unless a reviewer asks for them."
            : customerReturnPending
              ? "Evidence package ready; create the customer return zip before handoff."
              : "Generate verified artifacts and create the customer return zip before handoff."
        }
      />
      {customerReturnPending ? (
        <section className="proof-access-warning proof-next-action" aria-label="Customer return zip required" role="status">
          <div>
            <strong>Evidence package ready; return zip not created</strong>
            <span>Create the customer return zip before sending evidence to a client, founder, developer, or buyer reviewer.</span>
          </div>
          <Button
            onClick={onCreateCustomerReturnPackage}
            disabled={!customerProofAllowed || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Create customer return zip
          </Button>
        </section>
      ) : null}
      {evidencePackageStatus.customerReturnPackagePath ? (
        <section className="customer-return-panel" aria-label="Customer handoff">
          <div className="customer-return-header">
            <div>
              <div className="eyebrow">Customer handoff</div>
              <h4>Send these two files</h4>
              <p>
                Give the reviewer exactly the generated customer return zip and its .sha256 sidecar. Keep private
                review links, tokens, raw trace directories, encrypted payload sidecars, local service logs, secrets, and
                private keys local.
              </p>
            </div>
            <Badge tone="green">{evidencePackageStatus.customerReturnPackageStatus ?? "verified"}</Badge>
          </div>
          <ul className="customer-return-send-list" aria-label="Customer return files to send">
            <li>
              <span>Customer return zip</span>
              <div className="customer-return-value">
                <code>{evidencePackageStatus.customerReturnPackagePath}</code>
                <CopyValueButton value={evidencePackageStatus.customerReturnPackagePath} label="Copy customer return zip path" />
              </div>
            </li>
            <li>
              <span>SHA-256 sidecar</span>
              <div className="customer-return-value">
                <code>{evidencePackageStatus.customerReturnPackageSidecarPath ?? "Pending"}</code>
                {evidencePackageStatus.customerReturnPackageSidecarPath ? (
                  <CopyValueButton value={evidencePackageStatus.customerReturnPackageSidecarPath} label="Copy customer return sidecar path" />
                ) : null}
              </div>
            </li>
          </ul>
          <div className="customer-return-hash">
            <span>Recorded SHA-256</span>
            <code>{evidencePackageStatus.customerReturnPackageSha256 ?? "Pending"}</code>
            {evidencePackageStatus.customerReturnPackageSha256 ? (
              <CopyValueButton value={evidencePackageStatus.customerReturnPackageSha256} label="Copy customer return zip SHA-256" />
            ) : null}
          </div>
          {customerReturnManifest ? (
            <div className="customer-return-manifest" aria-label="Customer return zip manifest">
              <div className="customer-return-manifest-row">
                <span>Package type</span>
                <strong>{customerReturnManifest.return_type}</strong>
              </div>
              <div className="customer-return-manifest-row">
                <span>Included artifacts</span>
                <strong>{formatCount(customerReturnArtifacts.length, "verified artifact")}</strong>
              </div>
              <ul className="customer-return-chip-list" aria-label="Included artifact kinds">
                {customerReturnArtifacts.map((artifact) => (
                  <li key={artifact.kind}>{formatReturnArtifactKind(artifact.kind)}</li>
                ))}
              </ul>
              <div className="customer-return-manifest-row">
                <span>Artifact hashes</span>
                <strong>{customerReturnAllArtifactHashesVerified ? "Verified" : "Review required"}</strong>
              </div>
              <div className="customer-return-manifest-row">
                <span>Trust record hash</span>
                <code>{customerReturnManifest.trust_record_sha256 ?? "Pending"}</code>
              </div>
              {customerReturnSendOnly.length ? (
                <>
                  <div className="customer-return-manifest-row">
                    <span>Send only</span>
                    <strong>{formatCount(customerReturnSendOnly.length, "file")}</strong>
                  </div>
                  <ul className="customer-return-safe-list" aria-label="Send-only return files">
                    {customerReturnSendOnly.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </>
              ) : null}
              {customerReturnExcludedItems.length ? (
                <>
                  <div className="customer-return-manifest-row">
                    <span>Excluded from handoff</span>
                    <strong>{formatCount(customerReturnExcludedItems.length, "item")}</strong>
                  </div>
                  <ul className="customer-return-safe-list" aria-label="Excluded handoff items">
                    {customerReturnExcludedItems.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </>
              ) : null}
            </div>
          ) : null}
        </section>
      ) : null}
      <section className="proof-identity-panel" aria-label="Evidence identity">
        <div className="proof-identity-header">
          <div>
            <div className="eyebrow">Evidence identity</div>
            <h3>One command, one session, one artifact set</h3>
            <p>
              Verify this before accepting the evidence package. These safe identifiers bind the local command,
              review session, run, trace store, artifact directory, and CI check without exposing private payloads.
            </p>
          </div>
          <Badge tone={customerProofAllowed ? "green" : "amber"}>
            {customerProofAllowed ? "Signed access" : "Diagnostic only"}
          </Badge>
        </div>
        <div className="proof-identity-grid">
          {proofIdentityRows.map((row) => (
            <div className="proof-identity-row" key={row.label}>
              <span>{row.label}</span>
              <strong>{row.value}</strong>
              <small>{row.detail}</small>
              {row.copyable ? <CopyValueButton value={row.value} label={`Copy ${row.label}`} /> : null}
            </div>
          ))}
        </div>
      </section>
      <div className="proof-grid">
        <ProofCard
          icon={Download}
          title="Safe trace"
          body="Workflow, timing, errors, token counts, payload sizes, hashes, redaction markers, and policy decisions from the connected local run."
          status={safeTraceStatus}
          tone={safeTraceTone}
        />
        <ProofCard
          icon={FileJson}
          title="Evidence package"
          body={`Saved local artifact with safe trace metadata, policy version, runtime metadata, and policy response for ${selectedAgent.name}.`}
          status={evidenceStatus}
          tone={evidenceTone}
        />
        <ProofCard
          icon={ShieldCheck}
          title="Customer report"
          body="Customer-safe report, safe run metadata, selected policy response, artifact hashes, and plaintext-exclusion statement."
          status={reportStatus}
          tone={reportTone}
        />
        <ProofCard
          icon={ShieldCheck}
          title="Trust record"
          body="Signed local record that binds the evidence package, policy patch, customer report, CI command, destinations, and data classes."
          status={trustRecordStatus}
          tone={trustRecordTone}
        />
      </div>
      <div className="evidence-summary">
        <div>
          <div className="eyebrow">Policy response</div>
          <h3>{policyDecision.title}</h3>
          <p>{policyDecision.outcome}</p>
        </div>
        <div>
          <div className="eyebrow">Review gate</div>
          <h3>{policyDecision.ciStatus}</h3>
          <p>Evidence package includes run ID, trace ID, content hashes, redaction markers, policy decision, and safe trace metadata.</p>
        </div>
      </div>
      <section className="release-gate-panel" aria-label="Review gate">
        <div className="release-gate-header">
          <div>
            <div className="eyebrow">Review gate</div>
            <h3>{releaseGate.label}</h3>
            <p>{releaseGate.summary}</p>
          </div>
          <Badge tone={releaseGate.tone}>{releaseGate.status}</Badge>
        </div>
        <div className="release-gate-facts">
          <ReportMetric
            label="Policy action"
            value={policyDecision.title}
            detail={policyDecision.id === "allow" ? "Full destination allowed" : "Control recorded for CI"}
          />
          <ReportMetric
            label="Run coverage"
            value={usesDeveloperSuite ? formatCount(scenarioSuiteStatus.scenarioCount, "scenario") : currentRun.run_id ? "Single run" : "Pending"}
            detail={usesDeveloperSuite
              ? `${formatCount(scenarioSuiteStatus.totalFindings, "finding")} reviewed in developer validation`
              : currentRun.run_id
                ? "Connected real-agent run captured in this session"
                : "Generate evidence from the connected real-agent run"}
          />
          <ReportMetric
            label="Evidence"
            value={evidencePackageStatus.packageId ? "Generated" : "Pending"}
            detail={evidencePackageStatus.verificationStatus ?? "Verification pending"}
          />
          <ReportMetric
            label="Policy patch"
            value={evidencePackageStatus.policyPatchVerified ? "Generated" : "Pending"}
            detail={evidencePackageStatus.policyPatchVerificationStatus ?? evidencePackageStatus.policyPatchPath ?? "Patch not generated yet"}
          />
          <ReportMetric
            label="Customer report"
            value={evidencePackageStatus.customerReport ? "Report built" : "Pending"}
            detail={evidencePackageStatus.customerReportStatus ?? "Report not built yet"}
          />
          <ReportMetric
            label="Trust record"
            value={trustRecordSigned ? "Signed" : "Pending"}
            detail={evidencePackageStatus.trustRecordStatus ?? "Signed record not built yet"}
          />
        </div>
        <div className="release-gate-checks">
          {releaseGate.checks.map((check) => (
            <div key={check.label} className="release-gate-check">
              <Badge tone={releaseGateCheckTone(check.status)}>{check.status}</Badge>
              <div>
                <strong>{check.label}</strong>
                <small>{check.detail}</small>
              </div>
            </div>
          ))}
        </div>
      </section>
      <details className="enterprise-advanced-details" aria-label="Advanced enterprise release evidence" key={customerReturnReady ? "customer-return-ready" : "customer-return-pending"}>
        <summary>
          <span>Advanced enterprise release evidence</span>
          <small>
            {customerReturnReady
              ? "Customer-safe return zip exists; buyer and standards evidence can now be inspected."
              : "Create the customer return zip before inspecting buyer/release-only evidence."}
          </small>
        </summary>
        <section className="enterprise-remediation-panel" aria-label="Enterprise release checklist">
          <div className="enterprise-remediation-header">
            <div>
              <div className="eyebrow">Enterprise release checklist</div>
              <h3>{enterpriseChecklist.heading}</h3>
              <p>{enterpriseChecklist.summary}</p>
            </div>
            <Badge tone={enterpriseChecklist.tone}>{enterpriseChecklist.status}</Badge>
          </div>
          <div className="enterprise-remediation-grid">
            {enterpriseChecklist.rows.map((row) => (
              <div className="enterprise-remediation-row" key={row.label}>
                <Badge tone={row.tone}>{row.status}</Badge>
                <div>
                  <strong>{row.label}</strong>
                  <small>{row.detail}</small>
                </div>
              </div>
            ))}
          </div>
          {enterpriseCommandRows.length ? (
            <details className="enterprise-command-details" aria-label="Advanced enterprise commands">
              <summary>
                <span>Advanced enterprise commands</span>
                <small>Use after the checklist identifies the missing evidence; command previews are not readiness.</small>
              </summary>
              <div className="enterprise-command-grid">
                {enterpriseCommandRows.map((row) => (
                  <div className="enterprise-command-row" key={row.label}>
                    <div>
                      <strong>{row.label}</strong>
                      <small>{row.commandMode === "preview" ? "Preview command" : "Copyable after checklist gate"}</small>
                    </div>
                    <div className={`enterprise-remediation-command${row.commandMode === "preview" ? " enterprise-remediation-command-preview" : ""}`}>
                      <code>{row.command}</code>
                      {row.commandMode === "preview" ? (
                        <span className="enterprise-remediation-command-label">Preview command</span>
                      ) : (
                        <CopyValueButton value={row.command} label={row.copyLabel ?? `Copy ${row.label}`} />
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </details>
          ) : null}
        </section>
        <section className="standards-posture-panel" aria-label="Enterprise standards posture">
          <div className="standards-posture-header">
            <div>
              <div className="eyebrow">Enterprise standards posture</div>
              <h3>What this run proves, and what it does not claim</h3>
              <p>
                Maps this local review to Agent Manifest, TRACE-style, cMCP/gateway, hardware-attestation,
                plaintext-exclusion, and JWT access controls without claiming third-party certification.
              </p>
            </div>
            <Badge tone={trustRecordSigned ? "green" : "amber"}>
              {trustRecordSigned ? "Evidence signed" : "Evidence pending"}
            </Badge>
          </div>
          <div className="standards-posture-grid">
            {standardsPostureRows.map((row) => (
              <div className="standards-posture-row" key={row.label}>
                <Badge tone={row.tone}>{row.value}</Badge>
                <div>
                  <strong>{row.label}</strong>
                  <small>{row.detail}</small>
                </div>
              </div>
            ))}
          </div>
        </section>
      </details>
      <div
        className="evidence-package-panel"
        role="status"
        aria-live="polite"
        aria-busy={evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
      >
        <div className="evidence-package-header">
          <div>
            <div className="eyebrow">Evidence package</div>
            <h3>{evidencePackageStatus.packageId ?? "Not generated yet"}</h3>
            <p>{evidencePackageStatus.message}</p>
          </div>
          <Badge tone={evidenceTone}>{evidenceStatus}</Badge>
        </div>
        <div className="artifact-summary-list" aria-label="Evidence artifacts">
          {customerHandoffArtifactRows.map((row) => (
            <ArtifactSummaryRow key={row.label} {...row} />
          ))}
        </div>
        <p className="artifact-summary-handoff-note">
          Only the customer return zip is a customer handoff artifact. The other paths are local verification artifacts used to build and verify that zip.
        </p>
        {!customerProofAllowed ? (
          <div className="proof-access-warning" role="status">
            <strong>Evidence actions disabled</strong>
            <span>{customerProofDisabledMessage}</span>
          </div>
        ) : null}
        {!policyDecisionConfirmed ? (
          <div className="proof-access-warning" role="status">
            <strong>Policy response confirmation required</strong>
            <span>Return to data flow and confirm the selected policy response before generating evidence.</span>
          </div>
        ) : null}
        {evidencePackageStatus.customerReportHeadline ? (
          <div className="customer-report-summary">
            <span>Customer summary</span>
            <strong>{evidencePackageStatus.customerReportHeadline}</strong>
            <span>Destinations reviewed</span>
            <strong>{formatCount(evidencePackageStatus.customerReportDestinations, "destination")}</strong>
            <span>Customer finding count</span>
            <strong>{formatCount(evidencePackageStatus.customerReportFindings, "finding")}</strong>
            <span>Customer controls</span>
            <strong>{formatCount(evidencePackageStatus.customerReportControls, "control")}</strong>
          </div>
        ) : null}
        {handoffRows.length ? (
          <details className="artifact-handoff" aria-label="Advanced return diagnostics">
            <summary>Advanced return diagnostics</summary>
            <div className="artifact-handoff-intro">
              <div className="eyebrow">Advanced diagnostics</div>
              <h4>Local artifact paths and hashes</h4>
              <p>Use these values only to assemble and verify the customer return package. Only the customer return zip and its `.sha256` sidecar are sendable; do not send these local verification artifacts directly. Do not share review access JWTs, bearer tokens, private review links, raw payloads, or encrypted sidecars. TRACE claim JWT and gateway claim JWT files are share-safe only with their `.sha256` sidecars.</p>
            </div>
            <div className="artifact-feedback-block">
              <div>
                <strong>Return artifact block</strong>
                <span>{feedbackArtifactBlockReady ? "Ready to add to the generated return form." : "Complete evidence to fill every required artifact field."}</span>
              </div>
              <CopyValueButton
                value={feedbackArtifactBlock}
                label={feedbackArtifactBlockReady ? "Copy return artifact block" : "Copy partial return artifact block"}
              />
            </div>
            <div className="return-packet-next-step">
              <div>
                <strong>{feedbackArtifactBlockReady ? "Manual fallback return packaging" : "Manual fallback waiting for artifacts"}</strong>
                <span>
                  {feedbackArtifactBlockReady
                    ? "Use this command only when a scored feedback packet asks for a completed feedback form plus CUSTOMER_RETURN_ZIP."
                    : "After every artifact path and hash is ready, create the customer-safe evidence zip, complete feedback-form.md, then build the scored feedback return packet."}
                </span>
              </div>
              <code>{returnPackageCommand}</code>
              <CopyValueButton value={returnPackageCommand} label="Copy return package command" />
            </div>
            <div className="artifact-handoff-grid">
              {handoffRows.map((row) => (
                <div className="artifact-handoff-row" key={row.label}>
                  <span>{row.label}</span>
                  <code>{row.path ?? "Path pending"}</code>
                  <code>{row.sha256 ?? "SHA-256 pending"}</code>
                </div>
              ))}
            </div>
          </details>
        ) : null}
        <details className="artifact-details" aria-label="Local verification artifacts">
          <summary>Local verification artifacts</summary>
          <p className="artifact-details-note">
            Local paths only; do not send these files directly. Send the customer return zip and its `.sha256` sidecar.
          </p>
          <div className="artifact-details-grid">
            {artifactDetailRows.map((row) => (
              <React.Fragment key={row.label}>
                <span>{row.label}</span>
                <div className="artifact-detail-value">
                  <code>{row.value}</code>
                  {row.copyable && row.value !== "Pending" ? (
                    <CopyValueButton value={row.value} label={`Copy ${row.label}`} />
                  ) : null}
                </div>
              </React.Fragment>
            ))}
          </div>
        </details>
        <div className="package-actions">
          <Button
            onClick={onCompleteEvidencePackage}
            disabled={customerReturnReady || !customerProofAllowed || !policyDecisionConfirmed || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {customerReturnReady
              ? "Evidence complete"
              : evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"
              ? "Completing evidence"
              : "Complete evidence package"}
          </Button>
          <Button
            onClick={onCreateCustomerReturnPackage}
            disabled={!customerProofAllowed || !trustRecordSigned || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            {evidencePackageStatus.customerReturnPackagePath ? "Recreate customer return zip" : "Create customer return zip"}
          </Button>
          <details className="manual-artifact-actions">
            <summary>Artifact maintenance</summary>
            <div>
              <Button
                variant="outline"
                onClick={onCreateEvidencePackage}
                disabled={!customerProofAllowed || !policyDecisionConfirmed || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
              >
                <FileJson className="h-4 w-4" aria-hidden="true" />
                {evidencePackageStatus.state === "building" ? "Generating package" : "Generate evidence package"}
              </Button>
              <Button
                variant="outline"
                onClick={onVerifyEvidencePackage}
                disabled={!evidencePackageStatus.packageId || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                {evidencePackageStatus.state === "verifying" ? "Verifying package" : "Verify saved package"}
              </Button>
              <Button
                variant="outline"
                onClick={onCreateCustomerReport}
                disabled={!customerProofAllowed || !evidencePackageStatus.packageId || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
              >
                <FileJson className="h-4 w-4" aria-hidden="true" />
                Build customer report
              </Button>
              <Button
                variant="outline"
                onClick={onCreateTrustRecord}
                disabled={!customerProofAllowed || !evidencePackageStatus.customerReport || evidencePackageStatus.state === "building" || evidencePackageStatus.state === "verifying"}
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Sign trust record
              </Button>
            </div>
          </details>
        </div>
      </div>
      {evidencePackageStatus.customerReport ? (
        <CustomerReportPanel report={evidencePackageStatus.customerReport} />
      ) : null}
      <div className="plain-card">
        <div className="card-icon"><Eye className="h-5 w-5" aria-hidden="true" /></div>
        <div>
          <h3>What is not included</h3>
          <p>
            No plaintext prompts, documents, model outputs, tool payloads, secret values, or user identifiers.
            Current run: {currentRun.run_id}.
          </p>
        </div>
      </div>
      <div className="button-row button-row-between">
        <Button variant="outline" onClick={() => setActiveStep("flow")}>
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back
        </Button>
        <Button onClick={() => setActiveStep("overview")}>
          Restart workflow
          <RefreshCcw className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}

function CustomerReportPanel({ report }: { report: CustomerVerificationReport }) {
  return (
    <section className="customer-report-panel" aria-label="Customer report">
      <div className="customer-report-header">
        <div>
          <div className="eyebrow">Customer report</div>
          <h3>{report.customer_summary.headline}</h3>
          <p>
            {report.run.agent_name ?? "agent"} · {report.run.run_id ?? "run"} · {report.run.trace_id ?? "trace"}
          </p>
        </div>
        <Badge tone={report.customer_summary.status === "ready" ? "green" : "amber"}>
          {report.customer_summary.status}
        </Badge>
      </div>

      <div className="customer-report-metrics">
        <ReportMetric
          label="Review score"
          value={String(report.scorecard.score)}
          detail={report.scorecard.status.replace("_", " ")}
        />
        <ReportMetric label="Verification" value={report.verification.status} detail="Saved package hash" />
        <ReportMetric
          label="Plaintext payloads"
          value={report.privacy_summary.plaintext_payloads_included ? "Included" : "Excluded"}
          detail="Prompts, documents, outputs, tools"
        />
        <ReportMetric
          label="Destinations"
          value={formatNumber(report.privacy_summary.destination_count)}
          detail="Reviewed in privacy map"
        />
        <ReportMetric
          label="Findings"
          value={formatNumber(report.privacy_summary.finding_count)}
          detail={`${formatCount(report.privacy_summary.open_high_risk_findings ?? report.ci_gate.open_high_risk_findings, "open high-risk finding")}`}
        />
        <ReportMetric
          label="Coverage"
          value={report.coverage?.scope === "scenario_suite" ? "Suite" : "Single run"}
          detail={report.coverage
            ? `${formatCount(report.coverage.scenario_count, "scenario")} · ${formatCount(report.coverage.total_findings, "finding")}`
            : "Coverage not attached"}
        />
      </div>

      <div className="scorecard-panel" aria-label="Privacy readiness scorecard">
        <div>
          <div className="eyebrow">Privacy readiness</div>
          <h4>{report.scorecard.summary}</h4>
        </div>
        <div className="scorecard-checks">
          {report.scorecard.checks.map((check) => (
            <div key={check.id} className="scorecard-check">
              <Badge tone={scorecardTone(check.status)}>{check.status}</Badge>
              <div>
                <strong>{check.label}</strong>
                <small>{check.detail}</small>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="customer-report-grid">
        <div className="customer-report-section">
          <div className="eyebrow">Policy and CI</div>
          <h4>{report.policy_response.title}</h4>
          <p>{report.policy_response.outcome}</p>
          <div className="report-facts">
            <ReportFact label="CI gate" value={report.ci_gate.status} />
            <ReportFact label="Observed high-risk findings" value={formatNumber(report.privacy_summary.observed_high_risk_findings ?? report.ci_gate.observed_high_risk_findings ?? 0)} />
            <ReportFact label="Controlled high-risk findings" value={formatNumber(report.privacy_summary.controlled_high_risk_findings ?? report.ci_gate.controlled_high_risk_findings ?? 0)} />
            <ReportFact label="Open high-risk egress" value={formatNumber(report.ci_gate.open_high_risk_findings)} />
            <ReportFact label="Policy patch" value={report.policy_patch?.artifact?.relative_path ?? report.ci_gate.policy_patch_path ?? "Pending"} copyable />
            <ReportFact label="Patch hash" value={report.policy_patch?.artifact?.sha256 ?? report.ci_gate.policy_patch_sha256 ?? "Pending"} copyable />
            <ReportFact label="CI command" value={report.ci_gate.ci_command ?? report.policy_patch?.ci_command ?? "Pending"} copyable />
            <ReportFact label="Sidecar" value={report.verification.sidecar} copyable />
          </div>
        </div>

        <div className="customer-report-section">
          <div className="eyebrow">Data excluded</div>
          <div className="control-list">
            {report.controls.map((control) => (
              <span key={control}>{control}</span>
            ))}
          </div>
        </div>
      </div>

      <div className="customer-destination-list">
        {report.destinations.map((destination) => (
          <div key={destination.id} className="customer-destination-row">
            <div>
              <strong>{destination.id}</strong>
              <span>{destination.domain ?? "internal"} · {destination.egress_risk} egress</span>
            </div>
            <Badge tone={destination.declared_in_policy ? "green" : "amber"}>
              {destination.declared_in_policy ? "Declared" : "Undeclared"}
            </Badge>
            <p>{destination.observed_data_classes.join(", ") || "No data classes observed"}</p>
            <small>{destination.findings.join(", ") || "No findings"}</small>
          </div>
        ))}
      </div>
    </section>
  );
}

function ReportMetric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="report-metric">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function releaseGateHeadline(releaseGate: ReleaseGate) {
  if (releaseGate.status === "blocked") {
    return "review blocked";
  }
  if (releaseGate.label === "Customer handoff ready") {
    return "customer handoff ready";
  }
  if (releaseGate.status === "ready") {
    return "enterprise evidence ready for buyer verification";
  }
  if (releaseGate.label === "Customer return zip pending") {
    return "customer return zip pending";
  }
  if (releaseGate.label === "Source-checkout evidence complete") {
    return "developer validation complete";
  }
  return "privacy review in progress";
}

function LocalSettings({
  bridgeUrl,
  setBridgeUrl,
  sessionToken,
  jwtVerified,
  customerProofAllowed,
  revealEnabled,
  setRevealEnabled,
  revealConfirmed,
  setRevealConfirmed
}: {
  bridgeUrl: string;
  setBridgeUrl: (value: string) => void;
  sessionToken: string;
  jwtVerified: boolean;
  customerProofAllowed: boolean;
  revealEnabled: boolean;
  setRevealEnabled: (value: boolean) => void;
  revealConfirmed: boolean;
  setRevealConfirmed: (value: boolean) => void;
}) {
  return (
    <section className="settings-panel">
      <div>
        <div className="eyebrow">Advanced</div>
        <h2>Connection settings</h2>
        <p>These controls are here for local review. The primary workflow does not require changing them.</p>
      </div>
      <label className="field">
        <span>Local review service URL</span>
        <input
          value={bridgeUrl}
          onChange={(event) => {
            setBridgeUrl(event.target.value);
            window.localStorage.setItem("agent-capsule-console-bridge-url", event.target.value);
          }}
        />
      </label>
      <div className="settings-grid">
        <div className="key-value">
          <span>Review link</span>
          <strong>
            {customerProofAllowed
              ? "Server verified"
              : sessionToken && jwtVerified
                ? "JWT verified, evidence not enabled"
                : sessionToken
                  ? "JWT present, local service verification pending"
                  : "Not connected"}
          </strong>
        </div>
        <p className="settings-note">Rerun the populated review command with the same real agent command to issue a fresh private review link.</p>
      </div>
      {sourceCheckoutExamplesEnabled ? (
        <div className="reveal-card">
          <div>
            <h3>Local payload reveal</h3>
            <p>{revealConfirmed ? "Confirmed locally" : "Disabled unless explicitly confirmed"}</p>
          </div>
          <Switch checked={revealEnabled} onCheckedChange={setRevealEnabled} aria-label="Toggle local payload reveal" />
          <Dialog>
            <DialogTrigger asChild>
              <Button variant="outline" disabled={!revealEnabled}>
                Confirm local reveal
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Confirm local payload reveal</DialogTitle>
                <DialogDescription>
                  This confirmation is local to this developer validation session. The production review console hides payload bodies.
                </DialogDescription>
              </DialogHeader>
              <div className="dialog-actions">
                <DialogClose asChild>
                  <Button variant="outline">Cancel</Button>
                </DialogClose>
                <DialogClose asChild>
                  <Button onClick={() => setRevealConfirmed(true)}>Confirm</Button>
                </DialogClose>
              </div>
            </DialogContent>
          </Dialog>
        </div>
      ) : null}
    </section>
  );
}

function StageHeader({ title, body }: { title: string; body: string }) {
  return (
    <div className="stage-header">
      <div>
        <div className="eyebrow">Workflow step</div>
        <h2>{title}</h2>
        <p>{body}</p>
      </div>
    </div>
  );
}

function SummaryCard({ label, value, detail }: { label: string; value: string; detail: string }) {
  return (
    <div className="summary-card">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function SelectedAgentSummary({ selectedAgent }: { selectedAgent: AgentRecord }) {
  return (
    <div className="selected-summary">
      <div>
        <div className="eyebrow">Selected agent</div>
        <h3>{selectedAgent.name}</h3>
        <p>{selectedAgent.work}</p>
      </div>
      <div className="summary-facts">
        <span>{selectedAgent.owner}</span>
        <span>{formatNumber(selectedAgent.runsToday)} runs today</span>
        <span>{selectedAgent.findings} open findings</span>
      </div>
    </div>
  );
}

function FlowNode({
  tone,
  label,
  title,
  detail
}: {
  tone: "blue" | "green" | "amber" | "red";
  label: string;
  title: string;
  detail: string;
}) {
  return (
    <div className={`flow-node flow-${tone}`}>
      <Badge tone={tone}>{label}</Badge>
      <h3>{title}</h3>
      <p>{detail}</p>
    </div>
  );
}

function FlowArrow() {
  return (
    <div className="flow-arrow" aria-hidden="true">
      <ArrowRight className="h-5 w-5" />
    </div>
  );
}

function LiveInspectionPanel({
  safeTrace,
  privacyMap
}: {
  safeTrace: SafeTrace;
  privacyMap: PrivacyMap;
}) {
  const totalDurationMs = safeTrace.spans.reduce((sum, span) => sum + span.duration_ms, 0);
  const totalPayloadBytes = safeTrace.spans.reduce((sum, span) => sum + span.payload_size_bytes, 0);
  const totalTokens = safeTrace.spans.reduce((sum, span) => sum + (span.token_count ?? 0), 0);
  const undeclaredDestinations = privacyMap.destinations.filter((destination) => !destination.declared_in_policy).length;
  const highRiskFindings = privacyMap.findings.filter((finding) => finding.severity === "error" || finding.risk === "high").length;
  const managerPosture = highRiskFindings > 0 || undeclaredDestinations > 0 ? "Needs policy review" : "No high-risk blockers";
  const managerTone = highRiskFindings > 0 || undeclaredDestinations > 0 ? "amber" : "green";
  const managerSummary =
    highRiskFindings > 0 || undeclaredDestinations > 0
      ? `${formatCount(highRiskFindings, "high-risk finding")} and ${formatCount(undeclaredDestinations, "undeclared destination")} need an explicit policy control before this agent is shared with a client. Plaintext payloads remain excluded from the browser view.`
      : "No open high-risk egress remains. The run can be shared as safe metadata with hashes, redaction markers, and policy evidence.";
  const workflowEdges = safeTrace.workflow_graph.edges
    .map((edge) => `${edge.from} -> ${edge.to}`)
    .join(", ");
  return (
    <div className="trace-workbench" aria-label="Agent Capsule trace workbench">
      <section className="trace-manager-panel" aria-label="Review summary">
        <div className="inspection-header">
          <div>
            <div className="eyebrow">Review summary</div>
            <h3>{managerPosture}</h3>
            <p>{managerSummary}</p>
          </div>
          <Badge tone={managerTone}>{privacyMap.findings.length ? `${privacyMap.findings.length} findings` : "No findings"}</Badge>
        </div>
        <div className="trace-manager-grid">
          <ReportMetric label="Review posture" value={managerPosture} detail="Based on policy map findings" />
          <ReportMetric label="Private data exposure" value="Plaintext excluded" detail={`${formatCount(safeTrace.content_hashes.length, "content hash")} retained`} />
          <ReportMetric label="Runtime" value={formatDurationMs(totalDurationMs)} detail={`${formatCount(safeTrace.spans.length, "span")} recorded`} />
          <ReportMetric label="Data leaving boundary" value={formatCount(privacyMap.destinations.length, "destination")} detail={`${formatCount(undeclaredDestinations, "undeclared destination")}`} />
        </div>
      </section>

      <section className="trace-workflow-panel" aria-label="Trace workflow structure">
        <div className="inspection-header">
          <div>
            <div className="eyebrow">Safe metadata profile</div>
            <h3>{safeTrace.source_trace_id}</h3>
            <p>{workflowEdges || "Single-node workflow"}</p>
          </div>
          <Badge tone="green">{safeTrace.redaction_profile}</Badge>
        </div>
        <div className="trace-inventory-grid">
          <ReportMetric label="Created by" value={safeTrace.created_by} detail={new Date(safeTrace.created_at).toISOString()} />
          <ReportMetric label="Payload size" value={formatBytes(totalPayloadBytes)} detail="Safe size metadata only" />
          <ReportMetric label="Token count" value={formatNumber(totalTokens)} detail="Aggregated from span metadata" />
          <ReportMetric label="Failure span" value={safeTrace.diagnostic_summary.failure_span_id ?? "None"} detail={safeTrace.diagnostic_summary.status} />
        </div>
      </section>

      <section className="trace-table-panel" aria-label="Execution timeline">
        <div className="inspection-header">
          <div>
            <div className="eyebrow">Execution timeline</div>
            <h3>Safe execution timeline</h3>
            <p>Granular timing, token, payload-size, policy, and error metadata for each recorded span.</p>
          </div>
          <Badge tone={safeTrace.spans.some((span) => span.status === "error") ? "amber" : "green"}>
            {safeTrace.diagnostic_summary.status}
          </Badge>
        </div>
        <div className="span-table" role="table" aria-label="Safe execution timeline">
          <div className="span-table-row span-table-head" role="row">
            <div role="columnheader">Span</div>
            <div role="columnheader">Component</div>
            <div role="columnheader">Timing</div>
            <div role="columnheader">Payload</div>
            <div role="columnheader">Policy</div>
            <div role="columnheader">Diagnostic</div>
          </div>
          {safeTrace.spans.map((span) => (
            <div key={span.span_id} className="span-table-row" role="row">
              <div role="cell">
                <strong>{span.component_name}</strong>
                <span>{span.span_id}</span>
              </div>
              <div role="cell">
                <strong>{span.component_type}</strong>
                <span>{span.status}</span>
              </div>
              <div role="cell">
                <strong>{span.duration_ms} ms</strong>
                <span>{span.token_count ?? 0} tokens</span>
              </div>
              <div role="cell">
                <strong>{formatBytes(span.payload_size_bytes)}</strong>
                <span>size only</span>
              </div>
              <div role="cell">
                <Badge tone={span.policy_decision === "allow" ? "green" : "amber"}>{span.policy_decision}</Badge>
                <span>{span.redaction_markers.length ? span.redaction_markers.join(", ") : "no markers"}</span>
              </div>
              <div role="cell">
                <strong>{span.error_summary ? "Error" : "No error"}</strong>
                <span>{span.error_summary ?? "Completed without a captured error"}</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="trace-table-panel" aria-label="Destination findings">
        <div className="inspection-header">
          <div>
            <div className="eyebrow">Destination findings</div>
            <h3>{formatCount(privacyMap.destinations.length, "destination")} reviewed</h3>
            <p>Destinations, observed data classes, declared policy state, and suggested controls.</p>
          </div>
          <Badge tone={privacyMap.findings.length ? "amber" : "green"}>
            {privacyMap.findings.length ? "Review needed" : "No findings"}
          </Badge>
        </div>
        <div className="destination-table" role="table" aria-label="Destination privacy findings">
          <div className="destination-table-row destination-table-head" role="row">
            <div role="columnheader">Destination</div>
            <div role="columnheader">Policy</div>
            <div role="columnheader">Observed data</div>
            <div role="columnheader">Risk</div>
            <div role="columnheader">Action</div>
          </div>
          {privacyMap.destinations.map((destination) => {
            const suggestions = privacyMap.policy_suggestions
              .filter((suggestion) => suggestion.destination_id === destination.id)
              .map((suggestion) => suggestion.action)
              .join(", ");
            return (
              <div key={destination.id} className="destination-table-row" role="row">
                <div role="cell">
                  <strong>{destination.id}</strong>
                  <span>{destination.domain ?? "internal"} · {destination.type}</span>
                </div>
                <div role="cell">
                  <Badge tone={destination.declared_in_policy ? "green" : "amber"}>
                    {destination.declared_in_policy ? "Declared" : "Undeclared"}
                  </Badge>
                  <span>policy v{privacyMap.policy_version}</span>
                </div>
                <div role="cell">
                  <strong>{destination.observed_data_classes.join(", ") || "None"}</strong>
                  <span>{destination.allowed_data_classes.length ? `allowed: ${destination.allowed_data_classes.join(", ")}` : "no allowlist yet"}</span>
                </div>
                <div role="cell">
                  <strong>{destination.egress_risk} egress</strong>
                  <span>{destination.destination_risk} destination risk</span>
                </div>
                <div role="cell">
                  <strong>{destination.actions.join(", ") || "none"}</strong>
                  <span>{suggestions || "no suggestions"}</span>
                </div>
              </div>
            );
          })}
        </div>
        {privacyMap.findings.length ? (
          <div className="finding-list" aria-label="Policy finding details">
            {privacyMap.findings.map((finding) => (
              <div key={`${finding.kind}-${finding.destination_id}`} className="finding-row">
                <Badge tone={finding.severity === "error" ? "red" : "amber"}>{finding.severity}</Badge>
                <div>
                  <strong>{finding.kind}</strong>
                  <span>{finding.message} · {finding.data_classes.join(", ")}</span>
                </div>
              </div>
            ))}
          </div>
        ) : null}
      </section>

      <section className="trace-evidence-panel" aria-label="Safe evidence inventory">
        <div className="inspection-header">
          <div>
            <div className="eyebrow">Evidence inventory</div>
            <h3>Hashes, versions, and redaction markers</h3>
            <p>The trace keeps reproducibility and diagnostic clues while excluding plaintext payloads.</p>
          </div>
          <Badge tone="blue">Safe metadata</Badge>
        </div>
        <div className="trace-inventory-grid">
          <div className="trace-inventory-list">
            <span>Component versions</span>
            {Object.entries(safeTrace.component_versions).map(([name, version]) => (
              <strong key={name}>{name}: {version}</strong>
            ))}
          </div>
          <div className="trace-inventory-list">
            <span>Content hashes</span>
            {safeTrace.content_hashes.map((hash) => (
              <strong key={hash}>{hash}</strong>
            ))}
          </div>
          <div className="trace-inventory-list">
            <span>Redaction markers</span>
            {(safeTrace.redaction_markers.length ? safeTrace.redaction_markers : ["none"]).map((marker) => (
              <strong key={marker}>{marker}</strong>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}

function buildReleaseGate(
  policyDecision: PolicyDecisionOption,
  policyDecisionConfirmed: boolean,
  scenarioSuiteStatus: ScenarioSuiteStatus,
  evidencePackageStatus: EvidencePackageStatus,
  requiresScenarioSuite: boolean,
  manifest: ManifestInspection
): ReleaseGate {
  const scenarioSuiteReviewed = Boolean(
    scenarioSuiteStatus.results?.length && scenarioSuiteStatus.state === "ready"
  );
  const singleRunReviewed = Boolean(!requiresScenarioSuite && evidencePackageStatus.source === "local-api" && evidencePackageStatus.packageId);
  const coverageReviewed = requiresScenarioSuite ? scenarioSuiteReviewed : singleRunReviewed;
  const findingCount = scenarioSuiteStatus.totalFindings ?? evidencePackageStatus.customerReportFindings ?? 0;
  const evidenceGenerated = Boolean(evidencePackageStatus.packageId);
  const hashVerified = evidencePackageStatus.source === "local-api" && evidencePackageStatus.verificationStatus === "verified";
  const customerReportGenerated = Boolean(
    evidencePackageStatus.source === "local-api" &&
    evidencePackageStatus.customerReport
  );
  const trustRecordGenerated = Boolean(
    evidencePackageStatus.source === "local-api" &&
    evidencePackageStatus.trustRecord &&
    evidencePackageStatus.trustRecordVerificationStatus === "verified" &&
    evidencePackageStatus.trustRecordSignatureVerified
  );
  const policyCommitVerified = Boolean(
    (evidencePackageStatus.customerReport?.ci_gate.status === "release_ready" ||
      evidencePackageStatus.customerReport?.ci_gate.status === "ready_for_merge") &&
    evidencePackageStatus.customerReport?.ci_gate.requires_policy_commit === false
  );
  const policyPatchVerified = Boolean(
    evidencePackageStatus.policyPatchVerified ||
    evidencePackageStatus.customerReport?.ci_gate.policy_patch_verified
  );
  const ciCommandAttached = Boolean(
    evidencePackageStatus.ciCommand ||
    evidencePackageStatus.customerReport?.ci_gate.ci_command
  );
  const unscopedAllow = policyDecision.id === "allow" && findingCount > 0;
  const openHighRiskFindings = evidencePackageStatus.customerReport?.ci_gate.open_high_risk_findings;
  const highRiskControlled = openHighRiskFindings === undefined
    ? policyDecision.id !== "allow"
    : openHighRiskFindings === 0;
  const localEvidence = evidencePackageStatus.source === "local-api";
  const manifestConfigured = manifestProofConfigured(manifest);
  const signedManifestReady = Boolean(
    manifestConfigured &&
    manifest.validation_status === "valid" &&
    manifest.signature.present &&
    manifest.manifest_hash !== "unavailable" &&
    manifest.policy_hash !== "unavailable" &&
      manifest.container_digest !== "unavailable"
  );
  const customerReturnReady = Boolean(
    evidencePackageStatus.customerReturnPackagePath &&
    evidencePackageStatus.customerReturnPackageSha256 &&
    evidencePackageStatus.customerReturnPackageSidecarPath
  );

  const checks: ReleaseGateCheck[] = [
    {
      label: "Live local evidence",
      status: localEvidence ? "pass" : "review",
      detail: localEvidence
        ? "Evidence came from the private local review session and a saved artifact."
        : "Stored evidence must come from the private local review session before a customer run can be marked ready."
    },
    {
      label: requiresScenarioSuite ? "Scenario suite reviewed" : "Single run reviewed",
      status: coverageReviewed ? "pass" : "review",
      detail: requiresScenarioSuite
        ? scenarioSuiteReviewed
          ? `${formatCount(scenarioSuiteStatus.scenarioCount, "scenario")} covered ${formatCount(findingCount, "finding")}.`
          : "Run the scenario suite so customer review is based on more than one trace."
        : singleRunReviewed
          ? "Customer review is based on the connected real-agent run captured in this review session."
          : "Generate evidence from the connected real-agent run before sharing it."
    },
    {
      label: "Policy control selected",
      status: !policyDecisionConfirmed ? "review" : unscopedAllow ? "fail" : highRiskControlled ? "pass" : "review",
      detail: !policyDecisionConfirmed
        ? "Confirm the selected policy response before it can count toward the release gate."
        : unscopedAllow
          ? "High-risk findings cannot be marked customer-ready with a full allow action."
          : highRiskControlled
            ? `${policyDecision.title} is recorded for the version-controlled policy patch.`
            : `${formatCount(openHighRiskFindings, "open high-risk finding")} still needs a narrower control.`
    },
    {
      label: "Evidence package generated",
      status: evidencePackageStatus.state === "error" ? "fail" : evidenceGenerated ? "pass" : "review",
      detail: evidenceGenerated
        ? `${evidencePackageStatus.packageId} contains safe trace metadata and policy response.`
        : "Generate the evidence package before sharing it."
    },
    {
      label: "Package hash verified",
      status: evidencePackageStatus.state === "error" ? "fail" : hashVerified ? "pass" : "review",
      detail: hashVerified
        ? `Verification status: ${evidencePackageStatus.verificationStatus}.`
        : "Verify a saved local package hash against its sidecar."
    },
    {
      label: "Policy patch generated",
      status: policyPatchVerified ? "pass" : "review",
      detail: policyPatchVerified
        ? `${evidencePackageStatus.policyPatchPath ?? "Policy patch artifact"} is hash verified.`
        : "Generate the policy patch artifact before sharing the customer report."
    },
    {
      label: "Release CI evidence",
      status: policyCommitVerified ? "pass" : "review",
      detail: policyCommitVerified
        ? "Committed policy and CI evidence are attached to this package."
        : evidencePackageStatus.ciCommand ?? "Run Agent Capsule CI after applying the patch and before customer release."
    },
    {
      label: "Signed build manifest",
      status: signedManifestReady ? "pass" : "review",
      detail: signedManifestReady
        ? "Manifest hash, policy hash, runtime, container digest, declared destinations, and signature are bound to this review."
        : manifestConfigured
          ? "Fix manifest validation and signature before calling this enterprise release evidence."
          : "Customer review can proceed, but enterprise release evidence requires a signed manifest and build identifier."
    },
    {
      label: "Customer report generated",
      status: customerReportGenerated ? "pass" : "review",
      detail: customerReportGenerated
        ? evidencePackageStatus.customerReportHeadline ?? "Customer-safe report is generated for review."
        : "Build the report after generating and verifying the evidence package."
    },
    {
      label: "Enterprise trust record signed",
      status: trustRecordGenerated ? "pass" : "review",
      detail: trustRecordGenerated
        ? `${evidencePackageStatus.trustRecordPath ?? "Trust record"} is signed and hash verified.`
        : evidencePackageStatus.trustRecordStatus === "requires real local agent"
          ? "Signed trust records require a real customer agent run, not bundled source-checkout validation."
          : "Sign the enterprise trust record before customer sign-off."
    },
    {
      label: "Customer return zip created",
      status: customerReturnReady ? "pass" : "review",
      detail: customerReturnReady
        ? "Customer handoff zip, hash, and .sha256 sidecar are ready to send."
        : trustRecordGenerated
          ? "Create the customer return zip before sending evidence outside the local review machine."
          : "Create after the signed trust record so the handoff binds the same review session."
    }
  ];
  const customerHandoffChecks = checks.filter((check) => !["Release CI evidence", "Signed build manifest"].includes(check.label));

  if (checks.some((check) => check.status === "fail")) {
    return {
      status: "blocked",
      label: "Review blocked",
      summary: "The run has unresolved high-risk egress or an unsafe policy action. Choose a narrower control before sharing customer evidence.",
      tone: "red",
      checks
    };
  }

  if (checks.every((check) => check.status === "pass")) {
    return {
      status: "ready",
      label: "Enterprise evidence ready for buyer verification",
      summary: "Real-agent execution, committed policy evidence, verified artifacts, signed trust record, customer-safe report, and return zip are all in place.",
      tone: "green",
      checks
    };
  }

  if (
    localEvidence &&
    coverageReviewed &&
    highRiskControlled &&
    !unscopedAllow &&
    evidenceGenerated &&
    hashVerified &&
    policyPatchVerified &&
    ciCommandAttached &&
    customerReportGenerated &&
    trustRecordGenerated &&
    !customerReturnReady
  ) {
    return {
      status: "review",
      label: "Customer return zip pending",
      summary: "Verified artifacts and signed trust record exist, but the sendable customer return zip and .sha256 sidecar are not created yet.",
      tone: "amber",
      checks
    };
  }

  if (
    localEvidence &&
    coverageReviewed &&
    highRiskControlled &&
    !unscopedAllow &&
    evidenceGenerated &&
    hashVerified &&
    policyPatchVerified &&
    ciCommandAttached &&
    customerReportGenerated &&
    trustRecordGenerated &&
    customerReturnReady
  ) {
    return {
      status: requiresScenarioSuite ? "review" : "ready",
      label: requiresScenarioSuite ? "Source-checkout evidence complete" : "Customer handoff ready",
      summary: requiresScenarioSuite
        ? "Bundled source-checkout artifacts are complete for developer validation. Use a real local agent run before external customer review."
        : "Customer-safe return zip and .sha256 sidecar are ready to send for this local customer review. Use Advanced enterprise release evidence for buyer-release manifest, CI, and certification gaps.",
      tone: requiresScenarioSuite ? "amber" : "green",
      checks: requiresScenarioSuite ? checks : customerHandoffChecks
    };
  }

  return {
    status: "review",
    label: "Review gate incomplete",
    summary: requiresScenarioSuite
      ? "The privacy decision is assembled as a proposed control. Run the suite, generate the policy patch, and build the customer report before sharing it with customers."
      : "The connected run is loaded. Generate the evidence package, verify the hash, build the customer report, and sign the trust record before customer review.",
    tone: "amber",
    checks
  };
}

function enterpriseReleaseChecklist(
  releaseGate: ReleaseGate,
  evidencePackageStatus: EvidencePackageStatus,
  manifest: ManifestInspection,
  reviewCommand?: string
): EnterpriseReleaseChecklist {
  const record = evidencePackageStatus.trustRecord?.trust_record;
  const agentManifest = record?.agent_manifest;
  const releaseCiStatus = releaseGate.checks.find((check) => check.label === "Release CI evidence")?.status;
  const trustRecordStatus = releaseGate.checks.find((check) => check.label === "Enterprise trust record signed")?.status;
  const manifestConfigured = Boolean(agentManifest?.configured || manifestProofConfigured(manifest));
  const signedManifestReady = Boolean(
    (
      agentManifest?.validation_status === "valid" &&
      agentManifest?.signature_present &&
      agentManifest?.manifest_hash &&
      agentManifest?.policy_hash &&
      agentManifest?.container_digest
    ) ||
    (
      manifest.validation_status === "valid" &&
      manifest.signature.present &&
      manifest.manifest_hash !== "unavailable" &&
      manifest.policy_hash !== "unavailable" &&
      manifest.container_digest !== "unavailable"
    )
  );
  const releaseCiReady = releaseCiStatus === "pass";
  const trustRecordReady = trustRecordStatus === "pass";
  const enterpriseReady = releaseGate.checks.every((check) => check.status === "pass") && releaseCiReady && signedManifestReady;
  const trustRecordPath = evidencePackageStatus.trustRecordPath ?? evidencePackageStatus.trustRecord?.artifact.relative_path;
  const ciCommand =
    record?.claims?.ci_command ??
    evidencePackageStatus.ciCommand ??
    evidencePackageStatus.customerReport?.ci_gate.ci_command;
  const enterpriseAssetCommand = enterprisePilotAssetCommand(evidencePackageStatus, manifest);
  const manifestReviewCommand = reviewCommand
    ? `AGENT_CAPSULE_MANIFEST=.agent-capsule/manifests/capsule-manifest.json bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ${reviewCommand}`
    : undefined;
  const manifestCommand = [enterpriseAssetCommand, manifestReviewCommand].filter(Boolean).join("\n");
  const externalAssuranceCommand = reviewCommand
    ? `AGENT_CAPSULE_EXTERNAL_ASSURANCE=.agent-capsule/external-assurance.json bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ${reviewCommand}`
    : undefined;
  const buyerPacketCommand = trustRecordPath
    ? `bash scripts/create-enterprise-buyer-packet.sh --trust-record ${trustRecordPath} --require-enterprise-ready`
    : undefined;
  const buyerVerifyCommand = 'python3 scripts/verify-enterprise-buyer-packet.py "$ENTERPRISE_BUYER_PACKET_ZIP" --require-public-signature';
  const externalAssuranceAttached = Boolean(
    record?.trace_claim?.external_trace_certified ||
    record?.gateway_claim?.external_cmcp_certified ||
    record?.gateway_claim?.cmcp_gateway_attested ||
    record?.assurance?.tee_attestation_included
  );

  const rows: EnterpriseRemediationRow[] = [
    {
      label: "Attach signed manifest",
      status: signedManifestReady ? "done" : manifestConfigured ? "fix" : "missing",
      detail: signedManifestReady
        ? "Manifest hash, policy hash, runtime, container digest, declared destinations, and signature are attached."
        : manifestConfigured
          ? "Manifest was configured but is not yet valid and signed. Fix the manifest, then rerun the manifest-bound review."
          : "Create release assets, then rerun the review with AGENT_CAPSULE_MANIFEST set. Expected output: .agent-capsule/manifests/capsule-manifest.json.",
      tone: signedManifestReady ? "green" : "amber",
      command: signedManifestReady ? undefined : manifestCommand || manifestReviewCommand,
      commandMode: "copyable",
      copyLabel: "Copy manifest-bound review command"
    },
    {
      label: "Commit policy and run CI",
      status: releaseCiReady ? "done" : ciCommand ? "run" : "waiting",
      detail: releaseCiReady
        ? "Committed policy and CI evidence are attached to this package."
        : ciCommand
          ? "Apply the generated policy patch, commit the policy change, then run this CI check before release sign-off."
          : "Generate and verify the evidence package so the policy patch and CI command are available.",
      tone: releaseCiReady ? "green" : ciCommand ? "blue" : "amber",
      command: ciCommand,
      commandMode: "copyable",
      copyLabel: "Copy release CI command"
    },
    {
      label: "Build buyer packet",
      status: enterpriseReady ? "ready" : trustRecordReady ? "blocked" : "waiting",
      detail: enterpriseReady
        ? "Create the recipient-verifiable enterprise buyer zip. Use the strict enterprise send wrapper outside this console for future handoffs."
        : trustRecordReady
          ? "Preview only: this command will fail with --require-enterprise-ready until signed manifest and CI evidence pass."
          : "Complete evidence and sign the trust record before assembling the enterprise buyer packet.",
      tone: enterpriseReady ? "green" : trustRecordReady ? "amber" : "amber",
      command: buyerPacketCommand,
      commandMode: enterpriseReady ? "copyable" : "preview",
      copyLabel: "Copy buyer packet command"
    },
    {
      label: "Verify buyer packet",
      status: enterpriseReady ? "verify" : "waiting",
      detail: enterpriseReady
        ? "Recipient verifies the generated enterprise buyer zip with public-signature enforcement; share the zip and its .sha256 sidecar only."
        : "After the strict buyer packet is created, the recipient verifies it with public-signature enforcement before accepting the evidence.",
      tone: enterpriseReady ? "blue" : "amber",
      command: buyerVerifyCommand,
      commandMode: enterpriseReady ? "copyable" : "preview",
      copyLabel: "Copy buyer packet verification command"
    },
    {
      label: "No external certification claims",
      status: externalAssuranceAttached ? "evidence bound" : "guardrail",
      detail: externalAssuranceAttached
        ? "External assurance evidence is hash-bound; claim only the attached sections."
        : "Do not claim third-party AgentTrust acceptance, TRACE certification, cMCP certification, SLSA/SBOM/AIBOM/CBOM certification, transparency anchoring, or hardware attestation unless independent evidence is attached.",
      tone: externalAssuranceAttached ? "green" : "neutral",
      command: externalAssuranceAttached ? undefined : externalAssuranceCommand,
      commandMode: "copyable",
      copyLabel: "Copy external assurance review command"
    }
  ];

  if (enterpriseReady) {
    return {
      heading: "Enterprise evidence ready for buyer verification",
      summary: "The manifest-bound build evidence, committed policy evidence, signed trust record, customer-safe report, and customer return zip are ready to package and verify.",
      tone: "green",
      status: "buyer-verifiable",
      rows
    };
  }

  if (!signedManifestReady && trustRecordReady) {
    return {
      heading: "Attach build evidence before enterprise release",
      summary: "Customer review evidence is ready, but enterprise release still needs signed manifest/build provenance before the buyer packet can pass the strict gate.",
      tone: "amber",
      status: "action needed",
      rows
    };
  }

  return {
    heading: "Finish evidence before enterprise release",
    summary: "Complete the evidence artifacts first, then use this checklist to produce manifest-bound buyer evidence without over-claiming external certifications.",
    tone: "amber",
    status: "incomplete",
    rows
  };
}

function enterprisePilotAssetCommand(
  evidencePackageStatus: EvidencePackageStatus,
  manifest: ManifestInspection
): string | undefined {
  const record = evidencePackageStatus.trustRecord?.trust_record;
  const customerReport = evidencePackageStatus.customerReport;
  const reportDestination = customerReport?.destinations?.[0];
  const manifestDestination = manifest.network_destinations[0];
  const destinationId = reportDestination?.id ?? manifestDestination?.id;
  const destinationDomain = reportDestination?.domain ?? manifestDestination?.domain;
  const destinationRisk = reportDestination?.egress_risk ?? manifestDestination?.risk ?? "high";
  if (!destinationId || !destinationDomain) {
    return undefined;
  }

  const destinationType = manifestDestination?.type ?? "external_tool";
  const destinationArg = `${destinationId}:${destinationType}:${destinationDomain}:${destinationRisk}`;
  const agentName =
    record?.subject.agent_name ??
    customerReport?.run.agent_name ??
    manifest.agent_name ??
    "agent";
  const observedClasses =
    reportDestination?.observed_data_classes ??
    record?.claims.observed_data_classes ??
    [];
  const policyAction = customerReport?.policy_response.action;
  const dataFlag = policyAction === "require_approval"
    ? "--require-approval-data"
    : policyAction === "allow" || policyAction === "allow_fields"
      ? "--allowed-data"
      : "--redact-data";
  const dataArg = observedClasses.length ? `${destinationId}=${observedClasses.join(",")}` : undefined;
  const args = [
    "python3 scripts/create-enterprise-pilot-assets.py",
    `--agent-name ${shellDoubleQuote(agentName)}`,
    '--source-dir "$COMPANY_AGENT_CHECKOUT"',
    '--container-digest "$AGENT_CAPSULE_CONTAINER_DIGEST"',
    `--destination ${shellDoubleQuote(destinationArg)}`,
    dataArg ? `${dataFlag} ${shellDoubleQuote(dataArg)}` : undefined,
    '--model-provider "$AGENT_CAPSULE_MODEL_PROVIDER"',
    '--model "$AGENT_CAPSULE_MODEL"'
  ].filter(Boolean);

  return `cd "$AGENT_CAPSULE_CHECKOUT" && ${args.join(" ")}`;
}

function enterpriseStandardsPostureRows(
  evidencePackageStatus: EvidencePackageStatus,
  customerProofAllowed: boolean,
  manifest: ManifestInspection
): StandardsPostureRow[] {
  const record = evidencePackageStatus.trustRecord?.trust_record;
  const traceClaim = record?.trace_claim;
  const gatewayClaim = record?.gateway_claim;
  const agentManifest = record?.agent_manifest;
  const claims = record?.claims;
  const assurance = record?.assurance;
  const manifestConfigured = Boolean(agentManifest?.configured || manifestProofConfigured(manifest));
  const signedManifest = Boolean(
    agentManifest?.validation_status === "valid" &&
    agentManifest?.signature_present &&
    agentManifest?.manifest_hash
  );
  const traceClaimSigned = Boolean(traceClaim?.jwt_sha256 || evidencePackageStatus.traceClaimSha256 || claims?.trace_claim_sha256);
  const gatewayClaimSigned = Boolean(gatewayClaim?.jwt_sha256 || evidencePackageStatus.gatewayClaimSha256 || claims?.gateway_claim_sha256);
  const externalTraceCertified = traceClaim?.external_trace_certified === true;
  const externalCmcpCertified = gatewayClaim?.external_cmcp_certified === true || gatewayClaim?.cmcp_gateway_attested === true;
  const plaintextExcluded = Boolean(
    assurance?.raw_payloads_excluded ||
    (claims?.safe_metadata_only && claims?.plaintext_payloads_included === false)
  );
  const teeAttached = assurance?.tee_attestation_included === true;

  return [
    {
      label: "Real-agent execution",
      value: claims?.real_agent_execution ? "verified" : "pending",
      detail: claims?.real_agent_execution
        ? "Trust record subject is a real local customer-agent run, not a developer validation run."
        : "Complete evidence from the connected real-agent run to bind the subject.",
      tone: claims?.real_agent_execution ? "green" : "amber"
    },
    {
      label: "Agent Manifest / build evidence",
      value: signedManifest ? "bound" : manifestConfigured ? "review" : "missing",
      detail: signedManifest
        ? "Signed manifest hash, policy hash, runtime, and build identifiers are attached."
        : manifestConfigured
          ? "Manifest was configured but still needs valid signature/build evidence before enterprise release sign-off."
          : "Customer review can proceed; enterprise buyers still need signed manifest and build provenance.",
      tone: signedManifest ? "green" : "amber"
    },
    {
      label: "TRACE-style evidence",
      value: externalTraceCertified ? "certified" : traceClaimSigned ? "claim signed" : "pending",
      detail: externalTraceCertified
        ? "External TRACE certification evidence is hash-bound to this trust record."
        : traceClaimSigned
          ? "Signed TRACE-style JWT is generated, but external TRACE certification is not claimed."
          : "Complete evidence to generate the TRACE-style verifier claim.",
      tone: externalTraceCertified ? "green" : traceClaimSigned ? "blue" : "amber"
    },
    {
      label: "cMCP / gateway posture",
      value: externalCmcpCertified ? "attested" : gatewayClaimSigned ? "software-local" : "pending",
      detail: externalCmcpCertified
        ? "External cMCP/gateway attestation is hash-bound to this trust record."
        : gatewayClaimSigned
          ? "Signed gateway claim covers local SDK/CLI policy hooks; external cMCP certification is not claimed."
          : "Complete evidence to generate the gateway verifier claim.",
      tone: externalCmcpCertified ? "green" : gatewayClaimSigned ? "blue" : "amber"
    },
    {
      label: "Plaintext and reviewer access",
      value: plaintextExcluded && customerProofAllowed ? "controlled" : "review",
      detail: plaintextExcluded && customerProofAllowed
        ? "Plaintext payloads are excluded and evidence actions require a verified private review session."
        : "Reopen the private review link and complete evidence before sending client evidence.",
      tone: plaintextExcluded && customerProofAllowed ? "green" : "amber"
    },
    {
      label: "Hardware / hosted attestation",
      value: teeAttached ? "attached" : "not claimed",
      detail: teeAttached
        ? "Hardware or hosted runtime attestation evidence is attached to this record."
        : "No hardware-backed TEE, hosted confidential-compute, or third-party acceptance claim is made by this local evidence package.",
      tone: teeAttached ? "green" : "neutral"
    }
  ];
}

function evidenceCoverageFromSuite(scenarioSuiteStatus: ScenarioSuiteStatus): EvidenceCoverage {
  const scenarioSuiteReviewed = Boolean(
    scenarioSuiteStatus.results?.length && scenarioSuiteStatus.state === "ready"
  );
  return {
    scope: scenarioSuiteReviewed ? "scenario_suite" : "single_run",
    scenario_suite_reviewed: scenarioSuiteReviewed,
    suite_id: scenarioSuiteReviewed ? scenarioSuiteStatus.suiteId ?? null : null,
    scenario_count: scenarioSuiteReviewed ? scenarioSuiteStatus.scenarioCount ?? scenarioSuiteStatus.results?.length ?? 0 : 0,
    total_findings: scenarioSuiteReviewed ? scenarioSuiteStatus.totalFindings ?? 0 : 0,
    safe_payloads_only: scenarioSuiteReviewed ? Boolean(scenarioSuiteStatus.safePayloadsOnly) : true
  };
}

type ArtifactSummaryRowProps = {
  label: string;
  value: string;
  detail: string;
  checksum: string;
  status: string;
  tone: BadgeTone;
  copyValue?: string;
  copyLabel?: string;
};

type ArtifactDetailRow = {
  label: string;
  value: string;
  copyable?: boolean;
};

type FeedbackArtifactRow = {
  artifactLabel: string;
  pathField: string;
  hashField: string;
  path?: string;
  sha256?: string;
};

function CopyValueButton({ value, label, disabled = false }: { value: string; label: string; disabled?: boolean }) {
  const [copied, setCopied] = React.useState(false);
  const handleCopy = React.useCallback(async () => {
    if (disabled) {
      return;
    }
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  }, [disabled, value]);
  return (
    <button
      type="button"
      className="copy-value-button"
      onClick={handleCopy}
      disabled={disabled}
      aria-label={copied ? `${label} copied` : label}
      title={copied ? "Copied" : label}
    >
      {copied ? <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
      <span className="sr-only" role="status" aria-live="polite">{copied ? `${label} copied` : label}</span>
    </button>
  );
}

function ReportFact({ label, value, copyable = false }: { label: string; value: string; copyable?: boolean }) {
  return (
    <>
      <span>{label}</span>
      <div className="report-fact-value">
        <strong>{value}</strong>
        {copyable && value !== "Pending" ? <CopyValueButton value={value} label={`Copy ${label}`} /> : null}
      </div>
    </>
  );
}

function ArtifactSummaryRow({ label, value, detail, checksum, status, tone, copyValue, copyLabel }: ArtifactSummaryRowProps) {
  return (
    <div className="artifact-summary-row">
      <div className="artifact-summary-label">{label}</div>
      <div className="artifact-summary-value">
        <strong>{value}</strong>
        <span>{detail}</span>
        <small>{checksum}</small>
        {copyValue ? <CopyValueButton value={copyValue} label={copyLabel ?? `Copy ${label}`} /> : null}
      </div>
      <div className="artifact-summary-status">
        <Badge tone={tone}>{status}</Badge>
      </div>
    </div>
  );
}

function ProofCard({
  icon: Icon,
  title,
  body,
  status,
  tone = "green",
  actionLabel,
  onAction
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  body: string;
  status: string;
  tone?: BadgeTone;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="proof-card">
      <div className="card-icon"><Icon className="h-5 w-5" aria-hidden="true" /></div>
      <h3>{title}</h3>
      <p>{body}</p>
      <Badge tone={tone}>{status}</Badge>
      {actionLabel && onAction ? (
        <Button className="mt-4 w-full" onClick={onAction}>
          {actionLabel}
        </Button>
      ) : null}
    </div>
  );
}

function StatusBadge({ status }: { status: AgentStatus }) {
  if (status === "Ready") {
    return <Badge tone="green">Ready</Badge>;
  }
  if (status === "Blocked") {
    return <Badge tone="red">Blocked</Badge>;
  }
  return <Badge tone="amber">Needs review</Badge>;
}

function snapshotWithLiveResult(snapshot: ConsoleSnapshot, result: LiveAgentRunResult): ConsoleSnapshot {
  const liveRun: RunSummary = {
    run_id: result.run.run_id,
    trace_id: result.run.trace_id,
    agent_name: result.run.agent.name ?? "agent",
    status: result.safe_trace.diagnostic_summary.status,
    span_count: result.run.span_count ?? result.safe_trace.spans.length,
    created_at: result.run.created_at ?? result.safe_trace.created_at,
    agent_under_test: result.agent_under_test,
    execution_capabilities: {
      browser_run_scenarios: true,
      scenario_suite: true,
      source: "bundled_claims_triage"
    }
  };
  return {
    ...snapshot,
    runs: [
      liveRun,
      ...snapshot.runs.filter((run) => run.run_id !== liveRun.run_id)
    ],
    safeTrace: result.safe_trace,
    privacyMap: result.privacy_map,
    source: "local-api"
  };
}

function policyResponsePayload(policyDecision: PolicyDecisionOption, privacyMap: PrivacyMap): Record<string, unknown> {
  return {
    action: policyDecision.id,
    title: policyDecision.title,
    outcome: policyDecision.outcome,
    ci_status: policyDecision.ciStatus,
    patch_preview: policyPatchPreviewLines(policyDecision, privacyMap)
  };
}

function policyPatchPreviewLines(policyDecision: PolicyDecisionOption, privacyMap: PrivacyMap): string[] {
  if (!privacyMap.destinations.length) {
    return policyDecision.patchLines;
  }

  return privacyMap.destinations.flatMap((destination, index) => {
    const observed = normalizedDataClasses(destination.observed_data_classes);
    const destinationId = destination.id || `destination_${index + 1}`;
    const lines = [
      `${destinationId}:`,
      `  domain: ${destination.domain ?? "unknown"}`,
      `  risk: ${destination.destination_risk || destination.egress_risk || "unknown"}`
    ];

    if (policyDecision.id === "block") {
      lines.push("  action: block");
    } else if (policyDecision.id === "redact") {
      lines.push("  allowed_data: []");
      lines.push(`  redact: ${inlineList(observed)}`);
    } else if (policyDecision.id === "require_approval") {
      lines.push("  allowed_data: []");
      lines.push(`  require_approval: ${inlineList(observed)}`);
    } else {
      lines.push(`  allowed_data: ${inlineList(observed)}`);
      lines.push("  redact: []");
    }

    return index === privacyMap.destinations.length - 1 ? lines : [...lines, ""];
  });
}

function normalizedDataClasses(values: string[]) {
  const unique = Array.from(new Set(values.filter(Boolean))).sort();
  return unique.length ? unique : ["observed_data_classes"];
}

function inlineList(values: string[]) {
  return `[${values.join(", ")}]`;
}

function manifestProofConfigured(manifest: ManifestInspection) {
  return Boolean(
    manifest.configured ||
    manifest.manifest_version > 0 ||
    manifest.signature.present ||
    manifest.manifest_hash !== "unavailable" ||
    manifest.policy_hash !== "unavailable" ||
    manifest.container_digest !== "unavailable"
  );
}

function agentRecordsFromSnapshot(snapshot: ConsoleSnapshot): AgentRecord[] {
  if (snapshot.source !== "local-api" || !snapshot.runs.length) {
    return [];
  }

  const seen = new Set<string>();
  const records: AgentRecord[] = [];
  for (const run of snapshot.runs) {
    const agentId = run.agent_name || run.run_id;
    if (!agentId || seen.has(agentId)) {
      continue;
    }
    seen.add(agentId);
    const agentUnderTest = run.agent_under_test;
    const capabilities = run.execution_capabilities;
    const isBundledTrace = isBundledSourceCheckoutRun(run);
    if (isBundledTrace && !sourceCheckoutExamplesEnabled) {
      continue;
    }
    const isBundledExample = Boolean(isBundledTrace && sourceCheckoutExamplesEnabled);
    const realAgentSource = agentUnderTest?.source_file && agentUnderTest.source_file !== "unknown"
      ? agentUnderTest.source_file
      : "Recorded by your local command";
    const realAgentEntrypoint = agentUnderTest?.entrypoint && agentUnderTest.entrypoint !== "unknown"
      ? agentUnderTest.entrypoint
      : "capsule run";
    const realAgentInstrumentation = agentUnderTest?.instrumentation?.length
      ? agentUnderTest.instrumentation
      : ["Agent Capsule SDK trace metadata"];
    records.push({
      ...(isBundledExample ? bundledAgentTemplate : defaultAgentTemplate),
      id: agentId,
      name: humanizeAgentName(agentId),
      sourceFile: isBundledExample ? primarySourceFile : realAgentSource,
      entrypoint: isBundledExample ? primaryEntrypoint : realAgentEntrypoint,
      instrumentation: isBundledExample ? primaryInstrumentation : realAgentInstrumentation,
      canRunScenarioSuite: Boolean(isBundledExample && capabilities?.scenario_suite),
      isBundledExample
    });
  }
  return records;
}

function hydrateAgentFromSnapshot(agent: AgentRecord, snapshot: ConsoleSnapshot): AgentRecord {
  if (snapshot.source !== "local-api" || !snapshot.runs.length) {
    return agent;
  }

  const run = findRunForAgent(snapshot.runs, agent.id) ?? snapshot.runs[0];
  const agentUnderTest = run.agent_under_test;
  const isBundledTrace = isBundledSourceCheckoutRun(run);
  const isBundledExample = Boolean(sourceCheckoutExamplesEnabled && (agent.isBundledExample || isBundledTrace));
  const destinations = snapshot.privacyMap.destinations;
  const firstDestination = destinations[0];
  const observedDataClasses = Array.from(new Set(
    destinations.flatMap((destination) => destination.observed_data_classes)
  )).filter(Boolean);
  const findingCount = snapshot.privacyMap.findings.length;
  const agentName = humanizeAgentName(run.agent_name || agent.name);

  return {
    ...agent,
    name: agentName,
    work: `Latest ${agentName} run loaded from the local trace store.`,
    owner: "Local trace store",
    language: snapshot.manifest.language !== "unknown"
      ? humanizeAgentName(snapshot.manifest.language)
      : agent.language,
    status: findingCount > 0 ? "Needs review" : run.status === "ok" ? "Ready" : agent.status,
    risk: riskFromDestinations(destinations, findingCount, agent.risk),
    runsToday: snapshot.runs.length,
    findings: findingCount,
    policyAction: findingCount > 0
      ? policyActionFromEvidence(observedDataClasses, firstDestination)
      : "No open findings in the loaded privacy map.",
    destination: firstDestination?.domain ?? firstDestination?.id ?? agent.destination,
    dataClasses: observedDataClasses.length ? observedDataClasses : agent.dataClasses,
    sourceFile: isBundledExample
      ? primarySourceFile
      : agentUnderTest?.source_file && agentUnderTest.source_file !== "unknown"
        ? agentUnderTest.source_file
        : agent.sourceFile,
    entrypoint: isBundledExample
      ? primaryEntrypoint
      : agentUnderTest?.entrypoint && agentUnderTest.entrypoint !== "unknown"
        ? agentUnderTest.entrypoint
        : agent.entrypoint,
    instrumentation: isBundledExample
      ? primaryInstrumentation
      : agentUnderTest?.instrumentation?.length
        ? agentUnderTest.instrumentation
        : agent.instrumentation,
    canRunScenarioSuite: Boolean(sourceCheckoutExamplesEnabled && (agent.canRunScenarioSuite || (isBundledTrace && run.execution_capabilities?.scenario_suite))),
    isBundledExample
  };
}

function isBundledSourceCheckoutRun(run: RunSummary): boolean {
  const capabilities = run.execution_capabilities;
  const agentUnderTest = run.agent_under_test;
  return Boolean(
    capabilities?.source === "bundled_claims_triage" &&
    capabilities?.browser_run_scenarios &&
    capabilities?.scenario_suite &&
    agentUnderTest?.execution_mode === "source_checkout_example" &&
    agentUnderTest?.source_file?.replace(/\\/g, "/").endsWith(primarySourceFile)
  );
}

function snapshotSafeMetadataAvailable(safeTrace: SafeTrace) {
  return Boolean(
    safeTrace.source_trace_id &&
    safeTrace.source_trace_id !== "not-connected" &&
    (safeTrace.spans.length || safeTrace.content_hashes.length || safeTrace.workflow_graph.nodes.length)
  );
}

function workspaceContext(
  snapshot: ConsoleSnapshot,
  selectedAgent: AgentRecord,
  accessContext: AccessContext
): WorkspaceContext {
  if (snapshot.source !== "local-api" || !snapshot.runs.length) {
    return defaultWorkspace;
  }

  const companyName = reviewCompanyName(accessContext.company);
  const owner = companyName ?? "Signed review session";
  const agentName = selectedAgent.name || humanizeAgentName(snapshot.runs[0]?.agent_name || "agent");
  const runCount = snapshot.runs.length;
  const destinationCount = snapshot.privacyMap.destinations.length;
  const findingCount = snapshot.privacyMap.findings.length;
  const reviewer = accessContext.subject && accessContext.subject !== "local-evaluator"
    ? accessContext.subject
    : companyName
      ? `${companyName} reviewer`
      : "Review link user";

  return {
    name: `${owner}: ${agentName}`,
    description: [
      `Safe evidence is loaded for ${agentName} from ${formatCount(runCount, "local run")}.`,
      `Review ${formatCount(destinationCount, "destination")}, ${formatCount(findingCount, "policy finding")}, policy controls, and customer-safe evidence without exposing payload text.`
    ].join(" "),
    environment: "Signed local review",
    reviewer
  };
}

function accessContextFromSession(snapshot: ConsoleSnapshot, fallback: AccessContext): AccessContext {
  const session = snapshot.session;
  if (!session.authenticated) {
    return fallback;
  }
  if (!session.jwt_verified) {
    return {
      role: "diagnostic",
      signed: false
    };
  }
  return {
    company: session.company ?? fallback.company,
    subject: session.subject ?? fallback.subject,
    role: session.role ?? fallback.role,
    expiresAt: session.expires_at ?? fallback.expiresAt,
    signed: true
  };
}

function accessContextFromToken(token: string): AccessContext {
  if (!isJwtLike(token) || typeof window === "undefined") {
    return {};
  }

  try {
    const payloadSegment = token.split(".")[1];
    const padded = payloadSegment.replace(/-/g, "+").replace(/_/g, "/").padEnd(
      Math.ceil(payloadSegment.length / 4) * 4,
      "="
    );
    const payload = JSON.parse(window.atob(padded)) as Record<string, unknown>;
    const expiresAt = typeof payload.exp === "number"
      ? new Date(payload.exp * 1000).toISOString()
      : undefined;
    return {
      company: typeof payload.company === "string" ? payload.company : undefined,
      subject: typeof payload.sub === "string" ? payload.sub : undefined,
      role: typeof payload.role === "string" ? payload.role : undefined,
      expiresAt,
      signed: true
    };
  } catch {
    return {};
  }
}

function isJwtLike(token: string) {
  return token.split(".").length === 3;
}

function reviewCompanyName(value: string | undefined) {
  const normalized = value?.trim();
  if (!normalized) {
    return null;
  }
  const generic = new Set(["local evaluation", "founder evaluation", "local review", "local reviewer", "local workspace"]);
  return generic.has(normalized.toLowerCase()) ? null : normalized;
}

function policyActionFromEvidence(
  dataClasses: string[],
  destination: PrivacyMap["destinations"][number] | undefined
) {
  const classSet = new Set(dataClasses);
  if (classSet.has("email") || classSet.has("account_notes")) {
    return "Redact email and account notes before CRM egress.";
  }
  if (destination?.egress_risk?.toLowerCase().includes("high")) {
    return "Require human approval for high-risk destination egress.";
  }
  return "Review observed destinations and data classes before sharing customer evidence.";
}

function humanizeAgentName(value: string) {
  return value
    .replace(/[_-]+/g, " ")
    .split(" ")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function riskFromDestinations(
  destinations: PrivacyMap["destinations"],
  findingCount: number,
  fallback: AgentRisk
): AgentRisk {
  const joinedRisk = destinations
    .map((destination) => `${destination.egress_risk} ${destination.destination_risk}`)
    .join(" ")
    .toLowerCase();
  if (joinedRisk.includes("critical")) {
    return "Critical";
  }
  if (joinedRisk.includes("high") || findingCount > 0) {
    return "High";
  }
  if (joinedRisk.includes("medium")) {
    return "Medium";
  }
  if (joinedRisk.includes("low")) {
    return "Low";
  }
  return fallback;
}

function resolveRun(agent: AgentRecord, runs: RunSummary[], liveRunStatus: LiveRunStatus): RunSummary {
  if (liveRunStatus.agentId === agent.id && liveRunStatus.runId && liveRunStatus.traceId) {
    return {
      run_id: liveRunStatus.runId,
      trace_id: liveRunStatus.traceId,
      agent_name: agent.id,
      status: liveRunStatus.state === "error" ? "error" : agent.status === "Ready" ? "ok" : "needs_review",
      span_count: liveRunStatus.spanCount ?? 4,
      created_at: new Date().toISOString()
    };
  }
  const matchedRun = findRunForAgent(runs, agent.id);
  if (matchedRun) {
    return matchedRun;
  }
  return {
    run_id: "not-connected",
    trace_id: "not-connected",
    agent_name: agent.id,
    status: "not_connected",
    span_count: 0,
    created_at: new Date().toISOString()
  };
}

function findRunForAgent(runs: RunSummary[], agentId: string): RunSummary | undefined {
  return runs.find((run) => (run.agent_name || run.run_id) === agentId);
}

function defaultPolicyDecisionId(agent: AgentRecord): PolicyDecisionId {
  const action = agent.policyAction.toLowerCase();
  if (agent.status === "Blocked" || action.includes("block")) {
    return "block";
  }
  if (action.includes("approval") || action.includes("approve")) {
    return "require_approval";
  }
  if (action.includes("selected") || action.includes("allow selected")) {
    return "allow_fields";
  }
  if (action.includes("redact")) {
    return "redact";
  }
  return "allow";
}

function recommendedPolicyResponse(agent: AgentRecord, privacyMap: PrivacyMap): RecommendedPolicyResponse {
  const action = agent.policyAction.toLowerCase();
  const observedClasses = new Set(
    [
      ...agent.dataClasses,
      ...privacyMap.destinations.flatMap((destination) => destination.observed_data_classes),
      ...privacyMap.findings.flatMap((finding) => finding.data_classes)
    ].map((dataClass) => dataClass.toLowerCase())
  );
  const hasSensitiveClass = [
    "account_notes",
    "api_key",
    "email",
    "medical_context",
    "payment_card",
    "phone",
    "prompt_content",
    "secret",
    "ssn"
  ].some((dataClass) => observedClasses.has(dataClass));
  const hasHighRiskDestination =
    agent.risk.toLowerCase() === "high" ||
    agent.risk.toLowerCase() === "critical" ||
    privacyMap.destinations.some((destination) => {
      const destinationRisk = `${destination.destination_risk} ${destination.egress_risk}`.toLowerCase();
      return destinationRisk.includes("high") || destinationRisk.includes("critical");
    });
  const hasOpenFindings = agent.findings > 0 || privacyMap.findings.length > 0;

  if (agent.status === "Blocked" || action.includes("block")) {
    return {
      id: "block",
      reason: "The connected run is already blocked or marked for blocking, so keep the destination closed until the control is reviewed."
    };
  }
  if (action.includes("approval") || action.includes("approve")) {
    return {
      id: "require_approval",
      reason: "The observed run points to a human approval control; record that gate before any reviewed data leaves the agent."
    };
  }
  if (action.includes("redact") || hasSensitiveClass) {
    return {
      id: "redact",
      reason: "Observed sensitive classes in this run should be redacted or hashed before destination egress and client evidence sharing."
    };
  }
  if (hasHighRiskDestination) {
    return {
      id: "require_approval",
      reason: "This destination is high risk, so require reviewer approval before the observed data classes leave the agent."
    };
  }
  if (hasOpenFindings) {
    return {
      id: "allow_fields",
      reason: "Open findings remain; allow only the reviewed classes from this run instead of broadly approving the destination."
    };
  }
  return {
    id: "allow_fields",
    reason: "Scope sharing to the classes observed in this review so the policy stays tighter than a broad destination allow."
  };
}

function customerReportStatusLabel(report: CustomerVerificationReport) {
  if (report.customer_summary.status === "ready") {
    return `${report.verification.status} for ${report.customer_summary.audience}`;
  }
  return `${report.customer_summary.status}: ${report.verification.status}`;
}

function evidencePackageStatusFromRestoredEvidence(restored: EvidenceRestoreSummary): EvidencePackageStatus {
  const packageResult = restored.evidence_package;
  const verification = restored.verification;
  const report = restored.customer_report ?? null;
  const trustRecord = restored.trust_record ?? null;
  const customerReturn = restored.customer_return ?? null;
  const trustRecordEligible = Boolean(trustRecord) || canCreateTrustRecord(report?.agent_under_test ?? packageResult.agent_under_test);
  const verificationStatus = verification?.verification_status ?? packageResult.artifact?.verification_status;
  const restoredMessage = customerReturn?.zip?.relative_path
    ? "Restored the verified customer-safe evidence zip for this private review session."
    : trustRecord
      ? "Restored the saved evidence package, customer report, and signed trust record for this review session."
      : report
        ? "Restored the saved evidence package and customer report for this review session."
        : "Restored the saved evidence package for this review session.";

  return {
    state: verificationStatus === "mismatch" ? "error" : "ready",
    message: restoredMessage,
    packageId: packageResult.package_id,
    filename: packageResult.download_filename,
    relativePath: verification?.artifact?.relative_path ?? packageResult.artifact?.relative_path,
    sha256: verification?.sha256 ?? packageResult.artifact?.sha256,
    sidecarPath: verification?.artifact?.sidecar_relative_path ?? packageResult.artifact?.sidecar_relative_path,
    verificationStatus,
    ciStatus: report?.ci_gate.summary ?? packageResult.ci_gate.summary,
    ciCommand: report?.ci_gate.ci_command ?? report?.policy_patch?.ci_command ?? packageResult.ci_gate.ci_command ?? packageResult.policy_patch?.ci_command,
    policyPatchPath: report?.policy_patch?.artifact?.relative_path ?? packageResult.policy_patch?.artifact?.relative_path ?? report?.ci_gate.policy_patch_path ?? packageResult.ci_gate.policy_patch_path,
    policyPatchSha256: report?.policy_patch?.artifact?.sha256 ?? packageResult.policy_patch?.artifact?.sha256 ?? report?.ci_gate.policy_patch_sha256 ?? packageResult.ci_gate.policy_patch_sha256,
    policyPatchVerificationStatus: report?.policy_patch?.artifact?.verification_status ?? packageResult.policy_patch?.artifact?.verification_status,
    policyPatchVerified: report?.ci_gate.policy_patch_verified ?? packageResult.ci_gate.policy_patch_verified,
    policyPatchAction: report?.policy_patch?.selected_action ?? packageResult.policy_patch?.selected_action,
    policyPatchDestinationCount: report?.policy_patch?.destination_count ?? packageResult.policy_patch?.destination_count,
    customerReportStatus: report ? customerReportStatusLabel(report) : undefined,
    customerReportHeadline: report?.customer_summary.headline,
    customerReportDestinations: report?.privacy_summary.destination_count,
    customerReportFindings: report?.privacy_summary.finding_count,
    customerReportControls: report?.controls.length,
    customerReportPath: report?.artifact?.relative_path,
    customerReportSha256: report?.artifact?.sha256,
    customerReportSidecarPath: report?.artifact?.sidecar_relative_path,
    customerReportVerificationStatus: report?.artifact?.verification_status,
    customerReport: report ?? undefined,
    ...trustRecordStatusFields(trustRecord, trustRecordEligible),
    customerReturnPackagePath: customerReturn?.zip?.relative_path,
    customerReturnPackageSha256: customerReturn?.zip?.sha256,
    customerReturnPackageSidecarPath: customerReturn?.zip?.sidecar_relative_path,
    customerReturnPackageStatus: customerReturn?.zip?.verification_status,
    customerReturnPackage: customerReturn ?? undefined,
    source: "local-api"
  };
}

function canCreateTrustRecord(agent?: { execution_mode?: string; evaluation_path?: string }) {
  return agent?.execution_mode === "real_agent" && agent?.evaluation_path === "customer_real_agent";
}

function isCustomerRealAgentRun(run?: RunSummary) {
  return canCreateTrustRecord(run?.agent_under_test);
}

function formatReturnArtifactKind(kind: string) {
  return kind
    .split("_")
    .filter(Boolean)
    .map((word) => word.toUpperCase() === "JWT" ? "JWT" : word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

function trustRecordStatusLabel(record: EnterpriseTrustRecordResult) {
  if (record.verification.verification_status === "verified" && record.verification.signature_verified) {
    return "signed and verified";
  }
  return record.verification.verification_status || "review required";
}

function trustRecordStatusFields(
  record: EnterpriseTrustRecordResult | null,
  eligible: boolean
): Partial<EvidencePackageStatus> {
  if (!eligible) {
    return {
      trustRecordStatus: "requires real local agent",
      trustRecordVerificationStatus: "not eligible",
      trustRecordSignatureVerified: false
    };
  }
  if (!record) {
    return {
      trustRecordStatus: "pending",
      trustRecordVerificationStatus: "pending",
      trustRecordSignatureVerified: false
    };
  }
  return {
    trustRecordStatus: trustRecordStatusLabel(record),
    trustRecordPath: record.artifact.relative_path,
    trustRecordSha256: record.artifact.sha256,
    trustRecordSidecarPath: record.artifact.sidecar_relative_path,
    trustRecordVerificationStatus: record.verification.verification_status,
    trustRecordSignatureVerified: record.verification.signature_verified,
    traceClaimPath: record.trust_record.trace_claim?.jwt_relative_path,
    traceClaimSha256: record.trust_record.trace_claim?.jwt_sha256,
    traceClaimSidecarPath: record.trust_record.trace_claim?.sidecar_relative_path,
    traceClaimProfile: record.trust_record.trace_claim?.profile,
    gatewayClaimPath: record.trust_record.gateway_claim?.jwt_relative_path,
    gatewayClaimSha256: record.trust_record.gateway_claim?.jwt_sha256,
    gatewayClaimSidecarPath: record.trust_record.gateway_claim?.sidecar_relative_path,
    gatewayClaimProfile: record.trust_record.gateway_claim?.profile,
    gatewayClaimMode: record.trust_record.gateway_claim?.gateway_mode,
    trustRecord: record
  };
}

function signedUrlRequiredStatus(): BridgeStatus {
  return {
    state: "not_configured",
    title: "Private review link required",
    message: "Open the private local review link from your packet; the base console URL cannot verify evaluator access by itself.",
    detail: "Run the populated review command from the real agent app checkout, then open the private link it prints."
  };
}

function bridgeActionErrorMessage(error: unknown, fallback: string) {
  if (error instanceof LocalApiRequestError) {
    if (error.status === 401 || error.status === 403) {
      return "This private review link is expired or not valid for this local session. Rerun the populated review command with the same real agent command, then reopen the new link.";
    }
    if (error.status === 404) {
      return "The local review service is reachable, but this endpoint was not found. Update the local API package and rerun `bash scripts/start-local-review.sh --` from this checkout.";
    }
    if (error.status === 0) {
      return "The local review service is offline or blocked by the browser. Rerun the populated review command with the same real agent command, then reopen the private local review link.";
    }
    return `The local review service returned ${error.status}. ${fallback}`;
  }
  return fallback;
}

function scrubSensitiveUrlParams(params: URLSearchParams) {
  if (!params.has("token") && !params.has("jwt") && !params.has("session")) {
    return;
  }

  const sanitized = new URLSearchParams(params);
  sanitized.delete("token");
  sanitized.delete("jwt");
  sanitized.delete("session");
  const nextSearch = sanitized.toString();
  const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`;
  window.history.replaceState(window.history.state, "", nextUrl);
}

function feedbackArtifactBlockFromRows(rows: FeedbackArtifactRow[]) {
  return rows
    .flatMap((row) => [
      `${row.pathField}: ${row.path ?? ""}`,
      `${row.hashField}: ${row.sha256 ?? ""}`
    ])
    .join("\n");
}
