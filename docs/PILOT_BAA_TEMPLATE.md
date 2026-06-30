# TracerYX Sidecar BAA Template

This is a counsel-review-required starting point for regulated pilots where TracerYX is deployed in the customer's VPC and may create, receive, maintain, or transmit PHI on behalf of a covered entity or business associate. It is not legal advice and must be reviewed by customer and company counsel before signature.

The template follows the required provision categories described by HHS for business associate contracts: permitted uses and disclosures, no unauthorized further disclosure, safeguards, reporting, individual rights support, HHS access to books and records, return or destruction of PHI, subcontractor flow-down, and termination for material breach.

Source baseline: HHS sample business associate agreement provisions, https://www.hhs.gov/hipaa/for-professionals/covered-entities/sample-business-associate-agreement-provisions/index.html

## Parties

- Covered Entity or upstream Business Associate: `[Customer legal name]`
- Business Associate: `[TracerYX legal name]`
- Agreement effective date: `[date]`
- Underlying services agreement: `[MSA / pilot order form reference]`

## Scope

TracerYX provides an in-VPC software sidecar and evidence runtime for AI-agent policy enforcement, telemetry conversion, and signed evidence-packet generation. For regulated pilots, customer prompts, tool payloads, telemetry, signing state, and reviewer exports are intended to remain inside the customer's controlled environment unless the customer separately authorizes export.

## Permitted Uses And Disclosures

Business Associate may use or disclose PHI only to provide the TracerYX sidecar services described in the underlying services agreement, to administer and secure those services, to create customer-directed evidence artifacts, or as required by law.

Business Associate may not use or further disclose PHI in a manner not permitted by this agreement, the underlying services agreement, or applicable law.

## Safeguards

Business Associate will use administrative, physical, and technical safeguards designed to prevent use or disclosure of PHI other than as permitted by this agreement. For ePHI, Business Associate will implement safeguards aligned to the HIPAA Security Rule.

TracerYX pilot controls include:

- In-VPC sidecar deployment path.
- Customer-controlled runtime storage for trace metadata and signing state.
- Signed, hash-chained, plaintext-excluding evidence packets.
- Org-scoped API keys for OTLP ingest.
- Public/offline verifier for packet integrity.
- Documented tamper-evident, not tamper-proof threat model.

## Reporting

Business Associate will report to Customer any use or disclosure of PHI not provided for by this agreement, including security incidents and breaches of unsecured PHI, without unreasonable delay after discovery and within any stricter timeline in the underlying services agreement.

## Subcontractors

Business Associate will ensure that any subcontractor that creates, receives, maintains, or transmits PHI on behalf of Business Associate agrees in writing to substantially the same restrictions and conditions that apply to Business Associate.

For the in-VPC sidecar path, no hosted TracerYX subprocessor is required for customer PHI unless Customer separately authorizes hosted operation or external telemetry forwarding.

## Individual Rights And Customer Assistance

To the extent Business Associate holds PHI needed for Customer to meet HIPAA obligations, Business Associate will make PHI available for access, amendment, accounting, restriction, or other Customer-directed obligations as required by the underlying services agreement and applicable law.

For the sidecar path, Customer is expected to hold primary custody of runtime data. Business Associate assistance will generally be limited to documented export, deletion, verification, and support procedures.

## HHS Access

Business Associate will make internal practices, books, and records relating to use and disclosure of PHI received from, or created or received on behalf of, Customer available to HHS as required for determining HIPAA compliance.

## Return Or Destruction

At termination or Customer request, Business Associate will return or destroy PHI received from, or created or received on behalf of, Customer if feasible. If return or destruction is infeasible, Business Associate will extend protections to the retained PHI and limit further uses and disclosures to those purposes that make return or destruction infeasible.

For sidecar deployments, Customer-controlled storage should be deleted or retained under Customer's own retention process. Hosted reviewer links and API keys should be revoked before deletion or export.

## Termination

Customer may terminate the underlying services agreement or this BAA if Business Associate materially breaches this agreement and does not cure within the agreed cure period, or sooner where applicable law requires termination.

## Pilot Addendum

- Pilot duration: `[90 days recommended]`
- Customer environment: `[AWS/GCP/Azure/account/VPC/cluster]`
- TracerYX deployment mode: `in-VPC sidecar`
- Hosted viewer permitted: `[yes/no]`
- Raw PHI egress to TracerYX-hosted systems permitted: `no unless separately authorized in writing`
- Evidence artifact export permitted: `[packet only / reviewer packet / buyer packet]`
- API-key owner: `[customer owner]`
- Signing-key custody: `[customer VPC sidecar instance / customer-managed future key]`
- Deletion SLA: `[customer/legal value]`
- Breach notice contact: `[security email]`
