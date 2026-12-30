/**
 * Shared domain types.
 *
 * These mirror the Rust types in `src-tauri/src/model.rs`. Any change here must
 * be made on both sides; see `docs/ARCHITECTURE.md` for the contract.
 */

/** Stable identifier for a managed agent tool, e.g. `claude-code`. */
export type ProviderId = string

/** How an account authenticates against its vendor. */
export type AuthKind = 'oauth' | 'api-key' | 'unknown'

/** Whether the local tool for a provider was detected on this machine. */
export type InstallState = 'installed' | 'not-installed' | 'unknown'

/** An account/tool operation an adapter actually implements. */
export type ProviderCapability =
  'add-account' | 'switch-account' | 'delete-account' | 'launch-tool'

export interface ProviderDescriptor {
  id: ProviderId
  displayName: string
  vendor: string
  authKinds: AuthKind[]
  /** Human-readable adapter maturity, surfaced in the Providers page. */
  maturity: 'planned' | 'experimental' | 'supported'
  installState: InstallState
  /**
   * Account/tool operations this adapter will honour. The Accounts page must not offer a
   * button that is missing here (NFR-8). `maturity` does not answer that.
   */
  capabilities: ProviderCapability[]
}

export interface Account {
  /** Stable id assigned by this application, not by the vendor. */
  id: string
  providerId: ProviderId
  /** User-chosen label. Never contains a secret. */
  label: string
  /** Vendor-side identity, redacted for display (e.g. `a***@example.com`). */
  maskedIdentity: string | null
  authKind: AuthKind
  isActive: boolean
  /** Selected only for the next app-owned launch, not globally active. */
  isSelectedForLaunch: boolean
  /**
   * Whether this application owns durable account metadata or material that
   * its core/adapter lifecycle can select or forget. Not a claim that the
   * account is valid, current, or accepted by the vendor. An incomplete row
   * may be forgotten but cannot be selected.
   */
  isStored: boolean
  /**
   * True when provisioning left a structurally incomplete stored account.
   *
   * It is listed so the user can recover or forget it. It is never active or
   * selected for launch. Completeness is structural: not a claim that complete
   * material is current or accepted by the vendor.
   */
  isIncomplete: boolean
  expiresAt: string | null
  /** Non-secret authority incarnation token used to fence destructive confirmations. */
  accountIncarnation?: string | null
}

/** Durable lifecycle of application-owned, non-secret account metadata. */
export type StoredAccountState = 'pending' | 'complete' | 'deleting'

/** Non-secret kind of external material owned by a stored account. */
export type StoredAccountMaterial = 'credential-store' | 'vendor-home'

/**
 * Non-secret metadata persisted by the Rust core. Credential references and
 * values and derived paths never cross IPC.
 */
export interface StoredAccountMetadata {
  id: string
  providerId: ProviderId
  label: string
  authKind: AuthKind
  state: StoredAccountState
  material: StoredAccountMaterial
  isSelected: boolean
}

/** Non-secret result of launching a selected provider account. */
export interface LocalLaunchedProcess {
  providerId: ProviderId
  accountId: string
  processId: number
}

/** Closed authority launch response; contains no command, output, or material. */
export interface LaunchOperationStatus {
  handle: string
  state:
    | 'starting'
    | 'running'
    | 'cancelling'
    | 'exited'
    | 'cancelled'
    | 'failed'
    | 'outcome-unknown'
  processId: number | null
  exitCode: number | null
  failureCode: string | null
}

export type LaunchedProcess = LocalLaunchedProcess | LaunchOperationStatus

/** Categorical reasoning effort accepted by OpenAI and Gemini upstreams (FR-9). */
export type ReasoningEffort = 'minimal' | 'low' | 'medium' | 'high'

/** Mutually exclusive reasoning policy (FR-9): categorical effort or explicit token budget. */
export type ReasoningBudgetConfig =
  | { kind: 'effort'; effort: ReasoningEffort }
  | { kind: 'budget-tokens'; budgetTokens: number }

/** Persisted user defaults for the local relay (FR-9 & M5). */
export interface RelaySettings {
  defaultReasoningBudget?: ReasoningBudgetConfig | null
  allowManagedApiKeyTargets?: boolean
}

/** One user-authored routing rule, evaluated in list order (FR-7, FR-9). */
export interface RouteRule {
  /** Exact model name or one case-sensitive trailing-* prefix. */
  matchModel: string
  /** Provider whose configured account may serve the request. */
  providerId: ProviderId
  /** Model name sent to the selected upstream. */
  targetModel: string
  /** Optional inclusive maximum consumed fraction, in 0..1. */
  maxUtilization: number | null
  /** Optional per-route reasoning override (FR-9). */
  reasoningBudget?: ReasoningBudgetConfig | null
}

export interface QuotaSnapshot {
  accountId: string
  model: string | null
  /** Fraction of the published window consumed, 0..1. */
  utilization: number
  /** Provider-published rate-limit window, when available. */
  windowLabel: string | null
  resetsAt: string | null
  capturedAt: string
  source: 'local-file' | 'api' | 'header'
  /** Authority incarnation of the account that produced this snapshot, when known. */
  accountIncarnation?: string | null
}

export type QuotaListOutcome =
  | { kind: 'available' }
  | { kind: 'no-signal' }
  | { kind: 'failed'; error: QuotaListError }

export type QuotaListErrorKind =
  'account-authority-unavailable' | 'config-read' | 'invalid-snapshot' | 'other'

/** Secret-free quota collection error surfaced to the dashboard. */
export interface QuotaListError {
  kind: QuotaListErrorKind
  path: string | null
  message: string
}

/** One honest quota collection outcome for every registered provider. */
export interface ProviderQuotaList {
  providerId: ProviderId
  planLabel: string | null
  /** Explicit owner account ID of `planLabel`, when established. */
  planAccountId?: string | null
  /** Authority incarnation of `planAccountId`, when `planLabel` belongs to a registered account. */
  planAccountIncarnation?: string | null
  snapshots: QuotaSnapshot[]
  outcome: QuotaListOutcome
}

/** Secret-free state for the local relay listener. */
export interface RelayStatus {
  running: boolean
  bindAddress: string
  port: number
  /** Inbound dialect paths configured by the Rust relay core. */
  prefixes: string[]
}

/** How `list_accounts` finished for one provider. */
export type AccountListOutcome =
  | { kind: 'listed' }
  | { kind: 'listed-api-key-only' }
  /**
   * The adapter enumerated; `accounts` may be empty. Something is wrong
   * that the user needs to see — typically a damaged live document —
   * and is described by `error`. This is not a failed look: stored
   * copies are still listed. The error never contains a credential
   * value.
   */
  | { kind: 'listed-with-error'; error: AccountListError }
  | { kind: 'not-implemented' }
  | { kind: 'failed'; error: AccountListError }

export type AccountListErrorKind =
  | 'account-authority-unavailable'
  | 'config-read'
  | 'credential-store-unavailable'
  | 'other'

/** Kind and, where safe, path of a failed look. Never a credential value. */
export interface AccountListError {
  kind: AccountListErrorKind
  path: string | null
  message: string
}

/** Per-provider result of `list_accounts`. */
export interface ProviderAccountList {
  providerId: ProviderId
  accounts: Account[]
  outcome: AccountListOutcome
}

/** Closed login lifecycle states from the Rust login service (MARS §5). */
export type LoginState =
  | 'waiting-for-user'
  | 'in-progress'
  | 'ready'
  | 'cancelled'
  | 'failed'
  | 'unknown'

/** Account binding returned with every login handle; required on status/cancel. */
export interface LoginAccountBinding {
  providerId: ProviderId
  accountId: string
  accountIncarnation: string
}

/** Sanitized login status from `login_start` / `login_status` / `login_cancel`. */
export interface LoginStatus {
  handle: string
  binding: LoginAccountBinding
  state: LoginState
  /** Present only for terminal failure; never contains secrets or raw vendor output. */
  failureReason?: string
  /** Public owner action bound to this live login (URL and optional device user code); never a secret token or verifier. */
  authorization?: LoginAuthorization
}

export interface LoginAuthorization {
  authorizationUrl: string
  userCode?: string | null
  expiresAtUnixMs?: number | null
}

/** Exact frozen selection binding for `observe_account` (MARS account.observe). */
export interface SelectedAccountBinding {
  providerId: ProviderId
  accountId: string
  accountIncarnation: string
  selectionRevision: number
}

export type ObserveCategory = 'auth' | 'models' | 'quota'

/** Closed observe request: binding plus explicit categories only. */
export interface AccountObserveRequest {
  binding: SelectedAccountBinding
  categories: ObserveCategory[]
}

/** Account-scoped observation result; quota unknown omits utilization fields. */
export interface AccountObserveResult {
  binding: SelectedAccountBinding
  observedAt: string
  auth?: CategoryObservation<AuthObservation>
  models?: CategoryObservation<ModelsObservation>
  quota?: CategoryObservation<QuotaObservation>
}

export type ObservationOutcome =
  | { kind: 'unknown' }
  | { kind: 'stale' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; error: ObservationError }
  | { kind: 'observed' }

export interface ObservationError {
  kind: 'config-read' | 'credential-store-unavailable' | 'other'
  message: string
}

export interface CategoryObservation<T> {
  outcome: ObservationOutcome
  content?: T
}

export interface AuthObservation {
  authKind: AuthKind
  maskedIdentity?: string
  expiresAt?: string
}

export interface ObservedModel {
  modelId: string
  supportedEfforts?: string[]
  defaultEffort?: string
  /** Older producers omit access; omission means unknown, never available. */
  access?: 'unknown-access' | 'available' | 'unavailable'
}

export interface ModelsObservation {
  models: ObservedModel[]
  provenance?: ModelCatalogProvenance
}

export interface ModelCatalogProvenance {
  sourceKind:
    'managed-home-cache' | 'authenticated-catalog' | 'productive-execution'
  fetchedAt: string | null
  stale: boolean
  principalBinding: SelectedAccountBinding | null
  accessBasis:
    'confirmed-model-entitlement' | 'accepted-productive-execution' | null
}

export interface QuotaObservation {
  snapshots: QuotaSnapshot[]
  planLabel?: string
}

/** How a provider's account is chosen: usage-aware `auto` (default) or one `pinned` account. */
export type AccountSelectionMode = 'auto' | 'pinned'

/** Non-secret per-provider selection policy persisted by the Rust core. */
export interface ProviderSelectionPolicy {
  providerId: ProviderId
  mode: AccountSelectionMode
  /** Present exactly when `mode` is `pinned`. */
  pinnedAccountId?: string | null
}

/** Why an account can or cannot be selected right now (Rust `AccountEligibility`). */
export type AccountEligibility =
  | 'eligible'
  | 'throttled'
  | 'exhausted'
  | 'limit-reached'
  | 'limit-unverifiable'

export interface ManualResetOverride {
  providerId: string
  accountId: string | null
  resetsAt: string
  createdAt: string
  source: 'manual'
  note: string | null
}

/** One registered account with its rank and verified usage. */
export interface RankedAccountUsage {
  accountId: string
  label: string
  /** One-based position in the ranking, best first. */
  rank: number
  eligibility: AccountEligibility
  /** Verified utilization is at or above the near-exhaustion threshold. */
  nearExhaustion: boolean
  /** The account `auto` mode would use right now. */
  isAutoSelected: boolean
  isPinned: boolean
  /** Selected for the next app-owned launch. */
  isSelected: boolean
  /** RFC 3339 end of an observed 429 cooldown, when active. */
  throttledUntil: string | null
  effectiveResetsAt?: string | null
  manualResetOverride?: ManualResetOverride | null
  learnedBurnRatePerHour?: number | null
  burnRateSamples?: number
  burnDownBoost?: number
  /** Verified, non-expired snapshots only; empty means no signal. */
  quota: QuotaSnapshot[]
  /** The latest refresh probe for this account failed. */
  refreshFailed: boolean
  /** Local consumption, reservations, limits and warnings (Rust `AccountUsageDetail`). */
  detail?: AccountUsageDetail
}

/** Unit of a usage amount; different units are never combined. */
export type UsageUnit =
  'tokens' | 'allowance_units' | 'basis_points' | 'usd' | 'unknown'

/** Where a usage observation came from. */
export type UsageProvenance =
  | 'local_observed'
  | 'local_estimated'
  | 'provider_probe'
  | 'relay_header'
  | 'unknown'
  | 'stale'

/** One unit-tagged window of one account. `consumed` is null when unobserved. */
export interface WindowUsage {
  windowLabel: string
  /** Provider quota scope (model-specific quota); null is the account-wide quota. */
  quotaScope?: string | null
  resetsAt: string | null
  unit: UsageUnit
  consumed: number | null
  requests: number | null
  reserved: number
  provenance: UsageProvenance
  observedAt: string | null
}

export interface ReservationView {
  reservationId: string
  windowLabel: string
  resetsAt: string | null
  unit: UsageUnit
  amount: number
  reservedAt: string
  expiresAt: string
}

/** Operator limits as fractions (0.0-1.0) of a provider window. */
export interface AccountLimits {
  softThreshold?: number
  hardThreshold?: number
  reserveFloor?: number
}

export type LimitState =
  | 'unconfigured'
  | 'unverifiable'
  | 'within'
  | 'soft_reached'
  | 'hard_reached'
  | 'reserve_floor_reached'

export type WarningLevel =
  'unverifiable' | 'soft' | 'hard' | 'reserve_floor' | 'exhausted' | 'throttled'

/** Names the exact account, provider, window and (when known) reset time. */
export interface ExhaustionWarning {
  providerId: string
  accountId: string
  level: WarningLevel
  windowLabel: string | null
  resetsAt: string | null
  utilization: number | null
  threshold: number | null
  message: string
}

export interface AccountUsageDetail {
  windows: WindowUsage[]
  reservations: ReservationView[]
  limits: AccountLimits | null
  limitState: LimitState
  warnings: ExhaustionWarning[]
}

/** Cross-account total of ONE unit; units are never collapsed together. */
export interface UnitTotal {
  unit: UsageUnit
  /** Window shared by every row of the bucket; null for the `unknown` group. */
  windowLabel?: string | null
  /** Quota scope shared by every row; null is account-wide. */
  quotaScope?: string | null
  consumed: number | null
  reserved: number | null
  accounts: number
  provenances: UsageProvenance[]
  excludedStale: number
}

/** Per-provider multi-account usage summary from `list_account_usage`. */
export interface ProviderAccountUsage {
  providerId: ProviderId
  selectionMode: AccountSelectionMode
  pinnedAccountId: string | null
  /** Set only in `auto` mode when an eligible account exists. */
  autoSelectedAccountId: string | null
  accounts: RankedAccountUsage[]
  /** Cross-account totals grouped by unit. */
  totalsByUnit?: UnitTotal[]
  /** Every account's exhaustion warnings. */
  warnings?: ExhaustionWarning[]
  providerResetOverride?: ManualResetOverride | null
  resetOverrides?: ManualResetOverride[]
}

export type DependencyCategory =
  'providerCli' | 'hostPrerequisite' | 'optionalIntegration'

/** Live detection of a provider CLI, host prerequisite, or optional integration the installer knows. */
export interface DependencyStatus {
  /** Matches the provider id for provider CLIs (e.g. `codex-cli`). */
  id: string
  displayName: string
  category: DependencyCategory
  installed: boolean
  canAutoInstall: boolean
  /** Exact command the installer runs; shown verbatim in the UI. */
  installCommandDisplay: string | null
  /** Set only when `canAutoInstall` is false. */
  manualNote: string | null
  resolvedPath: string | null
  /** Optional auth/connection summary for optional integrations (e.g. GitHub/GitLab). */
  connectionStatus?: 'connected' | 'not-signed-in' | 'unavailable' | null
  /** Optional concise non-secret identity/detail (e.g. "Signed in on github.com"). */
  connectionDetail?: string | null
  /** True when a non-bundled conflicting binary exists at the target install path (e.g. mars). */
  requiresReplaceConfirmation?: boolean
}

export interface InstallItemResult {
  id: string
  displayName: string
  commandDisplay: string
  succeeded: boolean
  installedAfter: boolean
  exitCode: number | null
  /** Bounded combined stdout/stderr. */
  outputSummary: string
  error: string | null
}
