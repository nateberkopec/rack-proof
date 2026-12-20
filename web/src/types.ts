export interface DocSummary {
  id: string;
  path: string;
  title: string;
  short_title: string;
  category: string;
  rack_version?: string | null;
  source_url?: string | null;
  group_id: string;
  group_title: string;
  rule_count: number;
  must_count: number;
  should_count: number;
  in_scope_sections: number;
  partial_sections: number;
  unmodeled_sections: number;
  out_of_scope_sections: number;
  has_toc: boolean;
}

export interface DocGroup {
  id: string;
  title: string;
  sub: string;
  category: string;
  rule_count: number;
  docs: DocSummary[];
}

export interface Manifest {
  repo_url: string;
  ref: string;
  rack_proof_version: string;
  generated_at: string;
  stats: {
    document_count: number;
    rule_count: number;
    must_count: number;
    should_count: number;
    partial_section_count: number;
    unmodeled_section_count: number;
    open_gap_count: number;
    interpretation_count: number;
    server_count: number;
  };
  groups: DocGroup[];
  rule_order: string[];
  servers: string[];
  server_totals: Record<string, number>;
}

export interface TocItem {
  level: number;
  title: string;
  anchor: string;
  code: boolean;
  partial: boolean;
  unmodeled: boolean;
  out_of_scope: boolean;
  reason?: string | null;
}

export interface ScopeGap {
  kind: "unmodeled" | "partial";
  title: string;
  reason: string;
}

export interface DocContent {
  id: string;
  path: string;
  title: string;
  short_title: string;
  source_url?: string | null;
  rule_count: number;
  in_scope_sections: number;
  partial_sections: number;
  unmodeled_sections: number;
  out_of_scope_sections: number;
  toc: TocItem[];
  gaps?: Record<string, ScopeGap>;
  html: string;
}

export interface LeanDecl {
  kind: "theorem" | "definition";
  name: string;
  file?: string | null;
  start_line?: number | null;
  end_line?: number | null;
  url?: string | null;
  code: string;
}

export interface BoundaryExample {
  id: string;
  url: string;
  description?: string;
  input: string;
  input_hex?: string;
  verdict: string;
  kind?: string;
}

export interface FailureSample {
  scenario?: string;
  scenario_url?: string;
  description?: string;
  connections?: number;
  input?: string;
  message?: string;
  expected?: string;
  observed?: string;
  reproduce?: string;
}

export interface RuleConformance {
  status: "pass" | "fail" | "warn" | "na";
  count: number;
  sample?: FailureSample;
  samples?: FailureSample[];
}

export interface Interpretation {
  kind: string;
  kind_label?: string;
  summary: string;
  rationale: string;
  references?: string[];
}

export interface RuleQuote {
  document: string;
  section: string;
  text: string;
}

export interface Rule {
  id: string;
  doc_id: string | null;
  doc_title: string;
  category: "http" | "rack" | "security";
  spec: string;
  level: "must" | "should";
  source: string;
  text: string;
  quotes: RuleQuote[];
  sentences: string[];
  input: string;
  input_hex: string;
  respond?: string | null;
  verdict: string;
  examples: BoundaryExample[];
  lean: LeanDecl[];
  interpretation?: Interpretation;
  unanimous_fail?: boolean;
  conformance?: Record<string, RuleConformance>;
}

export type RulesMap = Record<string, Rule>;

export interface AppResponseConfig {
  status?: number;
  body?: string;
  headers?: [string, string][];
  reads_body?: boolean;
}

export interface OraclePreset {
  id: string;
  label: string;
  description: string;
  input_hex: string;
  respond?: AppResponseConfig;
  verdict_kind: string;
  verdict_raw: OracleVerdict;
}

export interface OracleData {
  presets: OraclePreset[];
  rule_verdicts: Record<string, OracleVerdict>;
}

export interface OracleEnvEntry {
  key: string;
  values?: string[];
  value?: string;
  presence?: string;
  requirement?: string;
  detail?: string;
}

export interface OracleAbsentEntry {
  key: string;
  requirement?: string;
}

export interface OracleResponseSpec {
  status?: number;
  content?: string;
  content_requirement?: string;
  headers_requirement?: string;
  no_interim?: boolean;
  announce_close?: boolean;
  forbidden?: string[];
}

export interface OracleVerdict {
  verdict: "accept" | "reject" | "choice" | "discouraged" | "incomplete" | "unsupported" | string;
  requirement?: string;
  detail?: string;
  response?: string | OracleResponseSpec;
  statuses?: number[];
  reason?: string;
  head_length?: number;
  consumed?: number;
  body?: string;
  body_requirement?: string;
  invoke_requirement?: string;
  response_requirement?: string;
  http_keys_requirement?: string;
  close_on_eof?: boolean;
  announce_close?: boolean;
  after?: { kind?: string; requirement?: string } | string;
  request?: Record<string, unknown>;
  env?: OracleEnvEntry[];
  absent?: OracleAbsentEntry[];
  alternatives?: OracleVerdict[];
  outcome?: OracleVerdict;
  continuations?: { offset: number; next: OracleVerdict }[];
}

export interface ServerCategoryStats {
  total: number | null;
  passed: number | null;
  violated: number;
}

export interface ServerRequirementsStats {
  total: number | null;
  passed: number | null;
  violated: number;
  categories: Record<"http" | "rack" | "security", ServerCategoryStats>;
}

export interface ServerSummary {
  server: string;
  version: string | null;
  scope: string | null;
  scenarios: number | null;
  passed: number | null;
  failed: number | null;
  unsupported: number | null;
  requirements: ServerRequirementsStats | null;
  violated: Record<string, { count: number; category: "http" | "rack" | "security" }>;
  recommended: Record<string, number>;
}

export interface ConformanceData {
  rack_proof_version: string;
  commit: string | null;
  generated_at: string;
  seed: number | null;
  unanimous: string[];
  interpretations: Record<string, Interpretation>;
  servers: ServerSummary[];
}
