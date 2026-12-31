export type Action = "allow" | "log" | "alert" | "block";
export type Result = "passed" | "failed" | "not_evaluated";

export interface RuleOutcome {
  rule_id: string;
  result: Result;
  action: Action;
  reason: string | null;
}

export interface CheckResult {
  exchange_id: string;
  action: Action;
  results: RuleOutcome[];
}

export interface VerifyReport {
  ok: boolean;
  records_total: number;
  intact_through: number | null;
  problem: { position: number; reason: string } | null;
  head: { sequence_number: number; record_hash: string } | null;
  anchor: "not_given" | "matched" | "not_found";
  signers: string[];
  key_pinned: boolean;
}

export declare class PolicyThreadError extends Error {
  status?: number;
}

export declare class PolicyThread {
  constructor(options?: { url?: string; token?: string; dataDir?: string; timeoutMs?: number });
  health(): Promise<{ status: string; version: string }>;
  check(input: string, output: string): Promise<CheckResult>;
  verify(options?: { head?: string; keyIds?: string[] }): Promise<VerifyReport>;
  records(options?: { exchangeId?: string; after?: number; limit?: number }): Promise<{
    records: Record<string, unknown>[];
    next_after: number | null;
  }>;
  rules(): Promise<Record<string, unknown>[]>;
}

export declare function dataDir(env?: Record<string, string | undefined>, platform?: string, home?: string): string;
