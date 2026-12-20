import { useCallback, useEffect, useRef, useState } from "react";
import { PassgrantApproverClient } from "./client.js";
import { PassgrantError } from "./errors.js";
import type { ApprovalRecord, DecisionResponse, RevokeResponse } from "./types.js";

export type PassgrantApprovalHookStatus =
  | "idle"
  | "loading"
  | "ready"
  | "submitting"
  | "approved"
  | "rejected"
  | "revoked"
  | "error";

export interface UsePassgrantApprovalOptions {
  client: PassgrantApproverClient;
  approvalId: string | null | undefined;
  expectedActionDigest?: string;
  autoLoad?: boolean;
}

export interface UsePassgrantApprovalResult {
  status: PassgrantApprovalHookStatus;
  record: ApprovalRecord | null;
  error: PassgrantError | Error | null;
  decisionResult: DecisionResponse | null;
  revokeResult: RevokeResponse | null;
  verificationCodeConfirmed: boolean;
  confirmVerificationCode: (inputCode: string) => boolean;
  reload: () => Promise<ApprovalRecord | null>;
  approve: () => Promise<DecisionResponse>;
  reject: () => Promise<DecisionResponse>;
  revokeRootMandate: (reason?: string) => Promise<RevokeResponse>;
}

function normalizeVerificationCode(code: string): string {
  return code.trim().toUpperCase().replace(/\s+/g, "");
}

/**
 * React hook managing the complete Step-Up approval lifecycle in React Native / Expo apps:
 * fetching + cryptographic integrity verification, anti-phishing verification code matching,
 * Passkey approve/reject, and O(1) Kill Switch revocation.
 */
export function usePassgrantApproval(
  options: UsePassgrantApprovalOptions,
): UsePassgrantApprovalResult {
  const { client, approvalId, expectedActionDigest, autoLoad = true } = options;

  const [status, setStatus] = useState<PassgrantApprovalHookStatus>("idle");
  const [record, setRecord] = useState<ApprovalRecord | null>(null);
  const [error, setError] = useState<PassgrantError | Error | null>(null);
  const [decisionResult, setDecisionResult] = useState<DecisionResponse | null>(null);
  const [revokeResult, setRevokeResult] = useState<RevokeResponse | null>(null);
  const [verificationCodeConfirmed, setVerificationCodeConfirmed] = useState(false);

  const recordRef = useRef<ApprovalRecord | null>(null);
  recordRef.current = record;

  const reload = useCallback(async (): Promise<ApprovalRecord | null> => {
    if (!approvalId) {
      setRecord(null);
      setStatus("idle");
      return null;
    }
    setStatus("loading");
    setError(null);
    setVerificationCodeConfirmed(false);
    try {
      const fetched = await client.fetchApproval(approvalId, { expectedActionDigest });
      setRecord(fetched);
      setStatus("ready");
      return fetched;
    } catch (err) {
      const normalized = err instanceof Error ? err : new Error(String(err));
      setError(normalized);
      setStatus("error");
      return null;
    }
  }, [client, approvalId, expectedActionDigest]);

  useEffect(() => {
    if (autoLoad && approvalId) {
      void reload();
    }
  }, [autoLoad, approvalId, reload]);

  const confirmVerificationCode = useCallback((inputCode: string): boolean => {
    const current = recordRef.current;
    if (!current) return false;
    const matched =
      normalizeVerificationCode(inputCode) === normalizeVerificationCode(current.verificationCode);
    setVerificationCodeConfirmed(matched);
    return matched;
  }, []);

  const approve = useCallback(async (): Promise<DecisionResponse> => {
    const current = recordRef.current;
    if (!current) {
      throw new PassgrantError("decoding_error", "Approval record is not loaded");
    }
    setStatus("submitting");
    setError(null);
    try {
      const res = await client.approve(current, { expectedActionDigest });
      setDecisionResult(res);
      setStatus("approved");
      return res;
    } catch (err) {
      const normalized = err instanceof Error ? err : new Error(String(err));
      setError(normalized);
      setStatus("error");
      throw normalized;
    }
  }, [client, expectedActionDigest]);

  const reject = useCallback(async (): Promise<DecisionResponse> => {
    const current = recordRef.current;
    if (!current) {
      throw new PassgrantError("decoding_error", "Approval record is not loaded");
    }
    setStatus("submitting");
    setError(null);
    try {
      const res = await client.reject(current, { expectedActionDigest });
      setDecisionResult(res);
      setStatus("rejected");
      return res;
    } catch (err) {
      const normalized = err instanceof Error ? err : new Error(String(err));
      setError(normalized);
      setStatus("error");
      throw normalized;
    }
  }, [client, expectedActionDigest]);

  const revokeRootMandate = useCallback(
    async (reason = "kill_switch_from_react_native"): Promise<RevokeResponse> => {
      const current = recordRef.current;
      if (!current) {
        throw new PassgrantError("decoding_error", "Approval record is not loaded");
      }
      setStatus("submitting");
      setError(null);
      try {
        const res = await client.revokeRootMandate(current.rootMandateId, {
          rpId: current.webauthn.rpId,
          allowCredentials: current.webauthn.allowCredentials ?? [],
          reason,
        });
        setRevokeResult(res);
        setStatus("revoked");
        return res;
      } catch (err) {
        const normalized = err instanceof Error ? err : new Error(String(err));
        setError(normalized);
        setStatus("error");
        throw normalized;
      }
    },
    [client],
  );

  return {
    status,
    record,
    error,
    decisionResult,
    revokeResult,
    verificationCodeConfirmed,
    confirmVerificationCode,
    reload,
    approve,
    reject,
    revokeRootMandate,
  };
}
