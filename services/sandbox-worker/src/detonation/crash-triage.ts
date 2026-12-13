import { CDPSession, Page } from 'puppeteer-core';
import { CrashClassification, CrashTriageReport } from '../types/index.js';
import { logger } from '../utils/logger.js';

export interface CrashEvent {
  status: string;      // 'crashed' | 'oom' | 'killed'
  errorCode?: number;  // 139 = SIGSEGV, 137 = OOM
  timestamp: number;
}

export class CrashTriage {
  private nodeACrash: CrashEvent | null = null;
  private nodeBCrash: CrashEvent | null = null;
  private nodeATimedOut = false;
  private nodeBTimedOut = false;
  private nodeBRetested = false;

  constructor(private jobId: string) {}

  public attach(cdp: CDPSession, page: Page, nodeLabel: 'Node-A' | 'Node-B'): void {
    cdp.on('Target.targetCrashed', (evt: { targetId?: string; status: string; errorCode?: number }) => {
      const crash: CrashEvent = {
        status: evt.status,
        errorCode: evt.errorCode,
        timestamp: Date.now(),
      };

      logger.detonate(
        this.jobId,
        `[CRASH EVENT on ${nodeLabel}] Status: ${evt.status}, Error Code: ${evt.errorCode}`
      );

      if (nodeLabel === 'Node-A') {
        this.nodeACrash = crash;
      } else {
        this.nodeBCrash = crash;
      }
    });

    page.on('error', (err) => {
      logger.detonate(this.jobId, `[PAGE ERROR on ${nodeLabel}] ${err.message}`);
      if (!this.nodeACrash && nodeLabel === 'Node-A') {
        this.nodeACrash = {
          status: 'crashed',
          errorCode: err.message.includes('crashed') ? 139 : 137,
          timestamp: Date.now(),
        };
      } else if (!this.nodeBCrash && nodeLabel === 'Node-B') {
        this.nodeBCrash = {
          status: 'crashed',
          errorCode: err.message.includes('crashed') ? 139 : 137,
          timestamp: Date.now(),
        };
      }
    });
  }

  public recordNodeACrash(status = 'crashed', errorCode = 137): void {
    if (!this.nodeACrash) {
      this.nodeACrash = {
        status,
        errorCode,
        timestamp: Date.now(),
      };
      logger.detonate(this.jobId, `[MANUAL NODE-A CRASH RECORDED] Status: ${status}, Error Code: ${errorCode}`);
    }
  }

  public recordTimeout(nodeLabel: 'Node-A' | 'Node-B'): void {
    if (nodeLabel === 'Node-A') {
      this.nodeATimedOut = true;
    } else {
      this.nodeBTimedOut = true;
    }
  }

  public recordNodeBRetestComplete(crash?: CrashEvent): void {
    this.nodeBRetested = true;
    if (crash) {
      this.nodeBCrash = crash;
    }
  }

  public hasNodeACrashed(): boolean {
    return this.nodeACrash !== null;
  }

  public getNodeACrash(): CrashEvent | null {
    return this.nodeACrash;
  }

  /**
   * Evaluates the 2-node state machine and produces the triage report.
   */
  public evaluate(): CrashTriageReport {
    if (!this.nodeACrash) {
      return {
        node_a_status: this.nodeATimedOut ? 'timeout' : 'clean',
        node_b_retested: false,
        crash_signatures_match: false,
        classification: 'NO_CRASH',
        score_bonus: 0,
      };
    }

    const nodeAStatus: 'crashed' = 'crashed';
    const nodeAErrorCode = this.nodeACrash.errorCode;
    const nodeAExitStatus = this.nodeACrash.status;

    if (!this.nodeBRetested) {
      // Retest was not completed
      return {
        node_a_status: nodeAStatus,
        node_a_error_code: nodeAErrorCode,
        node_a_exit_status: nodeAExitStatus,
        node_b_retested: false,
        crash_signatures_match: false,
        classification: 'SUSPICIOUS_UNSTABLE',
        score_bonus: 60,
        details: 'Node A crashed, retest was not executed',
      };
    }

    const nodeBStatus = this.nodeBCrash ? 'crashed' : this.nodeBTimedOut ? 'timeout' : 'clean';
    const nodeBErrorCode = this.nodeBCrash?.errorCode;
    const nodeBExitStatus = this.nodeBCrash?.status;

    // Compare Node A and Node B outcomes
    if (this.nodeBCrash) {
      const signaturesMatch =
        nodeAStatus === 'crashed' &&
        nodeBStatus === 'crashed' &&
        (nodeAErrorCode === nodeBErrorCode || nodeAExitStatus === nodeBExitStatus);

      const isOom = nodeAExitStatus === 'oom' || nodeAErrorCode === 137 || nodeBErrorCode === 137;
      const classification: CrashClassification = isOom
        ? 'CRITICAL_RISK_OOM'
        : 'CRITICAL_RISK_EXPLOIT';

      const scoreBonus = isOom ? 95 : 100;

      logger.detonate(
        this.jobId,
        `[2-NODE CRASH CONFIRMED] Reproducible exploit detected across Node A & B. Classification: ${classification}`
      );

      return {
        node_a_status: nodeAStatus,
        node_a_error_code: nodeAErrorCode,
        node_a_exit_status: nodeAExitStatus,
        node_b_retested: true,
        node_b_status: nodeBStatus,
        node_b_error_code: nodeBErrorCode,
        node_b_exit_status: nodeBExitStatus,
        crash_signatures_match: signaturesMatch,
        classification,
        score_bonus: scoreBonus,
        details: `Reproducible browser crash detected on Node B (${classification}). Signatures match: ${signaturesMatch}`,
      };
    }

    if (this.nodeBTimedOut) {
      return {
        node_a_status: nodeAStatus,
        node_a_error_code: nodeAErrorCode,
        node_a_exit_status: nodeAExitStatus,
        node_b_retested: true,
        node_b_status: 'timeout',
        crash_signatures_match: false,
        classification: 'SUSPICIOUS_UNSTABLE',
        score_bonus: 60,
        details: 'Node A crashed, but Node B timed out. System classified as unstable/suspicious.',
      };
    }

    // Node B succeeded cleanly -> Transient fluke
    logger.detonate(
      this.jobId,
      '[2-NODE CRASH DISMISSED] Node A crash was a transient infrastructure fluke; Node B executed cleanly.'
    );

    return {
      node_a_status: nodeAStatus,
      node_a_error_code: nodeAErrorCode,
      node_a_exit_status: nodeAExitStatus,
      node_b_retested: true,
      node_b_status: 'clean',
      crash_signatures_match: false,
      classification: 'TRANSIENT_INFRA_FAULT',
      score_bonus: 0,
      details: 'Node A crash was dismissed as transient fluke because clean Node B succeeded.',
    };
  }
}
