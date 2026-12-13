/**
 * Two-Phase JavaScript Virtual Timer Acceleration Engine
 * 
 * Implements deterministic virtual time dilation:
 * - Phase 1 (0 to 2000ms): Normal wall-clock execution for modern SPA hydration (React 18 / Vue 3).
 * - Phase 2 (at 2000ms): Accelerates virtual clock by +60,000ms to detonate sleeping malware droppers.
 */

export const VIRTUAL_TIMER_INJECTION_SCRIPT = `
(function() {
  if (window.__chille_timer_shim_installed) return;
  window.__chille_timer_shim_installed = true;

  const originalSetTimeout = window.setTimeout.bind(window);
  const originalClearTimeout = window.clearTimeout.bind(window);
  const originalSetInterval = window.setInterval.bind(window);
  const originalClearInterval = window.clearInterval.bind(window);
  const originalDateNow = Date.now.bind(Date);
  const originalPerfNow = performance.now.bind(performance);

  let virtualTimeOffset = 0;
  let timerIdCounter = 1;
  const pendingTimers = new Map();
  const recursionCounters = new Map();
  const MAX_RECURSION_PER_TIMER = 5;

  let isWarping = false;

  // Intercept Date.now() and performance.now() to maintain monotonic virtual time
  Date.now = function() {
    return originalDateNow() + virtualTimeOffset;
  };
  performance.now = function() {
    return originalPerfNow() + virtualTimeOffset;
  };

  // Mask function prototypes to evade anti-sandbox checks
  function maskPrototype(fn, original) {
    try {
      Object.defineProperty(fn, 'name', { value: original.name, configurable: true });
      fn.toString = function() {
        return "function " + (original.name || "") + "() { [native code] }";
      };
    } catch (e) {}
  }
  maskPrototype(Date.now, originalDateNow);
  maskPrototype(performance.now, originalPerfNow);

  window.setTimeout = function(callback, delay, ...args) {
    const numericDelay = typeof delay === 'number' ? Math.max(0, delay) : 0;
    const id = timerIdCounter++;
    const scheduledTime = Date.now() + numericDelay;

    // Track timer entry
    const entry = {
      id,
      callback,
      args,
      delay: numericDelay,
      scheduledTime,
      isInterval: false,
      nativeTimerId: null,
      parentHash: typeof callback === 'function' ? callback.toString().slice(0, 100) : String(callback)
    };

    // If currently warping, evaluate directly in virtual queue
    if (isWarping) {
      pendingTimers.set(id, entry);
      return id;
    }

    // In Phase 1: Schedule real timer with native setTimeout
    entry.nativeTimerId = originalSetTimeout(() => {
      pendingTimers.delete(id);
      if (typeof callback === 'function') {
        callback(...args);
      } else {
        eval(callback);
      }
    }, numericDelay);

    pendingTimers.set(id, entry);
    return id;
  };

  window.clearTimeout = function(id) {
    const entry = pendingTimers.get(id);
    if (entry) {
      if (entry.nativeTimerId !== null) {
        originalClearTimeout(entry.nativeTimerId);
      }
      pendingTimers.delete(id);
    }
  };

  window.setInterval = function(callback, delay, ...args) {
    const numericDelay = typeof delay === 'number' ? Math.max(250, delay) : 250;
    const id = timerIdCounter++;
    const scheduledTime = Date.now() + numericDelay;

    const entry = {
      id,
      callback,
      args,
      delay: numericDelay,
      scheduledTime,
      isInterval: true,
      nativeTimerId: null,
      parentHash: typeof callback === 'function' ? callback.toString().slice(0, 100) : String(callback)
    };

    if (isWarping) {
      pendingTimers.set(id, entry);
      return id;
    }

    entry.nativeTimerId = originalSetInterval(() => {
      if (typeof callback === 'function') {
        callback(...args);
      } else {
        eval(callback);
      }
    }, numericDelay);

    pendingTimers.set(id, entry);
    return id;
  };

  window.clearInterval = function(id) {
    const entry = pendingTimers.get(id);
    if (entry) {
      if (entry.nativeTimerId !== null) {
        originalClearInterval(entry.nativeTimerId);
      }
      pendingTimers.delete(id);
    }
  };

  maskPrototype(window.setTimeout, originalSetTimeout);
  maskPrototype(window.clearTimeout, originalClearTimeout);
  maskPrototype(window.setInterval, originalSetInterval);
  maskPrototype(window.clearInterval, originalClearInterval);

  /**
   * Fast-forwards virtual time by warpAmountMs in virtual space.
   */
  window.__chille_warp_time = async function(warpAmountMs) {
    const targetWarp = warpAmountMs || 60000;
    isWarping = true;
    let timersDrained = 0;
    const startVirtualTime = Date.now();
    const endVirtualTime = startVirtualTime + targetWarp;

    // Cancel all pending native timers so they don't fire twice
    for (const [id, entry] of pendingTimers.entries()) {
      if (entry.nativeTimerId !== null) {
        if (entry.isInterval) {
          originalClearInterval(entry.nativeTimerId);
        } else {
          originalClearTimeout(entry.nativeTimerId);
        }
        entry.nativeTimerId = null;
      }
    }

    let safetyBudget = 500; // max timer executions to prevent infinite lockups
    while (pendingTimers.size > 0 && safetyBudget-- > 0) {
      // Find timer with earliest scheduled time
      let nextTimer = null;
      let earliestTime = Infinity;

      for (const entry of pendingTimers.values()) {
        if (entry.scheduledTime < earliestTime) {
          earliestTime = entry.scheduledTime;
          nextTimer = entry;
        }
      }

      if (!nextTimer || earliestTime > endVirtualTime) {
        break; // All remaining timers scheduled beyond target virtual time
      }

      // Check anti-recursion bounds
      const recurseCount = recursionCounters.get(nextTimer.parentHash) || 0;
      if (recurseCount >= MAX_RECURSION_PER_TIMER) {
        pendingTimers.delete(nextTimer.id);
        continue;
      }
      recursionCounters.set(nextTimer.parentHash, recurseCount + 1);

      // Advance virtual clock strictly to the scheduled target time of this timer
      const timeDelta = Math.max(0, nextTimer.scheduledTime - Date.now());
      virtualTimeOffset += timeDelta;

      // Remove from queue before execution
      pendingTimers.delete(nextTimer.id);

      try {
        if (typeof nextTimer.callback === 'function') {
          nextTimer.callback(...nextTimer.args);
        } else {
          eval(nextTimer.callback);
        }
        timersDrained++;
      } catch (e) {
        console.warn("[CHILLE-WARP] Timer callback execution error:", e);
      }

      // If it's an interval, re-queue with next target time
      if (nextTimer.isInterval) {
        nextTimer.scheduledTime = Date.now() + Math.max(250, nextTimer.delay);
        pendingTimers.set(nextTimer.id, nextTimer);
      }

      // Yield to microtask queue for async Promise resolutions
      await Promise.resolve();
    }

    // Set virtual offset to the final target warp time
    if (Date.now() < endVirtualTime) {
      virtualTimeOffset += (endVirtualTime - Date.now());
    }

    isWarping = false;
    return {
      timers_drained: timersDrained,
      virtual_time_offset: virtualTimeOffset,
      active_timers_remaining: pendingTimers.size
    };
  };
})();
`;
